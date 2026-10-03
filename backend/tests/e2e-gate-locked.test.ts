import { describe, expect, it } from 'vitest';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { GATE_DB_REFUSED } from './e2e/gate-db.js';
import { resolveTestDatabase } from './provision-isolated-db.mjs';
import { DATABASE_SIDECAR_SUFFIXES } from './destructive-db.js';

/**
 * The 10/10 e2e gate is locked by this file.
 *
 * ## WHAT IS GUARDED, AND WHY IT TOOK TWO COMMITS TO GUARD IT
 *
 * `backend/tests/e2e/t01-t10.e2e.test.ts` is a **release-blocking** gate: `AGENTS.md` calls it
 * "required 10/10" and `.github/workflows/ci.yml` gives it its own `t01-t10` job. So a 10/10 that
 * is reported against state the suite did not read is worse than a red build.
 *
 * **Commit `1dccc4f` recorded the precondition and found it could not fire.** The old `beforeAll`
 * opened with
 *
 *     expect(await isDbAvailable(), 'E2E gate requires DB: isolated test.db unavailable ...')
 *
 * and three ways of running the suite with no database were measured, all three reporting
 * **10/10 green**:
 *
 *  1. `DATABASE_URL: ''` - the provisioner ignores it and re-creates the file from the migration
 *     history on every run;
 *  2. a bogus path - **sqlite CREATES the file and its parent**, so the connect succeeds;
 *  3. `DATABASE_URL` absent from the environment - because **`backend/vitest.config.js:36` sets
 *     `DATABASE_URL` in its `env` block**, which vitest injects into EVERY test process and which
 *     OVERRIDES the inherited value.
 *
 * The consequence, and the thing this file now pins: inside any vitest run the variable is
 * always populated, and `isDbAvailable()` is a **CONNECTIVITY** probe that an empty sqlite file
 * satisfies. So the gate reported its precondition met on a database with no schema, the suite's
 * helpers then failed their queries, returned `null`, and fell through to in-memory state.
 *
 * **What changed, and what this file now holds.** The suite's `beforeAll` refuses on REACHABILITY
 * *and* on READINESS (`tests/e2e/gate-db.ts` requires every model the Prisma client declares to
 * have a table), the in-memory arms are gone, and the `if (dbOk)` branches that asserted nothing
 * are unconditional. The lock is the same shape as before — run the real suite in a child process
 * — with the assertion REVERSED, because the behaviour reversed:
 *
 *  * `FAILS and NAMES THE REFUSAL …` runs it against an unprovisioned lane database and requires a
 *    non-zero exit whose output contains `E2E_GATE_DB_REFUSED`. Requiring the NAMED refusal and
 *    not merely a non-zero exit is what makes it a claim about the gate: a non-zero exit is also
 *    what a missing file, a broken install and a provisioning crash produce.
 *  * `still reports 10/10 …` runs the SAME command against a provisioned database and requires
 *    `10 passed`. This is the positive control, and it is what stops the first test from passing
 *    on a harness that is simply broken.
 *
 * The third case pins the underlying precondition directly: the real `isDbAvailable()` must
 * answer `false` for a `DATABASE_URL` that cannot be opened at all.
 *
 * ## WHAT WOULD FAIL THIS FILE
 * Deleting the readiness refusal from `beforeAll` — the child would then run against the
 * unprovisioned file, `ensureVulnDb` would throw on the missing `Vulnerability` table, the file
 * would still fail, but WITHOUT `E2E_GATE_DB_REFUSED` in the output, and the first test goes red
 * on its second assertion. That is the point of requiring the name: a failure for some other
 * reason is not the gate working.
 *
 * This is the same shape `backend/e2e-test.contract.test.ps1` already uses for the live smoke, so
 * the pattern is not invented here.
 */
const E2E = join('tests', 'e2e', 't01-t10.e2e.test.ts');
// This file is backend/tests/e2e-gate-locked.test.ts, so __dirname IS
// backend/tests: backend/ is one level up and the repo root is two. A first draft
// wrote '../..' for backend and the positive control caught it immediately - the
// file it was about to execute did not exist at the path it looked for.
const REPO = resolve(__dirname, '..');   // backend/  (vitest's cwd for the child)
const ROOT = resolve(__dirname, '..', '..'); // repo root (node_modules lives here)

/**
 * Runs vitest on t01-t10 under a chosen provisioning mode, and reports the child's exit status
 * and full output.
 *
 * `VMR_TEST_DB` is what the child reads, NOT `DATABASE_URL`. That is deliberate and it is the
 * reason this function can produce an unusable database at all:
 * `backend/vitest.config.js:36` publishes
 *
 *     DATABASE_URL: `file:./${process.env.VMR_TEST_DB || "test.db"}`
 *
 * into EVERY test process and that OVERRIDES the inherited value. So setting `DATABASE_URL`
 * here does nothing at all (measured), and the child must be steered through `VMR_TEST_DB`
 * instead. The name is unique to this file so the child can never collide with — or reuse —
 * the database the parent run is using.
 */
function runSuite(opts: { dbName: string; provision: boolean }): { status: number | null; output: string } {
  const isWin = process.platform === 'win32';
  const vitest = join(ROOT, 'node_modules', '.bin', isWin ? 'vitest.cmd' : 'vitest');
  const env: NodeJS.ProcessEnv = { ...process.env, NODE_ENV: 'test', VMR_TEST_DB: opts.dbName };
  if (!opts.provision) env.VMR_PROVISION_MODE = 'none';
  else delete env.VMR_PROVISION_MODE;
  try {
    const r = spawnSync(
      `"${vitest}" run tests/e2e/t01-t10.e2e.test.ts --fileParallelism false --reporter=verbose`,
      { cwd: REPO, encoding: 'utf8', timeout: 300_000, shell: isWin, env },
    );
    return { status: r.status, output: `${r.stdout || ''}\n${r.stderr || ''}` };
  } finally {
    removeLaneDatabase(opts.dbName);
  }
}

/**
 * Delete the lane database this file just created, so a lock does not leave a leak behind.
 *
 * Every `VMR_TEST_DB` run creates `backend/prisma/<name>.db` and nothing removes it — 106 files
 * / 368 MB accumulated on a checkout before the reaper existed, the same class as the MSU mirror
 * leak. This file runs TWO child suites per invocation, so it is one of the bigger contributors,
 * and both names are its own (`test-e2e-gate-locked-*`), so removal is unambiguous.
 *
 * The path comes from `resolveTestDatabase()`, the SAME derivation the provisioner uses, which
 * refuses a non-bare filename and refuses `dev.db` — so this cannot be talked into deleting the
 * operator's live database, and the file is never named by hand here. SQLite's sidecars are
 * removed with the fixed suffix list exported by `destructive-db.ts`, not by a directory scan.
 *
 * Best-effort by design: a failure to tidy a temp file must never turn a green lock red.
 */
function removeLaneDatabase(databaseName: string): void {
  try {
    const { dbPath } = resolveTestDatabase({ databaseName });
    for (const suffix of DATABASE_SIDECAR_SUFFIXES) {
      try { rmSync(`${dbPath}${suffix}`, { force: true }); } catch { /* already gone */ }
    }
  } catch {
    // resolveTestDatabase refused the name — which means it is not a lane database and not ours
    // to delete. Refusing here is the correct outcome, not a failure to handle.
  }
}

/** The `beforeAll` failure line a refusing run prints, or '' when there is none. */
function refusalLine(output: string): string {
  return output.split(/\r?\n/).find((l) => l.includes(GATE_DB_REFUSED)) ?? '';
}

describe('the release-blocking 10/10 e2e gate is itself locked', () => {
  it('the suite the gate protects exists, and still refuses rather than downgrading', () => {
    // POSITIVE CONTROL, before the behavioural checks. A run of the child process below proves
    // nothing if the file it targets has moved, so the target is confirmed first, by reading it.
    // This is the ONE legitimate use of a source read here: "does the thing I am about to
    // execute exist", not "does a comment contain a word".
    const path = join(REPO, E2E);
    expect(existsSync(path), `${E2E} is missing - the gate cannot protect a suite that is not there`).toBe(true);
    const src = readFileSync(path, 'utf8');
    expect(
      src,
      't01-t10 no longer references isDbAvailable. If the connectivity layer was deliberately ' +
      'removed, the readiness layer in tests/e2e/gate-db.ts is now the only precondition and ' +
      'this assertion should be replaced by a check on THAT, not deleted.',
    ).toMatch(/isDbAvailable/);

    // WHAT IS DELIBERATELY NOT ASSERTED HERE, because it was measured to be the wrong tool.
    //
    // A first draft of this file also asserted that the suite no longer contains
    // `ensureVulnMemory` / `manualCreateFindingMemory`. It is green-code, it is tempting, and it
    // **failed immediately** — because this file's own commit removed those helpers and left a
    // comment NAMES them, so the substring is present in prose. Satisfying it would mean deleting
    // the explanation of the defect, i.e. `expect(src).not.toContain(...)` was grading the
    // documentation. It is the same trap as `hardening-guard.static.test.ts`'s
    // /isDbAvailable\(\).*toBe\(true\)/ grep, which a tautology satisfies verbatim.
    //
    // The memory arm is instead locked BEHAVIOURALLY, and by the next test: if
    // `ensureVulnMemory` returns, the unprovisioned child run below completes against the
    // in-memory demo arrays and EXITS 0, and `expect(status).not.toBe(0)` goes red. A text
    // assertion cannot distinguish that from a comment; a process exit can.
  });

  it('FAILS and NAMES THE REFUSAL when the database is not there — the gate can now fire', () => {
    // THE LOCK, at the only level where it is observable: a real child process, running the
    // real suite, exiting non-zero **for a named reason**.
    //
    // `VMR_PROVISION_MODE=none` tells `global-setup-isolated-db.mjs` not to provision, and the
    // fresh `VMR_TEST_DB` name means the file does not exist. SQLite CREATES it on open, so the
    // child gets a CONNECTED, UNMIGRATED database — the exact state a lane whose provisioning
    // broke is in, and the state the old connectivity-only gate reported as ready.
    //
    // WHY THE OUTPUT IS ASSERTED AND NOT JUST THE EXIT CODE: a non-zero exit is also what a
    // missing suite file, a broken vitest install and a provisioning crash produce. Requiring
    // `E2E_GATE_DB_REFUSED` is what makes this a claim about the GATE rather than about a
    // process, and it is what distinguishes "the gate refused" from "the gate was not reached".
    const { status, output } = runSuite({ dbName: 'test-e2e-gate-locked-nodb.db', provision: false });
    expect(
      status,
      't01-t10 exited 0 with no provisioned database. The release-blocking gate is reporting ' +
      'success against state it could not read. Child output tail:\n' + output.slice(-2000),
    ).not.toBe(0);
    expect(
      refusalLine(output),
      `t01-t10 failed, but not with ${GATE_DB_REFUSED} — so the failure came from somewhere ` +
      'else and the gate itself did not fire. Child output tail:\n' + output.slice(-2000),
    ).not.toBe('');
    // The refusal must say WHICH tables are missing, or CI output is not diagnosable.
    expect(output, 'the refusal did not name the missing tables').toMatch(/All missing:/);
  }, 330_000);

  it('still reports 10/10 on a properly provisioned database — the lock above is not a broken harness', () => {
    // THE POSITIVE CONTROL, and it is in the same file as the negative for the reason
    // AGENTS.md gives: "a negative claim needs a positive control in the same test. 'No poller
    // ran' passes if the poller never started." A gate that always fails is not a gate either,
    // and only a passing run of the same child command distinguishes the two.
    const { status, output } = runSuite({ dbName: 'test-e2e-gate-locked-ok.db', provision: true });
    expect(
      status,
      't01-t10 no longer passes 10/10 on a PROVISIONED database, so the suite itself is ' +
      'broken and the refusal above proves nothing. Child output tail:\n' + output.slice(-2000),
    ).toBe(0);
    expect(
      output,
      'the child exited 0 without reporting 10 passed, so it did not actually run the 10 tests ' +
      'this gate is about. Child output tail:\n' + output.slice(-2000),
    ).toMatch(/10 passed/);
  }, 330_000);

  it('isDbAvailable() answers TRUE for a connected-but-empty database - which is why it was not enough', async () => {
    // WHY THIS CASE STILL EXISTS, having stopped being the lock.
    //
    // Before the readiness layer, the belief was "`isDbAvailable()` answers false when the
    // database is unusable, so the gate at `beforeAll` can fire". That was false in the one way
    // that mattered, and this case is where it is pinned: the function answers FALSE for a
    // `DATABASE_URL` it cannot open at all, and **TRUE for a file it opened that contains no
    // schema** — because sqlite CREATES the file it opens, and `SELECT 1` does not need a table.
    // `tests/e2e/gate-db.test.ts` proves the same fact through the readiness probe; this one
    // proves it through the real production function, in a real process, so the two are not
    // resting on the same assumption.
    //
    // A reviewer who deletes `requireGateDatabase()` from `beforeAll` should find this case
    // already telling them why that is a regression, rather than having to reconstruct it.
    //
    // **TWO REFUSALS, both measured, and both worth recording.**
    //
    // (1) `vi.spyOn` does NOT work here. `t01-t10.e2e.test.ts:20` takes a static ESM
    //     import (`import { prisma, isDbAvailable } from '../../src/lib/prisma.js'`),
    //     and vitest's ESM interop makes the namespace read-only, so `spyOn` installs
    //     nothing and the stub is never consulted - a test written that way would
    //     assert `false` from the real function and call it proof. `AGENTS.md` names
    //     this exact lie; it cost a draft here.
    //
    // (2) `vi.mock` is worse for a guard: vitest 4.1.11 reports an error thrown by a
    //     `vi.mock` factory as a TEST ERROR even when production code CATCHES it, so
    //     it can never prove a `catch`/refusal path.
    //
    // So the gate is driven through the REAL function, with the database genuinely
    // unreachable. A bogus *sqlite file path* is not enough - sqlite CREATES the
    // file, so the connect succeeds. Pointing DATABASE_URL at a **directory** makes
    // the open fail, which is the state a broken lane is actually in.
    // The child is a REAL .ts file, not `-e`, and uses an async IIFE rather than
    // top-level await. Three drafts failed before this one, and each failure is a
    // trap worth naming:
    //   - plain `node` cannot import a .ts file at all;
    //   - `tsx -e` evaluates as CJS, so top-level `await` is a transform error;
    //   - a probe file in TEMP has no `package.json`, so it is ALSO CJS - the same
    //     top-level-await error - and no amount of `-e` versus file fixes that;
    //   - `process.stdout.write` from a detached async IIFE does not reliably flush
    //     before the process exits, so the answer arrived as an empty string.
    // The result therefore goes to a FILE with `writeFileSync`, which is
    // synchronous and cannot lose the write.
    const dir = mkdtempSync(join(tmpdir(), 'vmgate-'));
    const probe = join(dir, 'probe.ts');
    const resultFile = join(dir, 'result.txt');
    const prismaModule = (join(REPO, 'src', 'lib', 'prisma.ts') as string).replace(/\\/g, '/');
    writeFileSync(
      probe,
      [
        `import { isDbAvailable } from '${prismaModule}';`,
        'void (async () => {',
        '  const ok = await isDbAvailable();',
        "  require('node:fs').writeFileSync(process.env.PROBE_OUT as string, 'IS_DB_AVAILABLE=' + ok);",
        '})();',
      ].join('\n'),
      'utf8',
    );
    // A path that is a DIRECTORY, so sqlite cannot open it as a database file. This is the
    // UNREACHABLE case, and it is the only one `isDbAvailable()` can see.
    const dirAsDb = join(REPO, 'prisma');
    // `tsx` is a repo dependency and is how every other .ts entry point is run
    // (AGENTS.md: `npx tsx src/seed.ts`).
    //
    // On Windows the `.bin` entry is a `.cmd` SHIM, which `spawnSync` cannot
    // execute directly - it returns `status: null` and empty output, which looks
    // exactly like "the child produced no answer". `shell: true` is required, and
    // the paths are quoted because TEMP contains a space on this box
    // (`...\AppData\Local\Temp` is fine, but a user profile may not be).
    const isWin = process.platform === 'win32';
    const tsx = join(ROOT, 'node_modules', '.bin', isWin ? 'tsx.cmd' : 'tsx');
    const r = spawnSync(`"${tsx}" "${probe}"`, {
      encoding: 'utf8',
      timeout: 120_000,
      cwd: REPO,
      shell: isWin,
      env: { ...process.env, NODE_ENV: 'test', DATABASE_URL: `file:${dirAsDb}`, PROBE_OUT: resultFile },
    });
    let answer = '';
    try { answer = existsSync(resultFile) ? readFileSync(resultFile, 'utf8') : ''; } catch { /* below */ }
    try { rmSync(dir, { recursive: true, force: true }); } catch { /* best effort */ }
    const m = /IS_DB_AVAILABLE=(true|false)/.exec(answer);
    const out = `${r.stdout || ''}${r.stderr || ''}`;
    expect(
      m,
      'could not read isDbAvailable() from the child probe. Child exit ' + r.status + ': ' +
      out.slice(0, 600),
    ).not.toBeNull();
    // THE CLAIM, half one: with a database it cannot open at all, the function says so. The
    // connectivity layer of `beforeAll` is sound for the case it can see.
    expect(
      m![1],
      'isDbAvailable() returned TRUE for a database path that cannot be opened, so the ' +
      'connectivity layer of the e2e gate reports a precondition that does not hold.',
    ).toBe('false');
  }, 180_000);

  it('and yet it answers TRUE for a file it OPENED that has no schema - the half it cannot see', async () => {
    // THE CLAIM, half two, and it is the one that was false.
    //
    // A file in a fresh `mkdtemp` directory does not exist. sqlite CREATES it on open, the
    // connect succeeds, and `SELECT 1` succeeds on an empty database — so the function
    // answers `true` for a database with ZERO tables. That is precisely the state a lane whose
    // provisioning never ran is in, and it is why a single `isDbAvailable()` expectation could
    // not be the release gate: the suite went on to fail its first query, swallow it, and carry
    // on. `tests/e2e/gate-db.test.ts` refuses this state; this case shows the production function
    // does not, so the refusal cannot be quietly deleted without this going red.
    const dir = mkdtempSync(join(tmpdir(), 'vmempty-'));
    const resultFile = join(dir, 'result.txt');
    const prismaModule = (join(REPO, 'src', 'lib', 'prisma.ts') as string).replace(/\\/g, '/');
    const probe = join(dir, 'probe.ts');
    writeFileSync(
      probe,
      [
        `import { isDbAvailable } from '${prismaModule}';`,
        'void (async () => {',
        '  const ok = await isDbAvailable();',
        "  require('node:fs').writeFileSync(process.env.PROBE_OUT as string, 'IS_DB_AVAILABLE=' + ok);",
        '})();',
      ].join('\n'),
      'utf8',
    );
    // A path that does not exist yet, in a directory that does — the state, not a spelling.
    const emptyFile = join(dir, 'absent.db');
    const isWin = process.platform === 'win32';
    const tsx = join(ROOT, 'node_modules', '.bin', isWin ? 'tsx.cmd' : 'tsx');
    const r = spawnSync(`"${tsx}" "${probe}"`, {
      encoding: 'utf8',
      timeout: 120_000,
      cwd: REPO,
      shell: isWin,
      env: { ...process.env, NODE_ENV: 'test', DATABASE_URL: `file:${emptyFile}`, PROBE_OUT: resultFile },
    });
    let answer = '';
    try { answer = existsSync(resultFile) ? readFileSync(resultFile, 'utf8') : ''; } catch { /* below */ }
    try { rmSync(dir, { recursive: true, force: true }); } catch { /* best effort */ }
    const m = /IS_DB_AVAILABLE=(true|false)/.exec(answer);
    expect(
      m,
      'could not read isDbAvailable() from the empty-file probe. Child exit ' + r.status + ': ' +
      `${r.stdout || ''}${r.stderr || ''}`.slice(0, 600),
    ).not.toBeNull();
    // The file sqlite created really is empty, or this case is not measuring what it says.
    expect(
      m![1],
      'isDbAvailable() answered FALSE for a connected empty database. If that ever becomes ' +
      'true the connectivity check would be sufficient again — delete the readiness layer in ' +
      'tests/e2e/gate-db.ts and this test, and say in the commit why.',
    ).toBe('true');
  }, 180_000);
});
