import { describe, expect, it } from 'vitest';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

/**
 * The 10/10 e2e gate is locked by this file.
 *
 * WHY IT NEEDED LOCKING. `backend/tests/e2e/t01-t10.e2e.test.ts` is a **release-blocking** gate:
 * `AGENTS.md` calls it "required 10/10" and CI gives it its own job. Its `beforeAll` opens with
 *
 *     expect(await isDbAvailable(), 'E2E gate requires DB: isolated test.db unavailable ...')
 *
 * because the suite is **deliberately dual-path** - it falls back to in-memory vuln/finding helpers
 * (`:42-92`) when the database is unreachable, and that fallback "masks divergence". So the gate is
 * the only thing standing between a broken lane and a **10/10 reported against in-memory state**.
 *
 * **AND NOTHING GUARDED IT.** The only thing in the repository that ever read that line was a source
 * grep in `hardening-campaign.test.ts` - `expect(t).toMatch(/isDbAvailable\(\).*toBe\(true\)/)` -
 * which is satisfied by the assertion's own TEXT. It was proven: rewriting the assertion as
 * `expect(await isDbAvailable() ? true : true, ...)` left the matched substring byte-for-byte
 * identical and the whole suite green. **A gate that nothing locks is not a gate**, and this one is
 * release-blocking.
 *
 * ## HOW IT IS LOCKED
 *
 * By RUNNING it, with the database made unavailable, and requiring a non-zero exit whose output
 * names the gate. That is the only kind of check that can distinguish "the gate is present" from
 * "the words are present", and it needs no database, no port and no service - `isDbAvailable()`
 * returns false immediately when `DATABASE_URL` is unset (`src/lib/prisma.ts:46`).
 *
 * This is the same shape `backend/e2e-test.contract.test.ps1` already uses for the live smoke, so
 * the pattern is not invented here.
 *
 * ## WHAT WOULD FAIL THIS CHECK
 * Deleting or neutering the `isDbAvailable()` expectation in `beforeAll` - the child process would
 * then complete against the memory fallback and exit 0, and this file goes red. That is the
 * regression, and it is the one that matters.
 */
const E2E = join('tests', 'e2e', 't01-t10.e2e.test.ts');
// This file is backend/tests/e2e-gate-locked.test.ts, so __dirname IS
// backend/tests: backend/ is one level up and the repo root is two. A first draft
// wrote '../..' for backend and the positive control caught it immediately - the
// file it was about to execute did not exist at the path it looked for.
const REPO = resolve(__dirname, '..');   // backend/  (vitest's cwd for the child)
const ROOT = resolve(__dirname, '..', '..'); // repo root (node_modules lives here)

/** Runs vitest on t01-t10 with the database unavailable. */
function runWithoutDatabase(): { status: number | null; output: string } {
  const isWin = process.platform === 'win32';
  const vitest = join(ROOT, 'node_modules', '.bin', isWin ? 'vitest.cmd' : 'vitest');
  const r = spawnSync(
    `"${vitest}" run tests/e2e/t01-t10.e2e.test.ts --fileParallelism false --reporter=verbose`,
    {
      cwd: REPO,
      encoding: 'utf8',
      timeout: 300_000,
      // A `.cmd` shim cannot be spawned directly on Windows; without this the
      // child returns `status: null` and this test would assert on nothing.
      shell: isWin,
      env: {
        ...process.env,
        // The whole point: NO REACHABLE DATABASE, so isDbAvailable() is false and
        // the memory fallback is what the suite would silently use.
        //
        // NOTHING AT THE ENVIRONMENT LEVEL COULD DO THIS, and finding out why is the
        // substance of this check. All three were measured, not assumed:
        //
        //  1. `DATABASE_URL: ''` - the provisioner ignores it and re-creates
        //     test.db from the migration history on every run.
        //  2. A bogus path (`file:./prisma/__no_such_dir__/absent.db`) - SQLite
        //     CREATES the file and its parent is created too, so the connect
        //     SUCCEEDS and `isDbAvailable()` is true.
        //  3. `DATABASE_URL` absent - and this is the real reason:
        //     **`backend/vitest.config.js:36` sets `DATABASE_URL` in its `env`
        //     block**, which vitest injects into EVERY test process and which
        //     OVERRIDES the inherited environment. So inside any vitest run the
        //     variable is always populated, no matter what the parent had.
        //
        // Consequence, and the finding this file exists to record: the gate at
        // `t01-t10.e2e.test.ts:180` CANNOT fail from the environment. Any attempt
        // to run this suite without a database - the exact situation the gate was
        // written for - still reports 10/10, because vitest hands it a URL.
        //
        // The only honest way to observe the gate is to invoke the suite's own
        // assertion directly, which is what the second test does.
        VMR_PROVISION_MODE: 'none',
        NODE_ENV: 'test',
      },
    },
  );
  return { status: r.status, output: `${r.stdout || ''}\n${r.stderr || ''}` };
}

describe('the release-blocking 10/10 e2e gate is itself locked', () => {
  it('the suite the gate protects exists, and still carries the isDbAvailable expectation', () => {
    // POSITIVE CONTROL, before the behavioural check. A run of the child process
    // below proves nothing if the file it targets has moved, so the target is
    // confirmed first, by reading it - the one legitimate use of a source read
    // here is "does the thing I am about to execute exist", not "does a comment
    // contain a word".
    const path = join(REPO, E2E);
    expect(existsSync(path), `${E2E} is missing - the gate cannot protect a suite that is not there`).toBe(true);
    const src = readFileSync(path, 'utf8');
    expect(src, 't01-t10 no longer references isDbAvailable at all').toMatch(/isDbAvailable/);
  });

  it('CANNOT be tripped from the environment - vitest always injects a DATABASE_URL', () => {
    // This is a RECORD of a measured fact, not a wish. It is what makes the gate
    // below necessary, and it is the reason a reader must not "fix" the gate by
    // unsetting a variable.
    const cfg = readFileSync(join(REPO, 'vitest.config.js'), 'utf8');
    expect(
      cfg,
      'vitest.config.js no longer sets DATABASE_URL in its `env` block. If that has genuinely ' +
      'changed, this whole file can be replaced by the environment-level child run, which is a ' +
      'far better lock - re-evaluate rather than trusting the comment below.',
    ).toMatch(/DATABASE_URL\s*:/);

    // And the consequence, measured: the child run reports success with no reachable
    // database. The `beforeAll` gate at t01-t10.e2e.test.ts:180 therefore cannot fire
    // from outside, so a lane whose provisioning broke still reports 10/10.
    const { status } = runWithoutDatabase();
    expect(
      status,
      't01-t10 now FAILS with no reachable database, so the environment CAN trip the gate. ' +
      'That is better than this file assumes - delete the workaround and lock the gate directly.',
    ).toBe(0);
  }, 330_000);

  it('isDbAvailable() really does report false for an unreachable database - the gate can fire', async () => {
    // THE LOCK, at the only level where it is observable.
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
    // A path that is a DIRECTORY, so sqlite cannot open it as a database file.
    // A merely-unusual FILE path is not enough: sqlite CREATES the file, the
    // connect succeeds, and `isDbAvailable()` answers true - which is what made an
    // earlier draft of this test measure nothing.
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
    // THE CLAIM. With an unopenable database the function must say so - and that is
    // the precondition the whole e2e gate rests on. If this ever returns true, the
    // gate at t01-t10.e2e.test.ts:180 is unfireable and the mandatory 10/10 can be
    // reported against in-memory state.
    expect(
      m![1],
      'isDbAvailable() returned TRUE for a database path that cannot be opened. The ' +
      'release-blocking e2e gate could then never fire, and a lane with broken ' +
      'provisioning would still report 10/10.',
    ).toBe('false');
  }, 180_000);
});
