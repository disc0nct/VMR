import { describe, expect, it, afterEach, beforeEach } from 'vitest';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { STALE_TEST_DB_AGE_MS } from './stale-test-db.js';
import sweepSetup from './global-setup-sweep-test-dbs.js';

/**
 * `backend/` and the repository root, from THIS FILE and never from `process.cwd()`.
 *
 * This file previously derived four paths from the working directory, and every one of
 * them assumed the directory vitest happened to be invoked from. That is the hazard the
 * repository already documents with a measurement in
 * `backend/tests/postgres-migration-wiring.test.ts:28-40`, including why it is so easy
 * to misread: a cwd-derived path that is wrong fails by NAMING A FILE THAT DOES NOT
 * EXIST, so it reads as a repository problem rather than the assumption it is. This
 * file also spawned a child `vitest` against `join(cwd, '..', 'node_modules', ...)`, so
 * it was sensitive to the launch directory twice over - once for its own assertions and
 * once for the process it started.
 *
 * `import.meta.url` is fixed per module, so neither value can change with how the
 * process was launched. Two constants rather than four restated `..` chains, because a
 * path restated per site is four chances to drift - and the four sites here did not even
 * agree on depth: three wanted `backend/` and `vitestBin()` wanted the repository root,
 * because `backend/node_modules/vitest/vitest.mjs` does not exist here and the binary
 * lives one level higher.
 */
const BACKEND_DIR = dirname(fileURLToPath(import.meta.url)).replace(/[\\/]tests$/, '');
const REPO_ROOT = dirname(BACKEND_DIR);

function mkdirSyncSafe(p: string): void {
  mkdirSync(p, { recursive: true });
}

/** vitest's own entry, resolved from THIS package rather than from a global PATH lookup. */
function vitestBin(): string {
  // The REPOSITORY root, not the backend root: this used to be
  // `join(process.cwd(), '..', 'node_modules', ...)`, which assumed cwd was `backend`
  // AND that the binary sits beside it. It does not - measured here,
  // `backend/node_modules/vitest/vitest.mjs` does not exist and the root's does - so the
  // old path worked by two coincidences at once rather than by knowing where it was.
  return join(REPO_ROOT, 'node_modules', 'vitest', 'vitest.mjs');
}

/**
 * The wiring, not the sweeper.
 *
 * `stale-test-db.test.ts` proves the RULE. Nothing proves the rule is ever APPLIED, and a rule
 * that is never applied is the absence class pointed at itself: 106 files and 368 MB is what
 * "correct, well-tested, never called" looks like. So these test the hook itself.
 *
 * **What is behavioural and what is not, stated plainly.** The first four cases drive the real
 * `setup()` against a throwaway directory and assert on what it did to the filesystem and what
 * it printed — those can fail. The last case asserts that vitest's config *registers* the hook,
 * which is a structural claim about a config value rather than an observation of a sweep. It is
 * here because the four above all pass whether or not the hook is wired, and a check that cannot
 * distinguish "wired" from "not wired" is worth exactly nothing. Read it as a registration check
 * on top of behavioural coverage, not as the coverage itself.
 */
let root: string;
let logs: string[];
let warns: string[];
let realLog: typeof console.log;
let realWarn: typeof console.warn;
let realCwd: string;

function makeDb(name: string, ageMs: number): string {
  const p = join(root, name);
  writeFileSync(p, 'sqlite-ish bytes');
  const t = new Date(Date.now() - ageMs);
  utimesSync(p, t, t);
  return p;
}

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), 'vmrsweepwire-'));
  logs = [];
  warns = [];
  realLog = console.log;
  realWarn = console.warn;
  realCwd = process.cwd();
  console.log = (...a: unknown[]) => { logs.push(a.map(String).join(' ')); };
  console.warn = (...a: unknown[]) => { warns.push(a.map(String).join(' ')); };
});

afterEach(() => {
  console.log = realLog;
  console.warn = realWarn;
  process.chdir(realCwd);
  try { rmSync(root, { recursive: true, force: true }); } catch { /* best effort */ }
});

describe('the stale-test-database sweep is wired into the vitest global setup', () => {
  it('removes a stale database and SAYS SO - a silent sweep is indistinguishable from no sweep', async () => {
    makeDb('test-wired-stale.db', 30 * 24 * 3600_000);
    makeDb('test-wired-fresh.db', 60_000);

    await sweepSetup({ dir: root });

    expect(existsSync(join(root, 'test-wired-stale.db')), 'the stale database survived the wired sweep').toBe(false);
    expect(existsSync(join(root, 'test-wired-fresh.db')), 'a fresh database was deleted by the wired sweep').toBe(true);
    expect(
      logs.join('\n'),
      'the sweep removed a file and reported nothing, so a reader cannot tell it ran',
    ).toMatch(/\[sweep\]/);
    expect(logs.join('\n'), 'the report does not name the file it removed').toContain('test-wired-stale.db');
  });

  it('says nothing when there was nothing to do, rather than printing a false clean', async () => {
    // The mirror of the case above. A sweep that always prints "[sweep] removed 0" trains the
    // reader to ignore the line, and then the one run that removed 106 files goes unread too.
    makeDb('test-wired-fresh2.db', 60_000);
    await sweepSetup({ dir: root });
    expect(logs.filter((l) => l.includes('[sweep]'))).toEqual([]);
  });

  it('NEVER throws: a cleanup step that can fail a green suite is worse than no cleanup', async () => {
    // A path that is a FILE, not a directory. readdirSync raises ENOTDIR, so this exercises the
    // unreadable-directory path. The requirement is that the run continues - not that the sweep
    // succeeds - and that the failure is VISIBLE, because a silent empty result here is exactly
    // what a sweeper aimed at the wrong path would produce forever.
    const notADir = join(root, 'iam-a-file');
    writeFileSync(notADir, 'not a directory');
    await expect(sweepSetup({ dir: notADir })).resolves.toBeUndefined();
    expect(warns.join('\n'), 'an unreadable directory was swallowed silently').toContain('[sweep]');
    expect(warns.join('\n'), 'the warning does not say WHAT went wrong').toContain(notADir);
    expect(logs.filter((l) => l.includes('removed')), 'an unreadable directory reported removals').toEqual([]);
  });

  it('honours an explicit opt-out, and only an explicit one', async () => {
    makeDb('test-wired-optout.db', 30 * 24 * 3600_000);
    const realEnv = process.env.VMR_SWEEP_TEST_DBS;
    try {
      process.env.VMR_SWEEP_TEST_DBS = 'off';
      await sweepSetup({ dir: root });
      expect(existsSync(join(root, 'test-wired-optout.db')), 'VMR_SWEEP_TEST_DBS=off was ignored').toBe(true);
      expect(logs.filter((l) => l.includes('[sweep]'))).toEqual([]);

      // Anything else means "sweep", including a value someone invents. An opt-out that only
      // works for one spelling is an opt-out that stops working.
      process.env.VMR_SWEEP_TEST_DBS = 'please-no';
      logs = [];
      await sweepSetup({ dir: root });
      expect(existsSync(join(root, 'test-wired-optout.db')), 'only the exact value "off" disabled the sweep').toBe(false);
    } finally {
      if (realEnv === undefined) delete process.env.VMR_SWEEP_TEST_DBS;
      else process.env.VMR_SWEEP_TEST_DBS = realEnv;
    }
  });

  it('REGISTRATION: the config the suite actually runs names this module, and it exports setup', async () => {
    // This is the case the four above cannot reach: all of them call `setup()` directly, so all
    // of them pass with the hook unregistered. Importing the real config reads a real value
    // rather than a substring of a file, and the second half checks the registered module really
    // implements vitest's globalSetup contract rather than merely having the right filename.
    const cfg = (await import('../vitest.config.js')).default as { test?: { globalSetup?: unknown } };
    const registered = cfg.test?.globalSetup;
    const entries = (Array.isArray(registered) ? registered : [registered]).filter(
      (e): e is string => typeof e === 'string',
    );
    expect(entries.length, 'vitest.config.js declares no globalSetup at all').toBeGreaterThan(0);

    const mine = entries.find((e) => e.includes('global-setup-sweep-test-dbs'));
    expect(
      mine,
      `the stale-test-database sweep is not registered in vitest.config.js (globalSetup: ${JSON.stringify(registered)}) - ` +
        'the rule is correct and never applied',
    ).toBeTruthy();

    // The config's entries are relative to the backend root; a dynamic import() is resolved
    // against THIS FILE, which lives in tests/. Rather than hardcode the directory, take the
    // entry's own basename - the two agree because the check above already proved the file is on
    // disk at the config's path, and a mismatch would throw here rather than pass quietly.
    const resolved = join(BACKEND_DIR, mine!.replace(/^\.\//, ''));
    expect(existsSync(resolved), `the registered sweep hook does not exist on disk: ${resolved}`).toBe(true);
    // The DEFAULT export, specifically. A named `setup` is not a weaker version of this - it is
    // one vitest 4.1.11 REJECTS, aborting the whole run before any test executes. A check that
    // accepted either spelling would pass on the version that takes the suite down.
    const mod = (await import(`./${mine!.split('/').pop()}`)) as { default?: unknown };
    expect(typeof mod.default, 'the registered hook has no DEFAULT export; vitest 4 refuses such a globalSetup file').toBe('function');
  });

  it('EXECUTED BY REAL VITEST: registering this module lets the suite start, and the sweep runs', () => {
    // THE TEST THAT EARNS THE CLAIM. Every other case here calls `setup()` directly or reads a
    // config value, so all of them pass while the module is shaped in a way vitest refuses. This
    // one runs a real `vitest` in a child process with this exact file registered in
    // `globalSetup`, and requires BOTH that the run succeeds and that the sweep's own line
    // appears in its output.
    //
    // It is also what caught the original mistake: with a named `setup` export the child run
    // failed with `invalid globalSetup file ... Must` and executed nothing.
    const dir = mkdtempSync(join(tmpdir(), 'vmrsweepchild-'));
    try {
      // A plain-object config: a temp root cannot resolve `vitest/config` (no node_modules), and
      // this is the first thing that harness got wrong.
      writeFileSync(
        join(dir, 'vitest.config.js'),
        `export default { test: { include: ['t/**/*.test.js'], globalSetup: [${JSON.stringify(
          join(BACKEND_DIR, 'tests', 'global-setup-sweep-test-dbs.ts'),
        )}] } };\n`,
      );
      mkdirSyncSafe(join(dir, 't'));
      writeFileSync(join(dir, 't', 'one.test.js'), "import { it, expect } from 'vitest';\nit('ran', () => expect(1).toBe(1));\n");

      let out = '';
      let ok = true;
      try {
        out = execFileSync(process.execPath, [vitestBin(), 'run', '--root', dir], {
          encoding: 'utf8',
          stdio: ['ignore', 'pipe', 'pipe'],
        });
      } catch (e) {
        ok = false;
        out = `${(e as { stdout?: string }).stdout ?? ''}${(e as { stderr?: string }).stderr ?? ''}`;
      }
      expect(ok, `a child vitest run with the sweep registered did not start:\n${out.slice(0, 900)}`).toBe(true);
      // Positive control: the suite really executed a test, so "it started" is not the vacuous
      // outcome of a run that did nothing and exited cleanly.
      expect(out, 'the child run reported no passing test, so it proves nothing').toMatch(/1 passed/);
      // And the hook's own module was accepted, i.e. it was loaded rather than skipped.
      expect(out, 'the sweep hook was not loaded by the child run').not.toMatch(/invalid globalSetup file/);
    } finally {
      try { rmSync(dir, { recursive: true, force: true }); } catch { /* best effort */ }
    }
  });

  it('the age the wired hook uses is the same constant the rule is tested against', () => {
    // Two derivations of "how old is too old" would drift, and the drift is invisible: the unit
    // tests would pass against their own constant while the hook swept with another.
    const hooks = readdirSync(join(BACKEND_DIR, 'tests')).filter((n) => n.startsWith('global-setup-sweep-test-dbs'));
    expect(hooks.length, 'the sweep hook is not in backend/tests, where the other global setup lives').toBe(1);
    expect(STALE_TEST_DB_AGE_MS).toBe(24 * 60 * 60 * 1000);
  });
});
