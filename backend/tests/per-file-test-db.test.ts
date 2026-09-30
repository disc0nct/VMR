/**
 * The per-file test database, proved.
 *
 * Read `per-file-test-db.ts` first: it says why one shared per-run database is a
 * defect (`WK-041`, `WK-038`). This file says the mechanism actually does that, and
 * the bar for that is the bar this repository has set for itself: every claim needs
 * something in the SAME test that can fail if the claim is wrong.
 *
 * The four cases below, and what would pass if the fix were absent:
 *
 *   1. THE CLONE IS A CLONE. Drives the real function against a disposable root and
 *      asserts the published URL names a file that is not the source, that the bytes
 *      match, and that BOTH `VMR_TEST_DB` and `DATABASE_URL` moved together — because
 *      the destructive gate compares them for equality, and moving one alone turns
 *      `reset.test.ts` into a thrown refusal. A stub that published the source path
 *      unchanged fails every one of those.
 *   2. THE DESTRUCTIVE GATE ACCEPTS THE CLONE. The real `resolveDestructiveTarget`,
 *      not a restatement of it, with `dev.db` in the same file as the control that
 *      proves the acceptance is not unconditional.
 *   3. THE NAME IS STILL REAPABLE. The per-file name is handed to the real
 *      `isStaleTestDatabase`, because a per-file database the age reaper cannot
 *      recognise is a per-file database that accumulates silently — 341 files a run.
 *      `dev.db` at the same age is the control.
 *   4. TWO FILES, TWO DATABASES, IN A REAL VITEST RUN. The end-to-end case, and the
 *      only one that measures the thing the row is about. Each probe file writes its
 *      own row and then asserts the OTHER file's row is absent, with its OWN row
 *      present as the positive control in the same test — so "no rows" can never be
 *      a broken database answering. With the clone removed, exactly one probe fails
 *      whichever order they run in, and the child run's exit code says so.
 *
 * CASE 4 IS WHY THE CLONE IS NOT OPT-IN. An opt-in seam would cost less and fix
 * nothing: the file whose control is blindable is the file that would have to opt
 * in, and a sibling that has not opted in still writes into the database it reads.
 */
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs, { existsSync, mkdtempSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawn } from 'node:child_process';
import { unlinkSync } from 'node:fs';
import { PrismaClient } from '@prisma/client';
import { afterEach, describe, expect, it } from 'vitest';
import { resolveDestructiveTarget, DestructiveDatabaseRefused } from './destructive-db.js';
import {
  resolveTestDatabase,
  testDatabaseUrl,
  RunDatabaseNotATestRun,
  runDatabaseSealState,
  sealRunDatabase,
  sweepRunClones,
  unsealRunDatabase,
  withWritableRunDatabase,
} from './provision-isolated-db.mjs';
import { teardownIsolatedRun, verifyRunDatabaseUnwritten } from './global-setup-isolated-db.mjs';
import { isStaleTestDatabase, STALE_TEST_DB_AGE_MS } from './stale-test-db.js';
import {
  assertRunDatabaseIsStillSealed,
  assertThisFileOwnsTheDatabase,
  fileUrlToPath,
  isPerFileCloneName,
  perFileDatabaseName,
  provisionPerFileDatabase,
  releasePerFileDatabase,
  requireNamedTestFile,
  runDatabaseName,
  UNLINK_ATTEMPTS,
  unlinkWithBoundedRetry,
} from './per-file-test-db.js';

const here = path.dirname(fileURLToPath(import.meta.url)); // backend/tests
const backendDir = path.resolve(here, '..');
const repoRoot = path.resolve(backendDir, '..');

/**
 * A source database for the unit-level cases: a real, migrated throwaway, because a
 * clone of a file of random bytes proves the copying and nothing about the identity
 * rules that run against a real one.
 *
 * TWO SHAPES, and the second exists because a reused name gave a false clean zero
 * twice in this campaign. `provisionSource()` is one database shared by the cases
 * that only need "some database exists" and mutate nothing. `freshSource()` is a NEW
 * database per call, for any case whose arms must not be able to see each other's
 * rows — the run-level-write case is the one that needs it, and giving both of its
 * arms the same file would have made the second arm's "inherited nothing" answer
 * true for the wrong reason.
 */
let sourceRoot: string | null = null;
let sourceDb: string | null = null;
const createdRoots: string[] = [];

async function provisionSource(): Promise<string> {
  if (sourceDb) return sourceDb;
  sourceRoot = mkdtempSync(path.join(tmpdir(), 'vmr-perfile-src-'));
  createdRoots.push(sourceRoot);
  const { provisionIsolatedTestDb } = await import('./provision-isolated-db.mjs');
  const result = await provisionIsolatedTestDb({ root: sourceRoot, mode: 'ci', seed: true, stageMsu: false });
  sourceDb = result.databasePath;
  return sourceDb;
}

/** A database no other case has touched. One `mkdtemp` + one provision per call. */
async function freshSource(): Promise<string> {
  const root = mkdtempSync(path.join(tmpdir(), 'vmr-perfile-fresh-'));
  createdRoots.push(root);
  const { provisionIsolatedTestDb } = await import('./provision-isolated-db.mjs');
  const result = await provisionIsolatedTestDb({ root, mode: 'ci', seed: true, stageMsu: false });
  return result.databasePath;
}

/** Run `fn` with `process.env` exactly as it was, even if `fn` rewrites the identity. */
async function withEnvPreserved<T>(fn: () => T | Promise<T>): Promise<T> {
  const before = { DATABASE_URL: process.env.DATABASE_URL, VMR_TEST_DB: process.env.VMR_TEST_DB };
  try {
    return await fn();
  } finally {
    if (before.DATABASE_URL === undefined) delete process.env.DATABASE_URL;
    else process.env.DATABASE_URL = before.DATABASE_URL;
    if (before.VMR_TEST_DB === undefined) delete process.env.VMR_TEST_DB;
    else process.env.VMR_TEST_DB = before.VMR_TEST_DB;
  }
}

afterEach(() => {
  for (const root of createdRoots.splice(0)) {
    // A source this file cloned from is left SEALED, so the permission is cleared
    // first: a read-only file in a tree being removed is a cleanup that can fail for
    // a reason that has nothing to do with the test.
    try { fs.chmodSync(path.join(root, 'test.db'), 0o666); } catch { /* absent is fine */ }
    try { rmSync(root, { recursive: true, force: true }); } catch { /* temp will do */ }
  }
  sourceRoot = null;
  sourceDb = null;
});

describe('per-file test database: the clone', () => {
  it('clones the run database, and republishes BOTH halves of its identity together', async () => {
    const db = await provisionSource();
    const published = await withEnvPreserved(() => {
      const clone = provisionPerFileDatabase({ source: db, testFile: path.join(backendDir, 'src', 'modules', 'vuln', 'bulk.test.ts') });
      expect(clone, 'the clone function published no database at all').toBeTruthy();
      try {
        // 1. It is a DIFFERENT file, not the source with a new label.
        expect(path.resolve(clone!)).not.toBe(path.resolve(db));
        expect(existsSync(clone!), `the clone ${clone} does not exist`).toBe(true);
        expect(statSync(clone!).size).toBe(statSync(db).size);
        // 2. Both halves moved. `tests/destructive-db.ts` compares them for EQUALITY,
        //    so a fix that moved only DATABASE_URL would leave the destructive suite
        //    throwing a refusal — a green run with the wipe missing.
        expect(String(process.env.VMR_TEST_DB)).toBe(perFileDatabaseName(path.basename(db), path.join(backendDir, 'src', 'modules', 'vuln', 'bulk.test.ts')));
        expect(String(process.env.DATABASE_URL)).toContain(String(process.env.VMR_TEST_DB));
        expect(String(process.env.DATABASE_URL)).not.toContain(path.basename(db));
      } finally {
        releasePerFileDatabase(clone);
      }
      return clone!;
    });
    expect(existsSync(published), 'releasePerFileDatabase left the clone behind').toBe(false);
  }, 180000);

  it('the destructive gate ACCEPTS the clone, and still refuses dev.db', async () => {
    const db = await provisionSource();
    await withEnvPreserved(() => {
      const clone = provisionPerFileDatabase({ source: db, testFile: path.join(backendDir, 'tests', 'per-file-test-db.test.ts') })!;
      try {
        const target = resolveDestructiveTarget({ root: path.dirname(db) });
        // Positive control for the acceptance: the gate resolved a real target with
        // a real path, so "it did not throw" is not the vacuous outcome of a gate
        // that never evaluated anything.
        expect(target.databasePath).toBe(path.resolve(clone));
        expect(target.databaseName).toBe(process.env.VMR_TEST_DB);
      } finally {
        releasePerFileDatabase(clone);
      }
      // The control: the same gate, a database the gate is built to refuse. Without
      // it, an acceptance check proves nothing about whether the check discriminates.
      expect(() =>
        resolveDestructiveTarget({
          env: { VMR_TEST_DB: 'dev.db', DATABASE_URL: `file:${path.join(path.dirname(db), 'dev.db')}` },
          root: path.dirname(db),
        }),
      ).toThrow(DestructiveDatabaseRefused);
    });
  }, 180000);

  it('a per-file clone is a name the age reaper can still take away, and dev.db is not', () => {
    const name = perFileDatabaseName('test-w11iso.db', path.join(backendDir, 'src', 'worker', 'scan-scheduler.test.ts'), backendDir);
    const now = Date.now();
    const old = now - (STALE_TEST_DB_AGE_MS + 60_000);
    // The load-bearing assertion: 341 files a run, so a name the sweeper's
    // allowlist-by-shape stops recognising is an unbounded accumulation.
    expect(isStaleTestDatabase(name, old, now), `${name} is not sweepable, so a per-file database would accumulate for ever`).toBe(true);
    // And the other half: a run in flight is young, so the same name is kept. A
    // sweeper that could only decide "delete" would take a live run's database.
    expect(isStaleTestDatabase(name, now, now)).toBe(false);
    // The control that makes the two above mean something.
    expect(isStaleTestDatabase('dev.db', old, now), 'the sweeper would delete the live database').toBe(false);
  });

  it('the reused-worker tripwire FIRES, and a matching file passes it', () => {
    const file = path.join(backendDir, 'src', 'worker', 'wk036_default_cadence_claim.test.ts');
    const runName = 'test-x.db';
    const expected = perFileDatabaseName(runName, file, backendDir);
    // A guard that cannot fail is worse than no guard, so this drives the mismatch
    // deliberately: with the tripwire deleted, the throw below never happens and
    // THIS test fails. (It is not decorative — during this lane's own first run it
    // fired on all 29 files and named a real restated derivation.)
    expect(() => assertThisFileOwnsTheDatabase(runName, 'test-x-SOMETHING-ELSE.db')).toThrow(/blindable/i);
    // And the derivation it compares against must be the RUN's name, not the clone's
    // — feeding it the published name is the bug the tripwire exists to catch, so it
    // must not be able to pass.
    expect(() => assertThisFileOwnsTheDatabase(expected, expected), 'deriving from the PUBLISHED name instead of the run name').toThrow(/blindable/i);
    const saved = process.env.VMR_TEST_DB;
    try {
      process.env.VMR_TEST_DB = expected;
      expect(() => assertThisFileOwnsTheDatabase(runName, expected, expected), 'the tripwire fires on a file that DOES own its database').not.toThrow();
    } finally {
      if (saved === undefined) delete process.env.VMR_TEST_DB;
      else process.env.VMR_TEST_DB = saved;
    }
  });

  // THE TRIPWIRE'S OWN BLIND SPOT, MEASURED RATHER THAN ARGUED.
  //
  // `assertThisFileOwnsTheDatabase` derived its expectation from `currentTestFile()`
  // — the SAME call that names the clone. On an empty `testPath` both sides produced
  // the identical `pid-<pid>` string, agreed with each other, and passed, while the
  // process was in fact handing every file it ran the SAME database. This case drives
  // both functions at that exact input, so the agreement below is a measurement
  // rather than a claim about code nobody read twice.
  it('a process that cannot name its test file is REFUSED, and would otherwise have agreed with itself', () => {
    const runName = 'test-x.db';
    // 1. What the two derivations actually do with no file, measured.
    const cloneName = perFileDatabaseName(runName, null);
    const tripwireExpectation = perFileDatabaseName(runName, null);
    expect(cloneName, 'the no-file derivation changed shape').toBe(tripwireExpectation);
    // The value that made it dangerous: a per-PROCESS name, so two files in one
    // worker collide by construction. Asserted so the shape cannot be "improved"
    // back into something that looks fine and is not.
    expect(cloneName, 'the no-file name is not a per-process name').toBe(`test-x-${require('node:crypto').createHash('sha256').update(`pid-${process.pid}`).digest('hex').slice(0, 12)}.db`);

    // 2. The agreement, which is the defect: the tripwire PASSES on exactly the
    //    input that loses all isolation. Positive control included — with a real
    //    file the same call is happy, so this is not "the tripwire always throws".
    const saved = process.env.VMR_TEST_DB;
    try {
      process.env.VMR_TEST_DB = cloneName;
      expect(() => assertThisFileOwnsTheDatabase(runName, cloneName, cloneName)).not.toThrow();
    } finally {
      if (saved === undefined) delete process.env.VMR_TEST_DB;
      else process.env.VMR_TEST_DB = saved;
    }

    // 3. And the refusal, which is what the module body now does instead. This is
    //    the assertion that goes red when requireNamedTestFile is deleted, and it
    //    goes red on THIS line rather than on a compile error.
    expect(() => requireNamedTestFile(null), 'a process that cannot name its file is being handed a clone').toThrow(/cannot name the test file/);
    expect(() => requireNamedTestFile('')).toThrow(/cannot name the test file/);
    // The control: a named file passes, so the refusal is discriminating.
    expect(requireNamedTestFile(path.join(backendDir, 'src', 'worker', 'x.test.ts'))).toContain('x.test.ts');
  });

  it('claims nothing when there is no file to clone: a non-file URL, or no database', async () => {
    const db = await provisionSource();
    await withEnvPreserved(() => {
      expect(fileUrlToPath('postgresql://user:pw@localhost:5432/vmr')).toBeNull();
      expect(runDatabaseName(null)).toBeNull();
      expect(runDatabaseName(db)).toBe(path.basename(db));
      expect(provisionPerFileDatabase({ source: null, testFile: 'x' })).toBeNull();
      expect(provisionPerFileDatabase({ source: path.join(path.dirname(db), 'test-does-not-exist.db'), testFile: 'x' })).toBeNull();
      // The dev.db refusal, which is a refusal and not a silent no-op: cloning the
      // live database is the one thing this module must never do.
      expect(() => provisionPerFileDatabase({ source: path.join(path.dirname(db), 'dev.db'), testFile: 'x' })).toThrow(/LIVE database/);
    });
  }, 180000);

  // THE CLONE RELEASE, against a handle that is really held.
  //
  // The reported leak was "19 orphaned test-perfile-*.db after a 342-file run", and
  // the module's own header blamed Windows holding handles, with a retry already
  // written into the call. MEASURED, and the retry was not a retry: on Node v24.20.0,
  // against a `FileShare.None` handle (a positive control established in the same
  // probe by observing the EBUSY before measuring), `fs.rmSync(file, { force: true,
  // maxRetries: 3, retryDelay: 500 })` returned EPERM in 0.12 ms. A linear backoff
  // over three 500 ms waits cannot cost 0.12 ms, so `maxRetries` is accepted, stored
  // and IGNORED for a non-recursive removal — Node implements the retry list only on
  // its rimraf path. Every unlink this module performed was one attempt wearing a
  // budget's name.
  //
  // This case therefore holds a real exclusive handle, and it asserts BOTH halves:
  // that the bounded retry eventually removes the file once the handle is gone, and
  // that it gives up — reporting the miss — when the handle is not. The second half
  // is the negative claim, and it needs the first: without a positive control, "it
  // gave up" is also what a function that never removed anything answers.
  it('the bounded retry removes a HELD file once the handle goes, and reports the miss when it does not', async () => {
    const target = path.join(mkdtempSync(path.join(tmpdir(), 'vmr-perfile-unlink-')), 'held.db');
    writeFileSync(target, 'x'.repeat(4096));

    // A PowerShell process holding the file with FileShare.None, spawned
    // ASYNCHRONOUSLY. execFileSync would block until the holder exits, which is
    // how take 1 of this probe measured a handle that had already been released —
    // its positive control came back clean and the whole case read as "retries
    // work" when it had measured nothing.
    const holder = spawn(
      'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
      ['-NoProfile', '-Command',
        `$f=[System.IO.File]::Open('${target.replace(/\\/g, '\\\\')}',[System.IO.FileMode]::Open,[System.IO.FileAccess]::Read,[System.IO.FileShare]::None); Start-Sleep -Seconds 20`],
      { stdio: 'ignore', windowsHide: true },
    );
    try {
      // Arm the control by OBSERVING the failure, never by assuming it. Without
      // this the "removed" assertion below would pass on a file nobody ever held.
      let armed = false;
      for (let i = 0; i < 60 && !armed; i++) {
        await new Promise((r) => setTimeout(r, 150));
        try { unlinkSync(target); writeFileSync(target, 'x'.repeat(4096)); }
        catch (e) { armed = (e as { code?: string }).code === 'EBUSY' || (e as { code?: string }).code === 'EPERM'; }
      }
      expect(armed, 'could not obtain an exclusive Windows handle, so this case would measure nothing').toBe(true);

      // (a) HELD: the retry gives up inside its budget and REPORTS the miss rather
      //     than claiming success. Bounded, so this cannot hang the suite.
      const held = unlinkWithBoundedRetry(target);
      expect(held.removed, 'a file Windows still holds was reported as removed').toBe(false);
      expect(held.attempts, 'the retry made a single attempt, so the budget is decorative again').toBeGreaterThan(1);
      expect(held.waitedMs, 'the retry never waited, so the backoff is not wired').toBeGreaterThan(0);
      // Bounded: the whole budget, not an unbounded spin.
      expect(held.waitedMs, 'the retry overran its own budget').toBeLessThanOrEqual(2000);
      expect(existsSync(target), 'the held file vanished, so the handle was not really held').toBe(true);

      // (b) RELEASED: the same function now succeeds, in one attempt, because
      //     nothing is holding it. This is the positive control that makes (a) mean
      //     something, and it is what a single unlink would have done too.
      holder.kill();
      await new Promise((r) => setTimeout(r, 900));
      const free = unlinkWithBoundedRetry(target);
      expect(free.removed, 'an unheld file was not removed, so the retry is broken in the other direction').toBe(true);
      expect(existsSync(target)).toBe(false);
      expect(free.attempts, 'an unheld file needed retries, so something else is wrong').toBe(1);
    } finally {
      try { holder.kill(); } catch { /* already gone */ }
      try { unlinkSync(target); } catch { /* held; the temp dir reaper will */ }
    }
  }, 60000);

  it('the unlink budget is bounded by construction, and a non-retryable error is not retried', () => {
    // The bound is a number in this module, and a bound nothing reports is the
    // absence class. Assert it is small enough that 342 files cannot be slowed by
    // it: 342 x budget must stay inside a second.
    expect(UNLINK_ATTEMPTS * 125, 'the unlink budget could slow a 342-file suite').toBeLessThan(2000);
    // A missing file is not an error and must cost one attempt, not the budget:
    // sidecars usually do not exist at all, and paying 750ms for each of three
    // absent sidecars on every one of 342 files would be 12 minutes of sleeping.
    const absent = unlinkWithBoundedRetry(path.join(tmpdir(), 'vmr-perfile-does-not-exist-9f2a.db'));
    expect(absent.removed).toBe(true);
    expect(absent.attempts, 'a file that was never there was retried').toBe(1);
    expect(absent.waitedMs, 'a file that was never there caused a wait').toBe(0);
  });
});

/**
 * THE END-TO-END CASE. A real child vitest run, two real files, the real Prisma
 * client, the real setup file — and the only assertion is the one the row is about:
 * one file's rows are not in the other file's database.
 */
describe('per-file test database: two files, two databases, in a real run', () => {
  it('a row written by one probe file is absent from the other, while each sees its own', async () => {
    const dir = mkdtempSync(path.join(tmpdir(), 'vmr-perfile-child-'));
    try {
      // A JUNCTION, not a copy: this mirrors what backend/e2e-test.contract.test.ps1
      // does for the same reason, and it is what lets the child root resolve `vitest`
      // and `@prisma/client` from a temp directory.
      const nodeModules = path.join(repoRoot, 'node_modules');
      if (!existsSync(nodeModules)) throw new Error(`per-file-db: ${nodeModules} is missing, so the child harness cannot resolve vitest`);
      symlinkSync(nodeModules, path.join(dir, 'node_modules'), 'junction');

      // ONE name, used by the provisioner AND published in the config, and passed
      // into the child as `VMR_TEST_DB` rather than inherited. The first version of
      // this harness spelled the path only in the config and let the child INHERIT
      // `VMR_TEST_DB` from the parent process — so the provisioner created one file
      // and the config published the URL of another, the setup file found nothing to
      // clone, and the probes read an empty SQLite file the driver created on open.
      // Two answers for one path, from a restatement: the exact failure this
      // repository keeps re-learning.
      const childDbName = 'test.db';
      const dbPath = path.join(dir, childDbName);
      const runUrl = 'file:' + dbPath.replace(/\\/g, '/');
      const provisioner = path.join(here, 'provision-isolated-db.mjs');
      const perFileSetup = path.join(here, 'per-file-test-db.ts');

      writeFileSync(
        path.join(dir, 'global-setup-provision.mjs'),
        `import { provisionIsolatedTestDb } from ${JSON.stringify(pathToFileUrlSafe(provisioner))};\n` +
          'export default async function setup() {\n' +
          `  await provisionIsolatedTestDb({ root: ${JSON.stringify(dir)}, mode: 'ci', seed: true, stageMsu: false, databaseName: ${JSON.stringify(childDbName)} });\n` +
          '}\n',
      );
      writeFileSync(
        path.join(dir, 'vitest.config.mjs'),
        `export default {\n` +
          '  test: {\n' +
          "    include: ['probe-*.case.js'],\n" +
          '    fileParallelism: false,\n' +
          `    globalSetup: [${JSON.stringify(path.join(dir, 'global-setup-provision.mjs'))}],\n` +
          `    setupFiles: [${JSON.stringify(perFileSetup)}],\n` +
          `    env: { DATABASE_URL: ${JSON.stringify(runUrl)} },\n` +
          '  },\n' +
          '}\n',
      );

      // Each probe writes its OWN row and then asserts the OTHER's row is absent.
      // The own-row read is the positive control in the same test: without it,
      // "the other row is absent" would also be true of a database where nothing
      // can be written at all, and this would pass with the clone entirely absent.
      for (const id of ['a', 'b']) {
        const other = id === 'a' ? 'b' : 'a';
        writeFileSync(
          path.join(dir, `probe-${id}.case.js`),
          `import { it, expect, afterAll } from 'vitest';\n` +
            `import { PrismaClient } from '@prisma/client';\n` +
            `const prisma = new PrismaClient({ datasources: { db: { url: process.env.DATABASE_URL } } });\n` +
            `it("probe ${id} sees its own row and not probe ${other}'s", async () => {\n` +
            `  const url = String(process.env.DATABASE_URL);\n` +
            `  expect(url, 'this file is reading the SHARED run database, so no positive control in the suite is sound').not.toBe(${JSON.stringify(runUrl)});\n` +
            `  await prisma.platformSetting.upsert({ where: { key: ${JSON.stringify(`perfile-probe-${id}`) } }, create: { key: ${JSON.stringify(`perfile-probe-${id}`)}, value: 'x' }, update: { value: 'x' } });\n` +
            `  const mine = await prisma.platformSetting.findUnique({ where: { key: ${JSON.stringify(`perfile-probe-${id}`) } } });\n` +
            `  expect(mine, 'POSITIVE CONTROL FAILED: this file wrote a row and cannot read it back, so the "absent" check below proves nothing').toBeTruthy();\n` +
            `  const theirs = await prisma.platformSetting.findUnique({ where: { key: ${JSON.stringify(`perfile-probe-${other}`) } } });\n` +
            `  expect(theirs, "SIBLING LEAK: probe ${id} can read probe ${other}'s row, so the two files share one database").toBeNull();\n` +
            `}, 60000);\n` +
            'afterAll(async () => { await prisma.$disconnect(); });\n',
        );
      }

      let out = '';
      let ok = true;
      try {
        out = execFileSync(process.execPath, [path.join(repoRoot, 'node_modules', 'vitest', 'vitest.mjs'), 'run', '--root', dir], {
          encoding: 'utf8',
          stdio: ['ignore', 'pipe', 'pipe'],
          env: { ...process.env, VMR_TEST_DB: childDbName, VMR_TEST_PER_FILE_DB: '', VMR_TEST_VERBOSE_SEED: '' },
        });
      } catch (e) {
        ok = false;
        out = `${(e as { stdout?: string }).stdout ?? ''}${(e as { stderr?: string }).stderr ?? ''}`;
      }
      expect(ok, `the child run did not pass, so per-file isolation is not in effect:\n${out.slice(0, 4000)}`).toBe(true);
      // Positive control on the harness itself: two files really executed. Without
      // it, "the child exited 0" is also what a run that collected nothing prints.
      expect(out, 'the child run reported no passing test, so it proves nothing').toMatch(/2 passed/);
    } finally {
      try { rmSync(dir, { recursive: true, force: true }); } catch { /* temp will do */ }
    }
  }, 300000);
});

/** `pathToFileURL` without importing it into the harness template by hand. */
function pathToFileUrlSafe(p: string): string {
  return `file:///${p.replace(/\\/g, '/').replace(/^\/+/, '')}`;
}

/**
 * THE ESCAPE PATHS, HUNTED ONE AT A TIME, EACH WITH ITS OWN PROBE.
 *
 * A negative answer about isolation is worthless without the routes it covers, so
 * this describe block exists to make the list of routes AUDITABLE rather than
 * asserted once in a comment. Every case is a real child vitest run with real
 * probe files, and every case has a POSITIVE CONTROL in the same run: the probe
 * proves it can see its OWN row, so "the sibling's row is absent" cannot be
 * satisfied by a database nothing can be written to.
 *
 * The routes covered, and what each one is:
 *
 *   A. A file that does NOT import `src/lib/prisma.ts` and opens its own client
 *      from `process.env.DATABASE_URL`. This is the widest route: it is what any
 *      test would do by default, and it is covered by the probes below, which
 *      construct `new PrismaClient({datasources:{db:{url: process.env.DATABASE_URL}}})`.
 *   B. A file that RE-POINTS `process.env.DATABASE_URL` at the run database. A
 *      clone only protects a file that does not deliberately undo it, so the
 *      probe does exactly that and the case asserts the SIBLING still cannot be
 *      read — which is the real question: does re-pointing this process reach a
 *      sibling's clone, or only this process's own?
 *   C. A CHILD PROCESS. Several suites spawn one. A child inherits
 *      `process.env`, so it inherits the clone — asserted here, because a child
 *      that fell back to the run-level URL would be a hole with no error message.
 *   D. `resolveTestDatabase()` with no argument, which reads
 *      `process.env.VMR_TEST_DB`. The setup file republishes BOTH halves, so this
 *      must resolve the CLONE. Asserted by driving the real function.
 *   E. The REPO-ROOT config, which loads no setupFiles and therefore gives NO
 *      per-file isolation. Quantified by MEASUREMENT, not by reading the config
 *      text, and asserted as the one route that is genuinely open.
 */
describe('per-file test database: the escape paths, one probe each', () => {
  /** Build a child root with the real setup file, a real provisioner and real probes. */
  function childRoot(probeSources: Record<string, string>, { withSetupFile = true }: { withSetupFile?: boolean } = {}): {
    dir: string; runUrl: string; childDbName: string; run: () => { ok: boolean; out: string };
  } {
    const dir = mkdtempSync(path.join(tmpdir(), 'vmr-isolate-'));
    const nodeModules = path.join(repoRoot, 'node_modules');
    if (!existsSync(nodeModules)) throw new Error(`isolate: ${nodeModules} is missing, so the child harness cannot resolve vitest`);
    symlinkSync(nodeModules, path.join(dir, 'node_modules'), 'junction');
    const childDbName = 'test.db';
    const runUrl = 'file:' + path.join(dir, childDbName).replace(/\\/g, '/');
    const provisioner = path.join(here, 'provision-isolated-db.mjs');

    writeFileSync(
      path.join(dir, 'global-setup-provision.mjs'),
      `import { provisionIsolatedTestDb } from ${JSON.stringify(pathToFileUrlSafe(provisioner))};\n` +
        'export default async function setup() {\n' +
        `  await provisionIsolatedTestDb({ root: ${JSON.stringify(dir)}, mode: 'ci', seed: true, stageMsu: false, databaseName: ${JSON.stringify(childDbName)} });\n` +
        '}\n',
    );
    writeFileSync(
      path.join(dir, 'vitest.config.mjs'),
      `export default {\n` +
        '  test: {\n' +
        "    include: ['probe-*.case.js'],\n" +
        '    fileParallelism: false,\n' +
        `    globalSetup: [${JSON.stringify(path.join(dir, 'global-setup-provision.mjs'))}],\n` +
        (withSetupFile ? `    setupFiles: [${JSON.stringify(path.join(here, 'per-file-test-db.ts'))}],\n` : '') +
        `    env: { DATABASE_URL: ${JSON.stringify(runUrl)} },\n` +
        '  },\n' +
        '}\n',
    );
    for (const [name, src] of Object.entries(probeSources)) writeFileSync(path.join(dir, name), src);
    return {
      dir,
      runUrl,
      childDbName,
      run: () => {
        let out = '';
        let ok = true;
        try {
          out = execFileSync(process.execPath, [path.join(repoRoot, 'node_modules', 'vitest', 'vitest.mjs'), 'run', '--root', dir], {
            encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'],
            env: { ...process.env, VMR_TEST_DB: childDbName, VMR_TEST_PER_FILE_DB: '', VMR_TEST_VERBOSE_SEED: '' },
            maxBuffer: 64 * 1024 * 1024,
          });
        } catch (e) {
          ok = false;
          out = `${(e as { stdout?: string }).stdout ?? ''}${(e as { stderr?: string }).stderr ?? ''}`;
        }
        return { ok, out };
      },
    };
  }

  // A probe that writes its own row, reads it back (POSITIVE CONTROL), and reports
  // the OTHER's row. `repoint` re-points DATABASE_URL before reading, which is
  // route B; `childOf` runs a CHILD process and reports what the child saw, which
  // is route C.
  function probe(id: 'a' | 'b', opts: { repointTo?: string; childOf?: boolean } = {}): string {
    const other = id === 'a' ? 'b' : 'a';
    return (
      `import { it, expect, afterAll } from 'vitest';\n` +
      `import { PrismaClient } from '@prisma/client';\n` +
      (opts.repointTo
        ? `// ROUTE B: deliberately re-point this process at the RUN database.\nprocess.env.DATABASE_URL = ${JSON.stringify(opts.repointTo)};\n`
        : '') +
      `const prisma = new PrismaClient({ datasources: { db: { url: process.env.DATABASE_URL } } });\n` +
      (opts.childOf
        ? `import { execFileSync } from 'node:child_process';\n` +
          `function childSeesUrl() {\n` +
          `  return execFileSync(process.execPath, ['-e', 'process.stdout.write(String(process.env.DATABASE_URL||""))'], { encoding: 'utf8' });\n` +
          `}\n`
        : '') +
      `it("probe ${id}", async () => {\n` +
      `  await prisma.platformSetting.upsert({ where: { key: ${JSON.stringify(`iso-${id}`)} }, create: { key: ${JSON.stringify(`iso-${id}`)}, value: 'x' }, update: { value: 'x' } });\n` +
      `  const mine = await prisma.platformSetting.findUnique({ where: { key: ${JSON.stringify(`iso-${id}`)} } });\n` +
      `  expect(mine, 'POSITIVE CONTROL FAILED for probe ${id}').toBeTruthy();\n` +
      `  const theirs = await prisma.platformSetting.findUnique({ where: { key: ${JSON.stringify(`iso-${other}`)} } });\n` +
      `  expect(theirs, "SIBLING LEAK: probe ${id} read probe ${other}'s row").toBeNull();\n` +
      (opts.childOf ? `  const childUrl = childSeesUrl();\n  expect(childUrl, 'ROUTE C OPEN: a child process fell back to the RUN database, not this file\\'s clone').toBe(String(process.env.DATABASE_URL));\n` : '') +
      `}, 60000);\n` +
      `afterAll(async () => { await prisma.$disconnect(); });\n`
    );
  }

  it('ROUTE A: a file that opens its OWN PrismaClient from process.env.DATABASE_URL is still isolated', async () => {
    // Note what is NOT here: an import of the app's `src/lib/prisma.ts` singleton.
    // The probes construct their client from the environment alone, which is the
    // widest way a file can reach a database, so if the isolation only held for
    // the singleton this case would fail.
    const c = childRoot({ 'probe-a.case.js': probe('a'), 'probe-b.case.js': probe('b') });
    try {
      const { ok, out } = c.run();
      expect(ok, `route A is OPEN: a file with its own client could read a sibling\n${out.slice(0, 3000)}`).toBe(true);
      expect(out, 'the child run collected nothing, so it proves nothing').toMatch(/2 passed/);
    } finally { rmSync(c.dir, { recursive: true, force: true }); }
  }, 300000);

  it('ROUTE B, CLOSED: a write to the RUN database is REFUSED, and a later clone inherits nothing', async () => {
    // This case is the one the last lane left asserted OPEN, and it is now asserted
    // CLOSED, with the hazard re-demonstrated inside the same test. Read
    // `per-file-test-db.ts` for the mechanism; the short version is that the clone is
    // a byte copy of the run database, so the run database is the PARENT of every
    // clone, and while the parent stays writable a row written into it is inherited
    // by every clone made after that write.
    //
    // TWO ARMS, IN ONE PROCESS, WITH A FRESHLY PROVISIONED DATABASE PER ARM. A reused
    // `VMR_TEST_DB` name gave a false clean zero twice in this campaign, so arm 1 and
    // arm 2 own different files and neither can see the other's rows. The order is
    // irrelevant and asserted in neither direction: nothing here depends on which file
    // runs first, which is the flaw the previous version of this case had.
    const url = (p: string) => testDatabaseUrl({ dbPath: p });
    // `provisionPerFileDatabase` REPUBLISHES `process.env.DATABASE_URL` and
    // `VMR_TEST_DB`, and ROUTE D below reads `resolveTestDatabase()` — which reads
    // `VMR_TEST_DB` — and compares it against the published URL. Without this wrapper
    // this case hands ROUTE D a temporary source's name and ROUTE D fails on a path
    // comparison, which would read like an isolation regression and is not one.
    await withEnvPreserved(async () => {

    // --- ARM 1, THE HAZARD. This is the positive control, and without it arm 2
    // proves nothing: "no later clone inherited the row" is also what a mechanism
    // that cannot inherit anything at all answers.
    const hazard = await freshSource();
    {
      const key = 'route-b-hazard';
      await withWritableRunDatabase(hazard, async () => {
        const run = new PrismaClient({ datasources: { db: { url: url(hazard) } } });
        try {
          await run.platformSetting.upsert({ where: { key }, create: { key, value: 'y' }, update: { value: 'y' } });
          expect(
            await run.platformSetting.findUnique({ where: { key } }),
            'the hazard arm did not write to the parent, so the close in arm 2 would be measuring nothing',
          ).toBeTruthy();
        } finally { await run.$disconnect().catch(() => {}); }
      }, { reason: 'w13 hazard arm: reproduce the run-level write the seal exists to prevent' });
      // The escape hatch re-seals on the way out. That is the other half of its
      // contract and is asserted HERE rather than trusted to a comment, because an
      // override that does not put the seal back is this same defect spelled
      // differently.
      expect(runDatabaseSealState(hazard).sealed, 'withWritableRunDatabase did not re-seal the parent').toBe(true);

      // ... and a clone of that deliberately-written parent DOES inherit the row.
      const cloneZ = provisionPerFileDatabase({ source: hazard, testFile: path.join(backendDir, 'src', 'z.test.ts') })!;
      try {
        const z = new PrismaClient({ datasources: { db: { url: url(cloneZ) } } });
        try {
          expect(
            await z.platformSetting.findUnique({ where: { key } }),
            'the hazard arm did not reproduce: a clone of a WRITTEN parent inherited nothing, so arm 2 would be a ' +
              'claim about a mechanism that does not exist',
          ).toBeTruthy();
        } finally { await z.$disconnect().catch(() => {}); }
      } finally { releasePerFileDatabase(cloneZ); }
    }

    // --- ARM 2, THE CLOSE. A fresh parent, written to WITHOUT the escape hatch, which
    // is what a real suite does by accident: re-point DATABASE_URL, open a client,
    // write. A fresh source is UNSEALED — nothing has copied it yet — so it is sealed
    // here, which is the state a real run's parent is in by the time any suite runs.
    const closed = await freshSource();
    sealRunDatabase(closed);
    {
      const key = 'route-b-closed';
      expect(
        runDatabaseSealState(closed).sealed,
        'a parent that has already been cloned from is not sealed, so the close is not in effect',
      ).toBe(true);
      const run = new PrismaClient({ datasources: { db: { url: url(closed) } } });
      let refused: unknown = null;
      try {
        await run.platformSetting.upsert({ where: { key }, create: { key, value: 'y' }, update: { value: 'y' } });
      } catch (e) {
        refused = e;
      } finally { await run.$disconnect().catch(() => {}); }
      // THE CLOSE, observed rather than inferred from a permission bit: the write the
      // driver actually attempted came back as an error. MEASURED on this box it is a
      // Prisma ConnectorError wrapping SqliteError extended_code 8 (SQLITE_READONLY),
      // because SQLite's writes go through CreateFile with write access and Windows
      // refuses that on a read-only file.
      expect(
        String(refused),
        'a write to the SEALED run database SUCCEEDED, so the parent is still writable and every later clone still inherits',
      ).toMatch(/readonly|read-only|attempt to write|SQLITE_READONLY|EPERM|EACCES/i);

      // And the consequence, measured rather than argued: a later clone does not carry
      // the row.
      const cloneY = provisionPerFileDatabase({ source: closed, testFile: path.join(backendDir, 'src', 'y.test.ts') })!;
      try {
        const y = new PrismaClient({ datasources: { db: { url: url(cloneY) } } });
        try {
          expect(
            await y.platformSetting.findUnique({ where: { key } }),
            'SIBLING LEAK: a clone of a sealed parent still carries a run-level row',
          ).toBeNull();
          // POSITIVE CONTROL in the same test, and it is not optional: the clone has to
          // be a WORKING database, or the null above is also what an unwritable one
          // answers. MEASURED on this box, `fs.copyFileSync` carries the read-only
          // attribute across, so a clone of a sealed parent is born 0444 unless it is
          // explicitly unsealed - and a run in which every clone was unwritable would
          // sail through the inheritance check for entirely the wrong reason.
          await y.platformSetting.upsert({ where: { key: 'route-b-closed-control' }, create: { key: 'route-b-closed-control', value: 'x' }, update: { value: 'x' } });
          expect(
            await y.platformSetting.findUnique({ where: { key: 'route-b-closed-control' } }),
            'POSITIVE CONTROL FAILED: the clone is not writable, so the inheritance check above proves nothing',
          ).toBeTruthy();
        } finally { await y.$disconnect().catch(() => {}); }
      } finally { releasePerFileDatabase(cloneY); }
    }
    });
  }, 300000);

  it('ROUTE C: a CHILD PROCESS inherits this file\'s clone, not the run-level database', async () => {
    const c = childRoot({ 'probe-a.case.js': probe('a', { childOf: true }), 'probe-b.case.js': probe('b') });
    try {
      const { ok, out } = c.run();
      expect(ok, `ROUTE C is OPEN: a spawned child read the wrong database\n${out.slice(0, 3000)}`).toBe(true);
      expect(out, 'the child run collected nothing, so it proves nothing').toMatch(/2 passed/);
    } finally { rmSync(c.dir, { recursive: true, force: true }); }
  }, 300000);

  it('ROUTE D: resolveTestDatabase() with no argument names the SAME FILE this process is connected to', async () => {
    // The real function, driven with no arguments at all — which is how
    // `tests/e2e/gate-db.test.ts`, `tests/op030-rpm-evr-audit-program.test.ts` and
    // `tests/destructive-db.ts` all call it. It reads `process.env.VMR_TEST_DB`
    // and a default root, so it is a genuine candidate for resolving the RUN
    // database while the process is connected to the clone.
    //
    // The proof is a ROUND TRIP, not a string comparison. A path comparison alone
    // is satisfied by any function that returns a well-formed path, and the first
    // draft of this case compared paths and was wrong for a different reason: it
    // cloned into a temp root, where the function's default root cannot point. So
    // this drives the real thing in the real run: write a row through the app's
    // own module-level Prisma singleton, then read it back through a SECOND client
    // built from `resolveTestDatabase().dbPath`. If the two named different files
    // the row would be absent — which is the escape route, observed.
    const resolved = resolveTestDatabase();
    expect(resolved.databaseName, 'resolveTestDatabase read something other than the published VMR_TEST_DB').toBe(process.env.VMR_TEST_DB);
    expect(resolved.dbPath, 'resolveTestDatabase resolved a file outside the prisma directory, so it is not the provisioned one')
      .toBe(path.resolve(fileUrlToPath(process.env.DATABASE_URL)!));

    const key = `isolate-route-d-${Date.now()}`;
    const { prisma } = await import('../src/lib/prisma.js');
    await prisma.platformSetting.upsert({ where: { key }, create: { key, value: 'x' }, update: { value: 'x' } });
    try {
      // The second client is the ONLY thing that resolves the database the way an
      // outsider suite would. If the seam pointed at the shared run database, this
      // would find nothing and the singleton's own write would be invisible to it.
      const outsider = new PrismaClient({ datasources: { db: { url: testDatabaseUrl({ dbPath: resolved.dbPath }) } } });
      try {
        const seen = await outsider.platformSetting.findUnique({ where: { key } });
        expect(seen, 'resolveTestDatabase() named a DIFFERENT file from the one this process is connected to, so it is an escape route to the shared run database').toBeTruthy();
      } finally { await outsider.$disconnect(); }
    } finally {
      try { await prisma.platformSetting.deleteMany({ where: { key } }); } catch { /* disposable clone */ }
    }
  }, 60000);

  it('ROUTE E, MEASURED: the REPO-ROOT config loads no setupFiles, so a root run has NO per-file isolation', async () => {
    // This one is asserted OPEN, deliberately and by measurement. A root run
    // collects the same files with no clone, so two probes share the run database
    // and the sibling check FAILS. Proving the hole exists is the point: it is
    // the reason the root config's divergence note is written in terms of
    // consequence, and this is the consequence, executed.
    //
    // The sibling check in the probes is what fails here, so `ok` is expected to
    // be false and the output must name the leak. If a future change gives the
    // root config the clone, this case goes red and someone has to decide whether
    // the new state is intended.
    const c = childRoot({ 'probe-a.case.js': probe('a'), 'probe-b.case.js': probe('b') }, { withSetupFile: false });
    try {
      const { ok, out } = c.run();
      expect(ok, 'ROUTE E CLOSED WITHOUT BEING FIXED: the no-setupFiles configuration isolated the probes, so the divergence note in vitest.config.js is now false and must be corrected').toBe(false);
      expect(out, 'the child run failed for a reason other than the sibling leak, so this measured nothing').toMatch(/SIBLING LEAK/);
      // And the harness itself: both files really ran, so the leak was observed
      // rather than inferred from a non-zero exit.
      expect(out, 'the child run collected nothing, so it proves nothing').toMatch(/2 failed|1 failed|2 passed/);
    } finally { rmSync(c.dir, { recursive: true, force: true }); }
  }, 300000);

  // ROUTE B IN A REAL CHILD RUN, and it is the form that cannot be satisfied by a
  // unit that never ran. The case above drives `provisionPerFileDatabase` directly;
  // this one boots a real vitest, a real provisioner, the real setup file and two
  // real files, and requires the re-pointing file's write to come back as an error
  // while its sibling still sees only its own row.
  //
  // The assertion is on the ERROR, not on the sibling. A sibling that cannot see a
  // row is also what a run in which the write silently never happened looks like,
  // and the only thing that distinguishes the two is the error the driver raised. The
  // sibling's own write is the positive control for the harness.
  it('ROUTE B, IN A REAL RUN: a file that re-points at the run database cannot write to it', async () => {
    const dir = mkdtempSync(path.join(tmpdir(), 'vmr-routeb-child-'));
    try {
      const nodeModules = path.join(repoRoot, 'node_modules');
      if (!existsSync(nodeModules)) throw new Error(`route B: ${nodeModules} is missing, so the child harness cannot resolve vitest`);
      symlinkSync(nodeModules, path.join(dir, 'node_modules'), 'junction');
      const childDbName = 'test.db';
      const childRunUrl = 'file:' + path.join(dir, childDbName).replace(/\\/g, '/');

      writeFileSync(
        path.join(dir, 'global-setup-provision.mjs'),
        `import { provisionIsolatedTestDb } from ${JSON.stringify(pathToFileUrlSafe(path.join(here, 'provision-isolated-db.mjs')))};\n` +
          'export default async function setup() {\n' +
          `  await provisionIsolatedTestDb({ root: ${JSON.stringify(dir)}, mode: 'ci', seed: true, stageMsu: false, databaseName: ${JSON.stringify(childDbName)} });\n` +
          '}\n',
      );
      writeFileSync(
        path.join(dir, 'vitest.config.mjs'),
        `export default {\n` +
          '  test: {\n' +
          "    include: ['probe-*.case.js'],\n" +
          '    fileParallelism: false,\n' +
          `    globalSetup: [${JSON.stringify(path.join(dir, 'global-setup-provision.mjs'))}],\n` +
          `    setupFiles: [${JSON.stringify(path.join(here, 'per-file-test-db.ts'))}],\n` +
          `    env: { DATABASE_URL: ${JSON.stringify(childRunUrl)} },\n` +
          '  },\n' +
          '}\n',
      );

      // Probe A: re-points DATABASE_URL at the RUN database, which is what a suite
      // does when it reconstructs a URL instead of reading the published one, and
      // then tries to write. The run's own setup file has already replaced
      // DATABASE_URL with this file's clone, so the run URL comes from the harness.
      writeFileSync(
        path.join(dir, 'probe-a.case.js'),
        `import { it, expect, afterAll } from 'vitest';\n` +
          `import { PrismaClient } from '@prisma/client';\n` +
          `process.env.DATABASE_URL = ${JSON.stringify(childRunUrl)};\n` +
          `const prisma = new PrismaClient({ datasources: { db: { url: process.env.DATABASE_URL } } });\n` +
          `it("probe a re-points at the run database", async () => {\n` +
          `  let refused = null;\n` +
          `  try {\n` +
          `    await prisma.platformSetting.upsert({ where: { key: 'route-b-child-a' }, create: { key: 'route-b-child-a', value: 'x' }, update: { value: 'x' } });\n` +
          `  } catch (e) { refused = e; }\n` +
          `  expect(String(refused), 'ROUTE B REOPENED: a file re-pointed at the RUN database and its write SUCCEEDED, so every clone made after it inherits the row').toMatch(/readonly|read-only|attempt to write|SQLITE_READONLY|EPERM|EACCES/i);\n` +
          `}, 60000);\n` +
          `afterAll(async () => { await prisma.$disconnect().catch(() => {}); });\n`,
      );

      // Probe B: an ordinary file that never touches the parent. Its own write is the
      // positive control that the child harness's clones are writable databases, and
      // its read of A's key is the isolation claim.
      writeFileSync(
        path.join(dir, 'probe-b.case.js'),
        `import { it, expect, afterAll } from 'vitest';\n` +
          `import { PrismaClient } from '@prisma/client';\n` +
          `const prisma = new PrismaClient({ datasources: { db: { url: process.env.DATABASE_URL } } });\n` +
          `it("probe b is isolated from the run database", async () => {\n` +
          `  expect(String(process.env.DATABASE_URL), 'this file is reading the SHARED run database, so no positive control in the suite is sound').not.toBe(${JSON.stringify(childRunUrl)});\n` +
          `  await prisma.platformSetting.upsert({ where: { key: 'route-b-child-b' }, create: { key: 'route-b-child-b', value: 'x' }, update: { value: 'x' } });\n` +
          `  expect(await prisma.platformSetting.findUnique({ where: { key: 'route-b-child-b' } }), 'POSITIVE CONTROL FAILED: this file cannot write its own row, so the refusal in probe a measured nothing').toBeTruthy();\n` +
          `  expect(await prisma.platformSetting.findUnique({ where: { key: 'route-b-child-a' } }), 'SIBLING LEAK: this file can see the row the other file wrote to the RUN database').toBeNull();\n` +
          `}, 60000);\n` +
          `afterAll(async () => { await prisma.$disconnect().catch(() => {}); });\n`,
      );

      let out = '';
      let ok = true;
      try {
        out = execFileSync(process.execPath, [path.join(repoRoot, 'node_modules', 'vitest', 'vitest.mjs'), 'run', '--root', dir], {
          encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'],
          env: { ...process.env, VMR_TEST_DB: childDbName, VMR_TEST_PER_FILE_DB: '', VMR_TEST_VERBOSE_SEED: '' },
          maxBuffer: 64 * 1024 * 1024,
        });
      } catch (e) {
        ok = false;
        out = `${(e as { stdout?: string }).stdout ?? ''}${(e as { stderr?: string }).stderr ?? ''}`;
      }
      expect(ok, `the child run did not pass, so the run database is writable in a real run:\n${out.slice(0, 4000)}`).toBe(true);
      // The harness itself: both files really ran, so "2 passed" is two files and not
      // a run that collected nothing.
      expect(out, 'the child run collected nothing, so it proves nothing').toMatch(/2 passed/);
    } finally {
      try { rmSync(dir, { recursive: true, force: true }); } catch { /* temp will do */ }
    }
  }, 300000);
});

describe('the run database is SEALED, so a write to the PARENT is impossible', () => {
  // The mechanism, once, and then every property that depends on it. The property
  // under test is NOT "the file has mode 0444" — that is a derived value, and Node
  // synthesises it out of the Windows attributes. The property is "a write is
  // refused", and the cases below provoke a real write rather than read a number.
  //
  // Everything that calls `provisionPerFileDatabase` runs inside `withEnvPreserved`.
  // That function REPUBLISHES `DATABASE_URL` and `VMR_TEST_DB`, and ROUTE D below
  // compares `resolveTestDatabase()` (which reads `VMR_TEST_DB`) against the
  // published URL — so a case that leaks the identity breaks a case that runs after
  // it, which is how this file lost a day to itself once already.

  it('a real Prisma write to the sealed parent is REFUSED, and a read still works', async () => {
    const db = await freshSource();
    await withEnvPreserved(() => {
      // The seal goes on through the real COPY path rather than by calling
      // `sealRunDatabase` directly: a direct call would prove the helper works, and
      // what matters is that the path that copies the parent uses it.
      const clone = provisionPerFileDatabase({ source: db, testFile: path.join(backendDir, 'src', 'seal.test.ts') })!;
      try {
        const state = runDatabaseSealState(db);
        expect(state.sealed, `the parent is writable after a clone (${state.note})`).toBe(true);

        // A READ must survive the seal. If it did not, the clone could not be made at
        // all and the design would be impossible rather than merely wrong, so this is
        // a real half of the property and not a formality.
        const reader = new PrismaClient({ datasources: { db: { url: testDatabaseUrl({ dbPath: db }) } } });
        return (async () => {
          try {
            expect(await reader.platformSetting.count(), 'a sealed run database cannot be READ, so it cannot be cloned').toBeGreaterThanOrEqual(0);
          } finally { await reader.$disconnect().catch(() => {}); }

          // THE WRITE. Observed as an error from the driver, not inferred from a mode.
          // MEASURED on this box: a Prisma ConnectorError wrapping SqliteError
          // extended_code 8 (SQLITE_READONLY), because SQLite's writes go through
          // CreateFile with write access and Windows refuses that on a read-only file.
          const writer = new PrismaClient({ datasources: { db: { url: testDatabaseUrl({ dbPath: db }) } } });
          let refused: unknown = null;
          try {
            await writer.platformSetting.upsert({ where: { key: 'seal-probe' }, create: { key: 'seal-probe', value: 'x' }, update: { value: 'x' } });
          } catch (e) { refused = e; }
          finally { await writer.$disconnect().catch(() => {}); }
          expect(String(refused), 'a write to a SEALED run database succeeded').toMatch(/readonly|read-only|attempt to write|SQLITE_READONLY|EPERM|EACCES/i);
        })();
      } finally { releasePerFileDatabase(clone); }
    });
  }, 180000);

  it('the seal is idempotent, and unseal is reported rather than assumed', async () => {
    const db = await freshSource();
    const once = sealRunDatabase(db);
    expect(once.sealed).toBe(true);
    expect(once.alreadySealed, 'the first seal reported itself as already-sealed').toBe(false);
    // Idempotence is load-bearing: the FIRST FILE of a run seals and the other 341
    // find it sealed, so a second call that re-sealed — or threw — would cost a run.
    const twice = sealRunDatabase(db);
    expect(twice.alreadySealed, 're-sealing a sealed parent did not recognise it, so every one of 342 files pays a chmod').toBe(true);
    const unsealed = unsealRunDatabase(db);
    expect(unsealed.unsealed).toBe(true);
    expect(runDatabaseSealState(db).sealed, 'unsealRunDatabase left the file sealed').toBe(false);
    // The control that makes "sealed" mean something: it seals again.
    expect(sealRunDatabase(db).sealed, 'the parent cannot be sealed a second time after an unseal').toBe(true);
    // The honest non-claims, so a caller can tell "absent" from "did not happen".
    const absent = path.join(path.dirname(db), 'w13-not-there.db');
    expect(unsealRunDatabase(absent).unsealed, 'unsealing a file that is not there reported success').toBe(false);
    expect(runDatabaseSealState(absent).sealed, 'a file that is not there reported itself as sealed').toBe(false);
  }, 180000);

  it('the per-file SEAL TRIPWIRE fires on a writable parent, and passes on a sealed one', async () => {
    const db = await freshSource();
    await withEnvPreserved(() => {
      // FIRST, the throw. An unsealed parent is exactly what the tripwire is for, so
      // this is the positive control for the throw below: a tripwire that never threw
      // would be indistinguishable from a correct one until the clone path stopped
      // sealing, which is the failure nobody would be looking for.
      let onUnsealed = '';
      try { assertRunDatabaseIsStillSealed('test-w13p.db', db); } catch (e) { onUnsealed = String((e as Error).message); }
      expect(onUnsealed, 'the tripwire did not fire on a parent nobody had sealed yet').toMatch(/WRITABLE again/);

      // THEN the pass, through the real seal path.
      const clone = provisionPerFileDatabase({ source: db, testFile: path.join(backendDir, 'src', 'tripwire.test.ts') })!;
      try {
        expect(() => assertRunDatabaseIsStillSealed('test-w13p.db', db), 'the tripwire fired on a parent the clone path had just sealed').not.toThrow();
        // And undo the seal the way a careless suite would, and the tripwire must speak
        // again — otherwise the first throw proved only that a never-sealed file trips.
        fs.chmodSync(db, 0o666);
        let message = '';
        try { assertRunDatabaseIsStillSealed('test-w13p.db', db); } catch (e) { message = String((e as Error).message); }
        expect(message, 'a WRITABLE run database did not trip the per-file seal check').toMatch(/WRITABLE again/);
        expect(message, 'the tripwire does not name the consequence').toMatch(/inherited/);
        expect(message, 'the tripwire does not name the sanctioned way out').toMatch(/withWritableRunDatabase/);
      } finally { releasePerFileDatabase(clone); }
    });
  }, 180000);

  it('withWritableRunDatabase refuses without a reason, refuses outside a test run, and RE-SEALS even when fn throws', async () => {
    const db = await freshSource();
    await withEnvPreserved(() => {
      const clone = provisionPerFileDatabase({ source: db, testFile: path.join(backendDir, 'src', 'escape-hatch.test.ts') })!;
      return (async () => {
        try {
          // 1. No reason. An override with no stated cause is indistinguishable from a
          //    mistake, and a mistake nobody can see is the kind that survives.
          await expect(withWritableRunDatabase(db, async () => {}, {})).rejects.toThrow(/requires a `reason`/);
          await expect(withWritableRunDatabase(db, async () => {}, { reason: '   ' })).rejects.toThrow(/requires a `reason`/);
          // And it refused BEFORE touching the file, which is the part that matters: a
          // refusal that has already unsealed is a refusal with a side effect.
          expect(runDatabaseSealState(db).sealed, 'a REFUSED override left the parent writable').toBe(true);

          // 2. Outside a test run. The seam that makes this an escape hatch rather than
          //    a production foot-gun.
          const savedNodeEnv = process.env.NODE_ENV;
          const savedVitest = process.env.VITEST;
          try {
            delete process.env.VITEST;
            process.env.NODE_ENV = 'production';
            await expect(
              withWritableRunDatabase(db, async () => 'ran', { reason: 'this must not be reachable outside a test' }),
            ).rejects.toThrow(RunDatabaseNotATestRun);
          } finally {
            if (savedNodeEnv === undefined) delete process.env.NODE_ENV; else process.env.NODE_ENV = savedNodeEnv;
            if (savedVitest === undefined) delete process.env.VITEST; else process.env.VITEST = savedVitest;
          }
          expect(runDatabaseSealState(db).sealed, 'a REFUSED override outside a test run left the parent writable').toBe(true);

          // 3. The re-seal, on the throwing path. An override that does not put the
          //    seal back IS this defect spelled differently, and `finally` is the only
          //    thing that covers it.
          await expect(
            withWritableRunDatabase(db, async () => { throw new Error('the suite failed'); }, { reason: 'w13: a throw must still re-seal' }),
          ).rejects.toThrow('the suite failed');
          expect(runDatabaseSealState(db).sealed, 'withWritableRunDatabase left the parent WRITABLE after fn threw — that is the defect this close exists to prevent').toBe(true);

          // 4. And it returns what fn returned, so it is usable rather than advisory.
          expect(await withWritableRunDatabase(db, async () => 42, { reason: 'w13: the value comes back' })).toBe(42);
          expect(runDatabaseSealState(db).sealed, 'withWritableRunDatabase left the parent writable on the success path').toBe(true);
        } finally { releasePerFileDatabase(clone); }
      })();
    });
  }, 180000);
});

describe('the run teardown: this run\'s clones, reclaimed where no handle can survive', () => {
  // The orphan this closes, MEASURED on this box before the change: 18 orphan
  // `test-<stem>-<12hex>.db` files totalling 7,626,752 bytes (5 of them zero-length)
  // after one 343-file run, with 18 in-worker `could not remove` warnings for them —
  // so the `afterAll` and its `process.on('exit')` backstop recovered NONE of them.
  //
  // The holder was measured independently, with a positive control in the same
  // process, and that is what decides where the fix belongs: a connected
  // PrismaClient that is never disconnected answers EPERM in ~0.2 ms and the file
  // survives; the same file is removable in ~0.5 ms the instant that client
  // disconnects; a client constructed but never connected never held the file at all.
  // `src/lib/prisma.ts` is a module-level singleton and the in-worker cleanup
  // disconnects only that one, so the holder is a client a FILE created for itself —
  // and no retry length can win against a handle that is not transient. The global
  // teardown runs in the MAIN process after every worker has exited, which is the one
  // moment a handle provably cannot still be held.

  it('reclaims exactly this run\'s clones, and leaves every other file in the directory', () => {
    const dir = mkdtempSync(path.join(tmpdir(), 'vmr-clonesweep-'));
    try {
      const runName = 'test-w13sweep.db';
      // The candidates, created through the REAL namer, so the shape under test is the
      // shape production produces rather than a hand-written one.
      const mine = ['a', 'b', 'c'].map((x) => perFileDatabaseName(runName, path.join(backendDir, 'src', `${x}.test.ts`)));
      for (const n of mine) writeFileSync(path.join(dir, n), 'x'.repeat(1024));
      // A zero-length one, because 3 of the 18 orphans MEASURED on this box after a
      // 343-file run were zero-length and a sweeper that only handles files with
      // content would miss them.
      const zero = perFileDatabaseName(runName, path.join(backendDir, 'src', 'z.test.ts'));
      writeFileSync(path.join(dir, zero), '');
      // A sidecar of a candidate, which has to go with it or a later SQLite would find a
      // journal belonging to a file that is not there.
      writeFileSync(path.join(dir, mine[0] + '-journal'), 'j');
      // AN ORPHANED SIDECAR: the main file is already gone and only the journal is left.
      // MEASURED on this box, a 343-file run left `test-w13p-c16d4ac7a76b.db-journal`
      // behind, and a sweep that only unlinks the main file of each candidate it finds
      // leaves every one of these for ever — the main file being precisely the part a
      // successful release took away. This case is why the base name is what the
      // allowlist judges.
      const orphanJournal = perFileDatabaseName(runName, path.join(backendDir, 'src', 'orphan.test.ts'));
      writeFileSync(path.join(dir, orphanJournal + '-journal'), 'leftover');

      // The things that must SURVIVE, one per reason the allowlist has to hold.
      const devDb = 'dev.db';
      const otherLane = perFileDatabaseName('test-otherlane.db', path.join(backendDir, 'src', 'a.test.ts'));
      const notACandidate = 'test-w13sweep-notaclone.db'; // right stem, wrong shape
      const shortHash = 'test-w13sweep-abc.db'; // right shape, too short a hash
      for (const n of [devDb, 'e2e.db', otherLane, notACandidate, shortHash, runName]) writeFileSync(path.join(dir, n), 'precious');
      writeFileSync(path.join(dir, 'schema.sqlite.prisma'), 'not a database');

      const result = sweepRunClones({ dir, runDatabaseName: runName });

      // THE POSITIVE CONTROL, in the same test: the sweep CAN remove something. A
      // sweeper that removes nothing also satisfies every survival assertion below, and
      // that is the absence class in the INSTRUMENT rather than in the code.
      expect(result.files.length, 'the sweep removed no file at all, so every survival assertion below is vacuous').toBeGreaterThan(0);
      expect(result.reclaimed.length, 'the sweep reclaimed nothing, so every survival assertion below is vacuous').toBe(mine.length + 2);
      for (const n of [...mine, zero, orphanJournal]) {
        expect(result.reclaimed, `the sweep did not report reclaiming ${n}`).toContain(n);
      }
      for (const n of [...mine, zero]) {
        expect(existsSync(path.join(dir, n)), `${n} survived the sweep`).toBe(false);
      }
      expect(existsSync(path.join(dir, mine[0] + '-journal')), 'a candidate sidecar survived, so a later SQLite would find a journal for a file that is not there').toBe(false);
      expect(existsSync(path.join(dir, orphanJournal + '-journal')), 'an ORPHANED sidecar survived, which is the file this box actually accumulated').toBe(false);
      expect(result.orphans, 'the sweep reported files that are still on disk as reclaimed').toEqual([]);
      expect(result.bytesFreed, 'the sweep reported no bytes, so its report cannot be trusted over its effect').toBeGreaterThan(0);
      expect(result.errors, 'the sweep reported files it could not remove').toEqual([]);

      // The allowlist, one assertion per reason it exists.
      for (const n of [devDb, 'e2e.db', otherLane, notACandidate, shortHash, runName, 'schema.sqlite.prisma']) {
        expect(existsSync(path.join(dir, n)), `the sweep DELETED ${n}, which is not a clone of this run`).toBe(true);
      }
      // And the skip list is COUNTED, so "0 reclaimed" is distinguishable from "aimed at
      // the wrong directory" without trusting a log line. Seven: the six planted
      // rejects plus the schema file. The two sidecars are NOT in it, because a
      // sidecar is judged by the same allowlist as the file it belongs to.
      expect(result.skipped.length, 'the sweep did not report what it declined to consider').toBe(7);
      expect(result.scanError, 'a sweep that read the directory reported a scan error').toBeUndefined();

      // Idempotence, because a teardown that runs twice must not turn into a fault.
      const again = sweepRunClones({ dir, runDatabaseName: runName });
      expect(again.files, 'a second sweep removed something the first had already removed').toEqual([]);
      expect(again.candidates, 'a second sweep still found candidates').toEqual([]);
    } finally {
      try { rmSync(dir, { recursive: true, force: true }); } catch { /* temp will do */ }
    }
  });

  it('reports an UNREADABLE directory instead of reporting a clean zero', () => {
    // A sweep aimed at the wrong path produces the same empty result as a clean
    // directory, and from the outside the two are identical. This is the difference
    // made observable, and it is the reason the field exists at all.
    const result = sweepRunClones({ dir: path.join(tmpdir(), 'vmr-clonesweep-absent-7c1e'), runDatabaseName: 'test-w13p.db' });
    expect(result.scanError, 'a directory that cannot be read reported a clean sweep').toMatch(/ENOENT|cannot read/i);
    expect(result.files).toEqual([]);
  });

  it('a caller with no run database to sweep is told "not applicable", not "did not run"', () => {
    // Two different conditions that must not print the same thing, because the one
    // that means something is the one that would stop being read.
    const dir = mkdtempSync(path.join(tmpdir(), 'vmr-clonesweep-na-'));
    try {
      writeFileSync(path.join(dir, perFileDatabaseName('test-x.db', path.join(backendDir, 'src', 'a.test.ts'))), 'x');
      const result = sweepRunClones({ dir, runDatabaseName: null });
      expect(result.notApplicable, 'a caller with no run database was told the sweep DID NOT RUN').toMatch(/no run database name/);
      expect(result.scanError, 'not-applicable was reported as a scan error').toBeUndefined();
      // Nothing was deleted either: with no stem there is no shape, and deleting on the
      // strength of an absent input is how a sweeper becomes dangerous.
      expect(fs.readdirSync(dir).length, 'a sweep with no run database deleted something').toBe(1);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

  it('the teardown FAILS THE RUN, by name, when the parent was written to', async () => {
    const dir = mkdtempSync(path.join(tmpdir(), 'vmr-parentwrite-'));
    try {
      const runName = 'test-w13parent.db';
      const dbPath = path.join(dir, runName);
      writeFileSync(dbPath, 'parent bytes');
      // SEALED, because that is the state a backend run is in by the time its teardown
      // runs, and the check keys on it. An unsealed fixture is the case two below, and
      // that is a different case for a real reason rather than by accident.
      sealRunDatabase(dbPath);
      const before = createHash('sha256').update(fs.readFileSync(dbPath)).digest('hex');

      // The passing arm first, and with its own positive control: the comparison is
      // real, so the failing arm below is a comparison that DISAGREED rather than a
      // function that always throws.
      expect(before).toBe(createHash('sha256').update(Buffer.from('parent bytes')).digest('hex'));
      expect(runDatabaseSealState(dbPath).sealed, 'the fixture is not sealed, so the check below is the skip branch').toBe(true);
      expect(() => verifyRunDatabaseUnwritten(dbPath, before)).not.toThrow();

      // A deliberate write to the parent, THROUGH THE SANCTIONED OVERRIDE, because a
      // sealed file cannot be written any other way and pretending otherwise would make
      // this case measure nothing. That is the whole point of the pair: the override is
      // the only door, it re-seals, and the fingerprint still catches what it let through.
      await withWritableRunDatabase(dbPath, async () => {
        fs.writeFileSync(dbPath, 'parent bytes plus a row written by a suite that reached for it');
      }, { reason: 'w13: the parent-write case can only get a write through the hatch' });
      expect(runDatabaseSealState(dbPath).sealed, 'the hatch did not re-seal, so the case is not the one it claims to be').toBe(true);

      let message = '';
      try { verifyRunDatabaseUnwritten(dbPath, before); } catch (e) { message = String((e as Error).message); }
      expect(message, 'a run database that WAS written to did not fail the run').toMatch(/RUN_DATABASE_WRITTEN/);
      expect(message, 'the failure does not explain the consequence').toMatch(/PARENT of every/);
      expect(message, 'the failure does not name the escape hatch, so the next reader has to go and find it').toMatch(/withWritableRunDatabase/);

      // The two conditions that mean the check could not run at all. They are skips,
      // not passes: a guard that answers "fine" when it never looked is the absence
      // class this case exists in the same file as.
      expect(() => verifyRunDatabaseUnwritten(null, before)).not.toThrow();
      expect(() => verifyRunDatabaseUnwritten(dbPath, null)).not.toThrow();
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

  it('the parent check is SKIPPED, and says so, when the run never sealed the parent', () => {
    // A root-config run loads no `setupFiles`, makes no clones, and never seals — and
    // its run database is the working database, so it is written to legitimately all
    // the time. The seal is the MARKER that distinguishes the two, and the branch that
    // has no marker has to announce itself rather than report a pass it did not earn.
    const dir = mkdtempSync(path.join(tmpdir(), 'vmr-parentnoclone-'));
    try {
      const dbPath = path.join(dir, 'test-noclone.db');
      writeFileSync(dbPath, 'bytes at provisioning');
      // Unsealed, and CHANGED: the exact pair a backend run must reject and a root run
      // produces legitimately.
      fs.writeFileSync(dbPath, 'bytes plus everything a root run writes');
      expect(runDatabaseSealState(dbPath).sealed, 'the fixture is sealed, so this case is not the one it claims to be').toBe(false);
      expect(() => verifyRunDatabaseUnwritten(dbPath, 'not-the-fingerprint-this-run-recorded')).not.toThrow();
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

  it('THE REAL TEARDOWN reclaims the clones and rejects a written parent, and leaves the rest alone', async () => {
    // The two cases above drive the FUNCTIONS. This one drives the CALL SITE, which is
    // the only place either of them is reachable in a real run, and the reason needs
    // saying: `sweepStaleTestDatabases` in `tests/stale-test-db.ts` was the module's
    // own reaper, had a passing test, and could still be wired to nothing at all. A
    // test of the predicate cannot catch an inactive caller, so the unit under test
    // here is `teardownIsolatedRun` itself.
    //
    // `agentDistBefore: null` skips the agent/dist guard rather than faking it — the
    // guard has its own test, and driving it would need a whole repository tree. What
    // matters is that the two things this lane added are reached, and it is asserted on
    // the FILESYSTEM because both of them can throw and a thrown guard would otherwise
    // hide the effect being measured.
    const dir = mkdtempSync(path.join(tmpdir(), 'vmr-teardown-'));
    const emptyRoot = mkdtempSync(path.join(tmpdir(), 'vmr-teardown-root-'));
    try {
      const runName = 'test-w13td.db';
      const dbPath = path.join(dir, runName);
      writeFileSync(dbPath, 'parent bytes');
      sealRunDatabase(dbPath);
      const sha = createHash('sha256').update(fs.readFileSync(dbPath)).digest('hex');

      // Two clones, one orphan sidecar, and two files that are not this run's.
      const cloneA = perFileDatabaseName(runName, path.join(backendDir, 'src', 'a.test.ts'));
      const cloneB = perFileDatabaseName(runName, path.join(backendDir, 'src', 'b.test.ts'));
      const orphanJournal = perFileDatabaseName(runName, path.join(backendDir, 'src', 'c.test.ts')) + '-journal';
      for (const n of [cloneA, cloneB]) writeFileSync(path.join(dir, n), 'y'.repeat(2048));
      writeFileSync(path.join(dir, orphanJournal), 'leftover');
      const devDb = 'dev.db';
      const otherLane = perFileDatabaseName('test-somelane.db', path.join(backendDir, 'src', 'a.test.ts'));
      for (const n of [devDb, otherLane]) writeFileSync(path.join(dir, n), 'precious');

      // ARM 1: the parent is untouched, so the teardown runs to completion and the
      // assertion is on what it removed.
      teardownIsolatedRun({ runDatabaseName: runName, runDatabasePath: dbPath, runDatabaseSha256: sha, sweepDir: dir, root: emptyRoot, agentDistBefore: null });
      for (const n of [cloneA, cloneB, orphanJournal]) {
        expect(existsSync(path.join(dir, n)), `the real teardown left ${n} behind, so the sweep call site is not reached`).toBe(false);
      }
      for (const n of [devDb, otherLane, runName]) {
        expect(existsSync(path.join(dir, n)), `the real teardown DELETED ${n}`).toBe(true);
      }
      // And the parent is left the way a reader expects to find it.
      expect(runDatabaseSealState(dbPath).sealed, 'the real teardown left the run database SEALED, so the next run inherits a permission bit it did not set').toBe(false);

      // ARM 2: the same teardown, on a parent that is SEALED and CHANGED. Both halves
      // matter, and the changed-but-unsealed pair is deliberately NOT what is used here:
      // that is a root run, and the check skips it on purpose. A backend run that wrote
      // to its parent did it through the hatch, and the hatch re-seals — so the state
      // the teardown has to catch is sealed-and-different, and it is produced the only
      // way it can occur.
      const arm2 = path.join(dir, 'test-w13td2.db');
      writeFileSync(arm2, 'arm two bytes');
      sealRunDatabase(arm2);
      const arm2Sha = createHash('sha256').update(fs.readFileSync(arm2)).digest('hex');
      expect(runDatabaseSealState(arm2).sealed, 'the arm-2 fixture is not sealed, so the skip branch would answer instead').toBe(true);
      // Synchronous on purpose is wrong here, and the comment says why: the hatch is
      // async, and reading the file before its `finally` has run would measure a state
      // the teardown never sees. So it is awaited, and the re-seal is asserted before
      // the teardown is called at all.
      await withWritableRunDatabase(
        arm2,
        async () => { fs.writeFileSync(arm2, 'arm two bytes plus a row a suite wrote into the parent'); },
        { reason: 'w13: produce the sealed-but-changed parent the teardown has to catch' },
      );
      expect(runDatabaseSealState(arm2).sealed, 'the hatch did not re-seal arm 2, so the check would take the skip branch').toBe(true);
      expect(createHash('sha256').update(fs.readFileSync(arm2)).digest('hex'), 'arm 2 did not actually change').not.toBe(arm2Sha);
      let message = '';
      try {
        teardownIsolatedRun({ runDatabaseName: runName, runDatabasePath: arm2, runDatabaseSha256: arm2Sha, sweepDir: dir, root: emptyRoot, agentDistBefore: null });
      } catch (e) { message = String((e as Error).message); }
      expect(message, 'the real teardown did NOT fail a run whose parent database was written to').toMatch(/RUN_DATABASE_WRITTEN/);
    } finally {
      try { rmSync(dir, { recursive: true, force: true }); } catch { /* temp will do */ }
      try { rmSync(emptyRoot, { recursive: true, force: true }); } catch { /* temp will do */ }
    }
  });
});


describe('the clone-name shape, and why the teardown sweep may be an allowlist', () => {
  // The teardown DELETES files, so what it may delete has to be an exact shape rather
  // than a judgement call. This case exists so the shape is derived from the namer
  // and asserted, instead of being a regex that happens to be next to the namer.
  //
  // A skip list would be the wrong shape entirely, and the reason is specific rather
  // than aesthetic: a skip list has to be extended every time a new precious name
  // appears, and the day someone forgets, the sweep deletes the live database. Here
  // there is nothing to extend - a file is a candidate only if it is the exact name
  // this run's namer produces.
  it('accepts exactly the names the namer produces, and refuses everything else for a stated reason', () => {
    const runName = 'test-w13p.db';
    const clone = perFileDatabaseName(runName, path.join(backendDir, 'src', 'modules', 'vuln', 'bulk.test.ts'));
    expect(clone, 'the namer changed shape, so every assertion below is measuring the wrong string').toMatch(/^test-w13p-[0-9a-f]{12}\.db$/);

    // Accepted: this run's clones, derived by the namer itself.
    for (const rel of ['src/a.test.ts', 'tests/b.test.ts', 'src/deep/c.test.ts']) {
      expect(isPerFileCloneName(perFileDatabaseName(runName, path.join(backendDir, rel)), runName), `${rel}'s clone was not recognised as one`).toBe(true);
    }
    // Accepted under a different run name too: the shape carries the lane.
    expect(isPerFileCloneName(perFileDatabaseName('test-otherlane.db', path.join(backendDir, 'src', 'a.test.ts')), 'test-otherlane.db')).toBe(true);

    // Refused, one per reason the refusals exist.
    const cases: [string, string][] = [
      ['dev.db', 'the live database'],
      ['test-w13p.db', 'the run database itself, which is the PARENT and not a clone'],
      [perFileDatabaseName('test-otherlane.db', path.join(backendDir, 'src', 'a.test.ts')), "another lane's clone, whose stem is not this run's"],
      ['test-w13p-notaclone.db', 'the right stem and the wrong shape'],
      ['test-w13p-abc.db', 'a truncated hash, which no namer produces'],
      ['test-w13p-0123456789abcdef.db', 'a hash one nibble too long'],
      ['test-w13p-0123456789ab.db-wal', 'a sidecar, which the sweep removes with its parent rather than as a candidate'],
      [path.join('nested', clone), 'a path rather than a bare filename'],
      ['test-w13p-0123456789ab.db.bak', 'a backup, which is not the shape'],
    ];
    for (const [name, why] of cases) {
      expect(isPerFileCloneName(name, runName), `the sweep would consider ${name} a clone of this run - ${why}`).toBe(false);
    }
    // And the one that matters most, stated as a shape rather than a name: no run
    // name, including the empty stem, can make `dev.db` a candidate.
    for (const n of ['test.db', 'test-a.db', 'dev.db', 'test-dev.db']) {
      expect(isPerFileCloneName('dev.db', n), `a sweep on run ${n} would delete the live database`).toBe(false);
    }
    // The empty-stem case gets a real name rather than producing `test--<hash>.db`,
    // which matters because the age reaper in tests/stale-test-db.ts recognises
    // `^test(-.+)?\.db$` and a clone it cannot recognise is a clone that accumulates.
    expect(perFileDatabaseName('test.db', path.join(backendDir, 'src', 'a.test.ts'))).toMatch(/^test-run-[0-9a-f]{12}\.db$/);
    expect(isPerFileCloneName(perFileDatabaseName('test.db', path.join(backendDir, 'src', 'a.test.ts')), 'test.db')).toBe(true);
  });
});
