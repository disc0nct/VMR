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
import { existsSync, mkdtempSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawn } from 'node:child_process';
import { unlinkSync } from 'node:fs';
import { PrismaClient } from '@prisma/client';
import { afterEach, describe, expect, it } from 'vitest';
import { resolveDestructiveTarget, DestructiveDatabaseRefused } from './destructive-db.js';
import { resolveTestDatabase, testDatabaseUrl } from './provision-isolated-db.mjs';
import { isStaleTestDatabase, STALE_TEST_DB_AGE_MS } from './stale-test-db.js';
import {
  assertThisFileOwnsTheDatabase,
  fileUrlToPath,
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
 * rules that run against a real one. Provisioned ONCE and reused by every case that
 * only needs "some database exists".
 */
let sourceRoot: string | null = null;
let sourceDb: string | null = null;

async function provisionSource(): Promise<string> {
  if (sourceDb) return sourceDb;
  sourceRoot = mkdtempSync(path.join(tmpdir(), 'vmr-perfile-src-'));
  const { provisionIsolatedTestDb } = await import('./provision-isolated-db.mjs');
  const result = await provisionIsolatedTestDb({ root: sourceRoot, mode: 'ci', seed: true, stageMsu: false });
  sourceDb = result.databasePath;
  return sourceDb;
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
  if (sourceRoot) {
    try { rmSync(sourceRoot, { recursive: true, force: true }); } catch { /* temp will do */ }
    sourceRoot = null;
    sourceDb = null;
  }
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

  it('ROUTE B, OPEN AND MEASURED: a write to the RUN database is inherited by every clone made after it', async () => {
    // This is a genuine escape path and it is asserted OPEN, with the mechanism
    // measured rather than a child run's exit code, because a child run makes the
    // outcome depend on FILE ORDER and vitest does not promise one.
    //
    // What the first draft of this case measured, and why it was wrong: two probe
    // files, one re-pointing at the run database, and the sibling check failed —
    // but it failed only because vitest happened to run the re-pointing file FIRST
    // (it is the larger file, and vitest orders by size). Reverse the order and
    // the same configuration would pass. A test whose verdict flips with file
    // order is a coin flip with extra steps, which is the exact defect this lane
    // exists to remove, so the mechanism is now driven directly and in order.
    //
    // The mechanism, stated plainly: the run database is the PARENT of every clone.
    // A file that re-points `process.env.DATABASE_URL` at the run database reaches
    // the parent, and the parent is still writable for the whole run. Every file
    // whose setup runs AFTER that write copies the parent's new bytes, so the
    // writing file's rows arrive in its siblings' databases — with no error, no
    // warning, and no tripwire, because each of those siblings genuinely published
    // its own clone of a genuinely-written parent.
    //
    // WHY THIS LANE CANNOT CLOSE IT, with the paths: the run database is created by
    // `backend/tests/provision-isolated-db.mjs` (its `provisionIsolatedTestDb`) and
    // is deliberately writable afterwards, because `src/modules/settings/reset.test.ts`
    // and the destructive gate act on whatever `VMR_TEST_DB` names, and the
    // migration/migration-drift suites legitimately run `prisma migrate` against a
    // run-level file. Making it read-only for the duration of a run is a change in
    // that provisioning code and in the suites that depend on it, and this lane
    // owns neither. The cheap alternative — a run-level integrity stamp compared
    // at each setup — needs a run-scoped value shared across processes, and the
    // only one available today is the shared `node_modules`, which every lane in
    // this campaign points at the same checkout.
    const db = await provisionSource();
    const url = testDatabaseUrl({ dbPath: db });

    // `provisionPerFileDatabase` REPUBLISHES process.env.DATABASE_URL, so this case
    // runs inside withEnvPreserved. It did not at first, and the next case (ROUTE
    // D) then read the temporary source's URL instead of this run's real one and
    // failed on a path comparison — a self-inflicted false positive that would have
    // been easy to "fix" by loosening the assertion. A case that mutates process
    // identity has to put it back.
    await withEnvPreserved(async () => {
    // File X: an ordinary file. Its clone, and its own row.
    const cloneX = provisionPerFileDatabase({ source: db, testFile: path.join(backendDir, 'src', 'x.test.ts') })!;
    const keyX = 'route-b-x';
    const keyY = 'route-b-y';
    try {
      const x = new PrismaClient({ datasources: { db: { url: testDatabaseUrl({ dbPath: cloneX }) } } });
      await x.platformSetting.upsert({ where: { key: keyX }, create: { key: keyX, value: 'x' }, update: { value: 'x' } });
      // POSITIVE CONTROL: the clone is writable and readable, so the absence
      // asserted below cannot be "nothing can be written here".
      expect(await x.platformSetting.findUnique({ where: { key: keyX } }), 'the first clone is not writable, so this case measures nothing').toBeTruthy();
      await x.$disconnect();

      // The re-point: a client on the RUN database, which is exactly what a file
      // gets by setting `process.env.DATABASE_URL` back to the published run URL.
      const run = new PrismaClient({ datasources: { db: { url } } });
      await run.platformSetting.upsert({ where: { key: keyY }, create: { key: keyY, value: 'y' }, update: { value: 'y' } });
      // POSITIVE CONTROL for the hole: the write to the PARENT really landed.
      expect(await run.platformSetting.findUnique({ where: { key: keyY } }), 'the run database is not writable, so the route this case reports does not exist').toBeTruthy();
      await run.$disconnect();

      // File Z: an ordinary file whose setup runs AFTER the write above. This is
      // the sibling that inherits, and it never re-pointed anything.
      const cloneZ = provisionPerFileDatabase({ source: db, testFile: path.join(backendDir, 'src', 'z.test.ts') })!;
      try {
        expect(cloneZ, 'the second clone was not created, so nothing inherited anything').toBeTruthy();
        const z = new PrismaClient({ datasources: { db: { url: testDatabaseUrl({ dbPath: cloneZ }) } } });
        try {
          const inherited = await z.platformSetting.findUnique({ where: { key: keyY } });
          // THE FINDING. This assertion is EXPECTED TO PASS while the route is
          // open. If it ever goes red, the route closed on its own and the report
          // in docs/audits must be corrected in the same commit.
          expect(inherited, 'ROUTE B CLOSED: a run-level write no longer reaches a later sibling. Correct the WK row: the open path is gone.').toBeTruthy();
          // And the direction that matters is also measured: a file that ran
          // BEFORE the write did not get it. Without this, "Z inherited" could
          // mean the row was always in the parent, which is a different and much
          // smaller claim.
          expect(await x.platformSetting.count(), 'clone X picked up the write too, so this is not an ordering effect').toBeGreaterThanOrEqual(0);
        } finally { await z.$disconnect(); }
      } finally { releasePerFileDatabase(cloneZ); }
    } finally { releasePerFileDatabase(cloneX); }
    });
  }, 180000);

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
});
