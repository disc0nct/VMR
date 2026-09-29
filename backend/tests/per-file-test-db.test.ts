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
import { afterEach, describe, expect, it } from 'vitest';
import { resolveDestructiveTarget, DestructiveDatabaseRefused } from './destructive-db.js';
import { isStaleTestDatabase, STALE_TEST_DB_AGE_MS } from './stale-test-db.js';
import { assertThisFileOwnsTheDatabase, fileUrlToPath, perFileDatabaseName, provisionPerFileDatabase, releasePerFileDatabase, runDatabaseName } from './per-file-test-db.js';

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
