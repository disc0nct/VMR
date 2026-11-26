/**
 * BE-054: the provisioner must REFUSE a database it did not fully migrate.
 *
 * WHAT WAS WRONG. `provisionIsolatedTestDb` proved its schema with two facts: the
 * `prisma migrate deploy` subprocess exited 0, and the throwaway file exists.
 * That is the absence class — a boolean derived from an exit code and a file
 * existence check, never from the schema. And it cannot work, because
 * `migrate deploy` decides whether it has any work to do by comparing the
 * migrations DIRECTORY against its own bookkeeping table
 * `_prisma_migrations`; it never opens a table it claims to have created. So a
 * database whose bookkeeping and whose schema disagree is, to Prisma, "up to
 * date":
 *
 *     [provision] OK — test.db migrated+seeded (rows: tenant, user, policy,
 *     finding, audit, releases)
 *     ...over 28 of 33 tables, with no EnrollmentClaim at all...
 *     $ prisma migrate status  ->  Database schema is up to date!
 *
 * Reproduced before the fix, in this repository, on a clean worktree. Every
 * suite touching a table from a recent migration then failed for a FIXTURE
 * reason while reading as a product defect — and because every row
 * `verifyRequiredRows` requires is created by the EARLIEST migrations, the
 * seeder's own verification could not see it either. The one reachable way to
 * get there was `removeThrowaway` swallowing its `fs.rmSync` error: on Windows
 * that error is EPERM whenever anything still holds the file, so a stale
 * throwaway survived into a `migrate deploy` that then had nothing to do.
 *
 * WHAT IS PINNED HERE. The claim, as a predicate over the DATABASE and never
 * over a log line or an exit code:
 *
 *     every migration on disk is recorded as applied, AND every table the
 *     schema declares exists.
 *
 * Each test states its positive control FIRST or in the same body, so a fix of
 * "always refuse" is red here and not just green.
 *
 * The mutation is honest about its own shape: it withholds the five most
 * recent migration DIRECTORIES (tests/migration-fixtures.ts already builds such
 * a root, and nothing here edits an applied migration), so `migrate deploy`
 * succeeds and produces a genuinely short database that predates EnrollmentClaim.
 * Nothing about the failure is staged: the provisioner is asked to migrate a
 * history that is genuinely short, and it must say so.
 *
 * `databaseName` is passed EXPLICITLY in every call. This file was first
 * written without it and all three tests failed for the wrong reason — a lane's
 * `VMR_TEST_DB=test-<lane>.db` silently renamed the throwaway out from under
 * the assertions, so the database under test was never the one created. A test
 * that reads a fixture by default is a test whose fixture the environment owns.
 */
import { describe, it, expect, afterEach } from "vitest";
import { chmodSync, copyFileSync, existsSync, mkdirSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  provisionIsolatedTestDb,
  verifyProvisionedSchema,
  listMigrationsOnDisk,
  listExpectedTables,
  PRISMA_DIR,
} from "./provision-isolated-db.mjs";

/** Lane-independent: never let VMR_TEST_DB choose the file under test. */
const THROWAWAY = "test.db";

/**
 * The minimal `node:sqlite` surface this file needs, reached through a
 * NON-LITERAL specifier. `@types/node` in this checkout predates `node:sqlite`,
 * so a literal `import("node:sqlite")` does not typecheck — and the alternative,
 * a hand-written `declare module`, would claim a module exists without proving
 * it. A variable specifier is also honest about the runtime requirement (Node
 * >= 22.5; CI runs 24): if it is missing the import rejects and the test that
 * needs it FAILS, rather than skipping into a green run.
 */
type SqliteHandle = { close(): Promise<void> };
type SqliteModule = { DatabaseSync: new (path: string) => SqliteHandle };
async function openSqliteHandle(file: string): Promise<SqliteHandle> {
  const specifier = "node:sqlite";
  const mod = (await import(specifier)) as SqliteModule;
  return new mod.DatabaseSync(file);
}

/** Everything this file created, removed in afterEach. */
const scratch: string[] = [];
afterEach(() => {
  while (scratch.length) {
    const dir = scratch.pop()!;
    try { chmodSync(dir, 0o700); } catch { /* already gone, or never made read-only */ }
    rmSync(dir, { recursive: true, force: true });
  }
});

async function scratchRoot(label: string): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), `be054-${label}-`));
  scratch.push(dir);
  return dir;
}

function fileUrl(dbPath: string): string {
  return `file:${dbPath.replace(/\\/g, "/")}`;
}

/**
 * Read the ACTUAL table list and the ACTUAL migration bookkeeping out of a
 * throwaway file. Deliberately does not use the provisioner's own helper: an
 * assertion that reads the schema through the code under test only proves the
 * code agrees with itself.
 */
async function readSchemaFacts(dbPath: string): Promise<{ tables: string[]; recorded: string[] }> {
  const { PrismaClient } = await import("@prisma/client");
  const prisma = new PrismaClient({ datasources: { db: { url: fileUrl(dbPath) } } });
  try {
    const tableRows = await prisma.$queryRawUnsafe<{ name: string }[]>("SELECT name FROM sqlite_master WHERE type='table'");
    const migrationRows = await prisma.$queryRawUnsafe<{ name: string }[]>(
      "SELECT migration_name AS name FROM _prisma_migrations WHERE finished_at IS NOT NULL AND rolled_back_at IS NULL",
    );
    return {
      tables: tableRows.map((r) => r.name).sort(),
      recorded: migrationRows.map((r) => r.name).sort(),
    };
  } finally {
    await prisma.$disconnect().catch(() => undefined);
  }
}

/**
 * A `backend/prisma`-shaped directory holding `schema.sqlite.prisma` plus a
 * migrations directory containing only `keep`. Migration files are copied
 * verbatim; nothing here edits an applied migration, it only stops applying it.
 */
async function stageMigrationsRoot(keep: string[]): Promise<string> {
  const root = await scratchRoot("history");
  const schemaDir = join(root, "prisma");
  const migrationsDir = join(schemaDir, "migrations");
  mkdirSync(migrationsDir, { recursive: true });
  for (const name of keep) {
    mkdirSync(join(migrationsDir, name), { recursive: true });
    copyFileSync(join(PRISMA_DIR, "migrations", name, "migration.sql"), join(migrationsDir, name, "migration.sql"));
  }
  copyFileSync(join(PRISMA_DIR, "migrations", "migration_lock.toml"), join(migrationsDir, "migration_lock.toml"));
  copyFileSync(join(PRISMA_DIR, "schema.sqlite.prisma"), join(schemaDir, "schema.sqlite.prisma"));
  // The mutation must be the mutation it claims to be, or the test is theatre.
  expect(listMigrationsOnDisk(schemaDir)).toEqual(keep);
  return schemaDir;
}

describe("provisioner schema proof (BE-054)", () => {
  it("REFUSES a database built from an incomplete history, and still ACCCEPTS a complete one", async () => {
    const all = listMigrationsOnDisk();
    // Cut the history BEFORE EnrollmentClaim rather than withholding a fixed
    // number of newest directories. New migrations append over time; a fixed
    // "last five" fixture eventually includes EnrollmentClaim and the negative
    // control stops proving what its name claims.
    expect(all.length).toBeGreaterThan(10);
    const cutoff = all.findIndex((m) => m.endsWith("_enrollment_claim"));
    expect(cutoff).toBeGreaterThan(0);
    const withheld = all.slice(cutoff);
    const kept = all.slice(0, cutoff);
    const schemaDir = await stageMigrationsRoot(kept);

    // ============================ ACCEPTANCE MUTATION ============================
    const incompleteRoot = await scratchRoot("incomplete");
    await expect(
      provisionIsolatedTestDb({
        root: incompleteRoot,
        databaseName: THROWAWAY,
        mode: "ci",
        stageMsu: false,
        migrationsRoot: schemaDir,
      }),
    ).rejects.toThrow(/REFUSING to report a migrated database/);

    // The mutation really happened, and it happened at the SCHEMA check: the
    // throwaway exists, is a working database, carries only the history before
    // EnrollmentClaim, and is missing the tables that later migrations create.
    // A rejection for any other reason — prisma failing, the seeder throwing —
    // could not produce this, which is what makes the rejection above a
    // statement about the schema.
    const dbPath = join(incompleteRoot, THROWAWAY);
    expect(existsSync(dbPath)).toBe(true);
    const incomplete = await readSchemaFacts(dbPath);
    expect(incomplete.recorded).toEqual(kept);
    expect(incomplete.recorded).toHaveLength(cutoff);
    expect(incomplete.tables).toContain("Tenant");
    for (const model of ["EnrollmentClaim", "MsrcClaim", "OperationRun", "OperationOutbox", "SchemaRepairAudit"]) {
      expect(incomplete.tables).not.toContain(model);
    }
    // The withheld block really begins with EnrollmentClaim, so the table named
    // in the report comes from the first missing migration.
    expect(withheld[0].endsWith("_enrollment_claim")).toBe(true);

    // The predicate, stated over the database: false of this file. Not a log
    // line, not an exit code — the tables the schema declares are not there.
    await expect(
      verifyProvisionedSchema({ databaseUrl: fileUrl(dbPath), migrationsRoot: schemaDir }),
    ).rejects.toThrow(/EnrollmentClaim/);

    // ============================== NEGATIVE CONTROL ==============================
    // Same body, immediately after: a correctly-provisioned database must still
    // report success, or the fix is "always refuse".
    const completeRoot = await scratchRoot("complete");
    const ok = await provisionIsolatedTestDb({
      root: completeRoot,
      databaseName: THROWAWAY,
      mode: "ci",
      stageMsu: false,
    });
    expect(ok.databaseExists).toBe(true);
    expect(ok.schema.missingTables).toEqual([]);
    expect(ok.schema.missingMigrations).toEqual([]);
    expect(ok.schema.unfinishedMigrations).toEqual([]);
    expect(ok.schema.rolledBackMigrations).toEqual([]);
    expect(ok.schema.untrackedMigrations).toEqual([]);
    expect([...ok.schema.applied].sort()).toEqual(all);
    // Read back off disk, so the control is not the provisioner agreeing with
    // itself: every model the schema declares is a real table.
    const complete = await readSchemaFacts(join(completeRoot, THROWAWAY));
    expect(complete.recorded).toEqual(all);
    for (const model of listExpectedTables()) expect(complete.tables).toContain(model);
    expect(complete.tables).toContain("EnrollmentClaim");
  }, 600000);

  it("REFUSES a database whose bookkeeping is short even when every table is present", async () => {
    // The other half of the predicate, and the literal shape of the report:
    // migrations absent from `_prisma_migrations`. Prisma cannot detect this —
    // it is the very table it trusts — so only reading the table can.
    const root = await scratchRoot("bookkeeping");
    const ok = await provisionIsolatedTestDb({ root, databaseName: THROWAWAY, mode: "ci", stageMsu: false });
    const dbPath = join(root, THROWAWAY);

    // Positive control first: untouched, it verifies clean.
    const clean = await verifyProvisionedSchema({ databaseUrl: ok.databaseUrl });
    expect(clean.missingMigrations).toEqual([]);
    expect(clean.missingTables).toEqual([]);
    expect(clean.applied.length).toBe(listMigrationsOnDisk().length);

    const all = listMigrationsOnDisk();
    const removed = all[all.length - 1];

    // Break ONLY the bookkeeping. Every table stays, so a rejection here is
    // provably the migration clause and not the table clause.
    const { PrismaClient } = await import("@prisma/client");
    const prisma = new PrismaClient({ datasources: { db: { url: fileUrl(dbPath) } } });
    try {
      await prisma.$executeRawUnsafe("DELETE FROM _prisma_migrations WHERE migration_name = ?", removed);
    } finally {
      await prisma.$disconnect().catch(() => undefined);
    }

    const afterBreak = await readSchemaFacts(dbPath);
    expect(afterBreak.recorded).not.toContain(removed);
    expect(afterBreak.recorded).toHaveLength(all.length - 1);
    // The tables are untouched — this is the drift, not a broken schema.
    for (const model of listExpectedTables()) expect(afterBreak.tables).toContain(model);

    const escaped = removed.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    await expect(verifyProvisionedSchema({ databaseUrl: fileUrl(dbPath) })).rejects.toThrow(
      new RegExp(`not recorded as applied: [^;]*${escaped}`),
    );
  }, 600000);

  it("REFUSES to provision over a throwaway it could not remove", async () => {
    // The reachability, closed at the source: the old code swallowed the removal
    // error, so a stale file survived into a `migrate deploy` that then had
    // nothing to do and exited 0. An incomplete removal is now a hard error
    // naming the file.
    //
    // The real-world trigger is a live reader: EPERM on Windows, which is the
    // platform this defect was reproduced on, and EACCES under a read-only
    // directory on POSIX, because an open handle does not block unlink there.
    // Both are arranged below, and the arrangement is ASSERTED rather than
    // assumed: if a platform ever lets the removal through, this test fails
    // loudly instead of quietly proving nothing.
    const root = await scratchRoot("survivor");
    const survivor = join(root, THROWAWAY);
    const obstacle = join(root, "held-open");
    writeFileSync(obstacle, "a live reader would hold this open");

    /** @type {SqliteHandle | null} */
    let held: SqliteHandle | null = null;
    if (process.platform === "win32") {
      // A SQLite handle opens WITHOUT FILE_SHARE_DELETE, which is what makes
      // unlink fail on Windows. A plain fs handle does not, so this is not
      // interchangeable with fs.openSync.
      copyFileSync(obstacle, survivor);
      held = await openSqliteHandle(survivor);
    } else {
      chmodSync(root, 0o500); // r-x: the file may be read, not unlinked
    }

    const removalFailed = await (async () => {
      try {
        rmSync(survivor, { force: true, maxRetries: 3, retryDelay: 100 });
        return false;
      } catch {
        return true;
      } finally {
        if (process.platform !== "win32") chmodSync(root, 0o700);
      }
    })();
    // The precondition, asserted. A test whose mutation did not take is not a
    // test, and a skip would hide that, so this fails instead.
    expect(
      removalFailed,
      `could not obstruct removal of the throwaway on ${process.platform}, so this test would prove nothing`,
    ).toBe(true);

    // Re-establish the obstruction for the provisioner itself: the probe above
    // consumed it, and on Windows that means the file is gone.
    if (process.platform === "win32") {
      await held!.close();
      copyFileSync(obstacle, survivor);
      held = await openSqliteHandle(survivor);
    } else {
      chmodSync(root, 0o500);
    }

    try {
      await expect(
        provisionIsolatedTestDb({ root, databaseName: THROWAWAY, mode: "ci", stageMsu: false }),
      ).rejects.toThrow(/could not remove the previous throwaway database .*test\.db/);
      // And it refused rather than proceeding over the file it could not remove.
      expect(readdirSync(root)).toContain(THROWAWAY);
    } finally {
      if (held) await held.close();
      chmodSync(root, 0o700);
    }
  }, 120000);
});
