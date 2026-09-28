/**
 * P1 Task 16 / BE-027 + OP-002: the provider gate and the duplicate-finding
 * repair, proved behaviourally.
 *
 * Everything here runs against REAL databases built from the REAL migration
 * files. No assertion reads a source file to decide whether a feature exists -
 * the two source-substring guards that shipped earlier in this campaign and
 * passed while the bug was live are exactly the failure mode this file is
 * written to avoid.
 *
 * Three groups:
 *
 *   1. The repair. A pre-dedup database (real history, stopped before the
 *      unique-index migration) is built with genuine duplicate rows; the
 *      historical migration is shown to FAIL on them, the repair is shown to
 *      collapse them without losing evidence or task links, and the deploy is
 *      then shown to succeed.
 *   2. The repair migration's own gates. The SQL is shown to refuse to apply
 *      while a duplicate group survives, and to refuse again on an aborted
 *      preflight marker - so "the migration ran" and "the invariant holds" are
 *      not the same statement.
 *   3. The provider gate. PASS / FAIL / MIGRATION_BLOCKED are shown to be three
 *      distinguishable outcomes, and specifically that a REACHABLE PostgreSQL
 *      whose migration FAILS is not reported as blocked.
 *
 * THE POSTGRESQL DEPENDENCY, AND WHAT HAPPENS WITHOUT ONE. Three assertions
 * here are meaningless unless a real PostgreSQL executes the native migration
 * history. They are not allowed to pretend otherwise in either direction:
 *
 *   WITH one (VMR_TEST_POSTGRES_URL, which the `backend` CI job sets from its
 *   own postgres service) they run, and a failure is a failure.
 *
 *   WITHOUT one they STAND DOWN - never silently. The stand-down is recorded
 *   and printed as a block that says THIS IS NOT A PASS, the vitest summary
 *   reports the test as skipped rather than passed, and in any environment that
 *   PROMISED a database (CI, or VMR_REQUIRE_POSTGRES=1) it is a FAILURE
 *   instead. The last describe block in this file is the ratchet: it fails if a
 *   stand-down stops being visible, if a reachable PostgreSQL is ever claimed to
 *   be missing, or if a no-PostgreSQL run ever reports the group as passed.
 *
 * That ratchet is the point. This campaign has already shipped eleven vacuous
 * tests, and "it skipped" is the first step towards the twelfth.
 */
import { afterAll, afterEach, beforeEach, describe, expect, it } from "vitest";
import { spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { createRequire } from "node:module";
import { existsSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { repairFindingDuplicates, runSqliteMigrations, RepairError, REPAIR_MARKER } from "../scripts/repair-finding-duplicates.js";
import { runProviderGate, runProviderGateCli } from "../scripts/provider-gate.js";
import {
  appliedSqliteMigrations,
  applySqliteHistory,
  BACKEND_DIR,
  databaseUrlFor,
  disconnectAll,
  DEDUP_MIGRATION_NAME,
  disposablePostgresUrl,
  dropAllDisposablePostgresDatabases,
  DUPLICATE_IDS,
  evidenceJsonOf,
  execute,
  findingCount,
  hasFindingUniqueIndex,
  insertDevice,
  insertFinding,
  insertRow,
  insertTenant,
  insertVulnerability,
  makeTemporaryRoot,
  MigrationBlockedError,
  POSTGRES_REQUIRED_ENV,
  POSTGRES_URL_ENV_VARS,
  postgresIsMandatory,
  postgresLimitations,
  postgresAppliedMigrations,
  postgresColumnType,
  postgresHasTable,
  postgresRepairAuditRows,
  preflightMarker,
  preservedEvidenceCount,
  probePostgresAvailability,
  releaseAllTemporaryRoots,
  releaseTemporaryRoot,
  repairAuditRows,
  REPAIR_MIGRATION_NAME,
  runPrisma,
  seedDuplicateFindings,
  sql,
  standDownPostgresTest,
  statusOf,
  survivingFindingId,
  taskFindingId,
} from "./migration-fixtures.js";

/**
 * The ONLY way a test in this file that needs a real PostgreSQL is declared.
 *
 * It PROBES rather than assumes (a URL that parses is not a database), and when
 * there is no database it records and announces the stand-down and skips - or
 * throws, where the environment promised one. The body still creates and drops
 * its own disposable database, because a shared one would let one test's history
 * decide another test's verdict.
 *
 * There is deliberately no third path: a body that reaches
 * `disposablePostgresUrl` without this wrapper fails loudly when the database is
 * absent, which is the honest answer for a test whose whole subject is "the
 * native history really executes".
 */
function needsRealPostgres(name: string, body: () => Promise<void>, timeout: number) {
  it(name, async (ctx) => {
    const availability = await probePostgresAvailability();
    if (!availability.available) {
      standDownPostgresTest(name, availability.reason);
      ctx.skip();
      return;
    }
    await body();
  }, timeout);
}

const temporaryRoots: string[] = [];
let liveDatabaseUnchanged: (() => Promise<void>) | null = null;

function scratch(name: string): string {
  const root = makeTemporaryRoot(`vmr-task16-${name}-`);
  temporaryRoots.push(root);
  return join(root, "task16.db");
}

/** Tenant + device + vulnerability backing the single duplicate group below. */
async function seedScope(dbPath: string, tenantKey: string, cveId: string): Promise<void> {
  await insertTenant(dbPath, `t16-${tenantKey}`);
  await insertDevice(dbPath, "t16-d", `t16-${tenantKey}`);
  await insertVulnerability(dbPath, "t16-v", cveId);
}

/** SQLite's own sidecars. A refusal must not create or remove any of them. */
const LIVE_SIDECARS = ["-journal", "-wal", "-shm"] as const;

/**
 * What the live-database test plants at backend/prisma/dev.db when the checkout
 * has none. Deliberately not a valid SQLite file: a stranded sentinel must be
 * obvious to a human rather than something the running server would open as an
 * empty database.
 */
const LIVE_SENTINEL = "VMR TEST SENTINEL - not a database. Created by tests/migration-provider.test.ts and removed when it finishes.\n";

/**
 * The LIVE database's real path, located from THIS FILE and never from `process.cwd()`.
 *
 * Both live-database sites below used `join(process.cwd(), "prisma", "dev.db")`, and this suite
 * is collected by the repo-root vitest config as well as by backend's own - so from the root
 * that spelled `<repoRoot>/prisma/dev.db`, a path that does not exist.
 *
 * The consequence is worse than a failure, because neither site fails:
 *
 *   - `fingerprintLiveDatabase` returns `null` when the file is absent, so "the live database
 *     was not written" compared `null` with `null` and PASSED. That guard - the one that
 *     catches a gate deleting a 118 MB dev.db - is silently disarmed by a wrong directory,
 *     and `AGENTS.md`'s rule that `dev.db` is only ever hashed, never opened for writing, is
 *     exactly the property it was there to protect.
 *   - `refuses to touch the live database` planted its SENTINEL at the wrong path, into a
 *     `prisma/` directory that does not exist there, so the one case guarding the data-loss bug
 *     went red on an ENOENT rather than on the guard.
 *
 * A guard that cannot see its subject is not a guard. Same rule, same reason, as
 * `stale-test-db.ts`'s `PRISMA_DIR`.
 */
const BACKEND_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const LIVE_DATABASE = join(BACKEND_ROOT, "prisma", "dev.db");

const SCOPE_AT = new Date("2026-09-01T00:00:00.000Z").toISOString();

/** One finding in that group, at a fixed instant so ordering is deterministic. */
function fixtureFinding(
  suffix: string,
  tenantKey: string,
  overrides: Record<string, string | number | null> = {},
): Record<string, string | number | null> {
  return {
    id: `t16-${suffix}`,
    tenantId: `t16-${tenantKey}`,
    deviceId: "t16-d",
    vulnerabilityId: "t16-v",
    status: "open",
    riskScore: 1,
    firstSeen: SCOPE_AT,
    lastSeen: SCOPE_AT,
    ...overrides,
  };
}

beforeEach(() => {
  temporaryRoots.length = 0;
});

afterEach(async () => {
  // Disconnect BEFORE removing: an open Prisma client holds the SQLite file, and
  // on Windows the directory cannot be removed until it is closed.
  await disconnectAll();
  for (const root of [...temporaryRoots]) releaseTemporaryRoot(root);
  if (liveDatabaseUnchanged) await liveDatabaseUnchanged();
});

afterAll(async () => {
  await dropAllDisposablePostgresDatabases();
  await releaseAllTemporaryRoots();
  await disconnectAll();
});

/** Synchronous fingerprint, for assertions that must run inside a test body. */
function fingerprintSync(path: string): string {
  // eslint-disable-next-line @typescript-eslint/no-var-requires
  const { createHash } = require("node:crypto") as typeof import("node:crypto");
  const { readFileSync } = require("node:fs") as typeof import("node:fs");
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

/** Capture the live database's fingerprint so a leak is caught, not assumed. */
async function fingerprintLiveDatabase(): Promise<string | null> {
  const { createHash } = await import("node:crypto");
  const { readFileSync } = await import("node:fs");
  const live = LIVE_DATABASE;
  if (!existsSync(live)) return null;
  return createHash("sha256").update(readFileSync(live)).digest("hex");
}

describe("Task 16: the immutable unique migration cannot repair itself", () => {
  it("fails to deploy onto a pre-dedup database that still holds duplicate findings", async () => {
    const before = await fingerprintLiveDatabase();
    liveDatabaseUnchanged = async () => {
      expect(await fingerprintLiveDatabase()).toBe(before);
    };
    const dbPath = await seedDuplicateFindings(scratch("unrepaired"));
    // Precondition, asserted so this test cannot pass for the wrong reason.
    expect(await findingCount(dbPath, DUPLICATE_IDS.deviceId, DUPLICATE_IDS.vulnerabilityId)).toBe(3);
    expect(await hasFindingUniqueIndex(dbPath)).toBe(false);

    // The historical migration is applied history and is never edited to make
    // this pass. It has to fail, and that failure is the whole reason the
    // preflight exists.
    expect(() => runPrisma(["migrate", "deploy", "--schema=prisma/schema.sqlite.prisma"], { databaseUrl: databaseUrlFor(dbPath) })).toThrow();
    expect(await hasFindingUniqueIndex(dbPath)).toBe(false);
    expect(await findingCount(dbPath, DUPLICATE_IDS.deviceId, DUPLICATE_IDS.vulnerabilityId)).toBe(3);
  }, 300_000);
});

describe("Task 16: duplicate repair runs BEFORE the deploy, never instead of it", () => {
  it("collapses duplicates, keeps the oldest row, preserves evidence, repoints tasks, then migrates", async () => {
    const dbPath = await seedDuplicateFindings(scratch("repaired"));
    expect(await findingCount(dbPath, DUPLICATE_IDS.deviceId, DUPLICATE_IDS.vulnerabilityId)).toBe(3);

    const { report, deploy } = await runSqliteMigrations(dbPath);

    expect(report.status).toBe("resolved");
    expect(report.duplicateGroups).toBe(1);
    expect(report.resolvedRows).toBe(2);
    expect(deploy.ok).toBe(true);

    // One row left, and it is the OLDEST one - chosen by (firstSeen, rowid, id),
    // never by query-planner order.
    const survivor = await survivingFindingId(dbPath, DUPLICATE_IDS.deviceId, DUPLICATE_IDS.vulnerabilityId);
    expect(survivor).toBe(DUPLICATE_IDS.oldest);
    expect(await findingCount(dbPath, DUPLICATE_IDS.deviceId, DUPLICATE_IDS.vulnerabilityId)).toBe(1);

    // The evidence lived on a row that was discarded, and must still be there.
    expect(await preservedEvidenceCount(dbPath, DUPLICATE_IDS.deviceId, DUPLICATE_IDS.vulnerabilityId)).toBeGreaterThan(0);
    expect(await evidenceJsonOf(dbPath, survivor)).toContain("t16-evidence");

    // The lifecycle fact advances; a repair never moves a finding backwards.
    expect(await statusOf(dbPath, survivor)).toBe("triaged");

    // Remediation history is not lost: the task followed its finding.
    expect(await taskFindingId(dbPath, DUPLICATE_IDS.taskId)).toBe(survivor);

    // The unique index now exists, and the deploy recorded BOTH the historical
    // dedup migration and this task's repair migration.
    expect(await hasFindingUniqueIndex(dbPath)).toBe(true);
    const applied = await appliedSqliteMigrations(dbPath);
    expect(applied).toContain(DEDUP_MIGRATION_NAME);
    expect(applied).toContain(REPAIR_MIGRATION_NAME);

    // The preflight marker is the migration's input, and it says it resolved.
    const marker = await preflightMarker(dbPath);
    expect(marker).toMatchObject({ status: "resolved", duplicateGroups: 1, resolvedRows: 2, unresolvedGroups: 0 });
    expect(JSON.parse(marker!.reportJson)).toMatchObject({ status: "resolved", resolvedRows: 2 });
  }, 300_000);

  it("enforces the dedup index afterwards: a third insert is refused", async () => {
    const dbPath = await seedDuplicateFindings(scratch("enforced"));
    await runSqliteMigrations(dbPath);
    const now = new Date("2026-09-02T00:00:00.000Z").toISOString();
    const insert = (id: string) =>
      `INSERT INTO "Finding" ("id","tenantId","deviceId","vulnerabilityId","status","riskScore","firstSeen","lastSeen")
       VALUES ('${id}','${DUPLICATE_IDS.tenantId}','${DUPLICATE_IDS.deviceId}','${DUPLICATE_IDS.vulnerabilityId}','open',1,'${now}','${now}')`;
    await expect(execute(dbPath, insert("finding-t16-third"))).rejects.toThrow(/UNIQUE|constraint/i);
    expect(await findingCount(dbPath, DUPLICATE_IDS.deviceId, DUPLICATE_IDS.vulnerabilityId)).toBe(1);
  }, 300_000);

  it("is idempotent: a rerun over an already-repaired database changes nothing", async () => {
    const dbPath = await seedDuplicateFindings(scratch("rerun"));
    await runSqliteMigrations(dbPath);
    const survivor = await survivingFindingId(dbPath, DUPLICATE_IDS.deviceId, DUPLICATE_IDS.vulnerabilityId);
    const evidence = await evidenceJsonOf(dbPath, survivor);

    const second = await repairFindingDuplicates(dbPath);
    expect(second.status).toBe("resolved");
    expect(second.duplicateGroups).toBe(0);
    expect(second.resolvedRows).toBe(0);
    expect(await survivingFindingId(dbPath, DUPLICATE_IDS.deviceId, DUPLICATE_IDS.vulnerabilityId)).toBe(survivor);
    expect(await evidenceJsonOf(dbPath, survivor)).toBe(evidence);
    expect(await taskFindingId(dbPath, DUPLICATE_IDS.taskId)).toBe(survivor);
  }, 300_000);

  it("reports a clean database as a resolved no-op rather than inventing work", async () => {
    const dbPath = applySqliteHistory(scratch("clean"), { until: REPAIR_MIGRATION_NAME });
    const report = await repairFindingDuplicates(dbPath);
    expect(report).toMatchObject({ status: "resolved", duplicateGroups: 0, resolvedRows: 0, unresolved: [] });
    expect(await preflightMarker(dbPath)).toMatchObject({ status: "resolved" });
  }, 300_000);

  it("refuses to deploy when the preflight did not resolve", async () => {
    const dbPath = applySqliteHistory(scratch("unresolved"), { until: DEDUP_MIGRATION_NAME });
    await seedScope(dbPath, "x", "CVE-2026-2222");
    // One dismissed, one false_positive: two different operator decisions in one
    // group. There is no rule that says which is the truth, so the repair must
    // not pick.
    await insertFinding(dbPath, fixtureFinding("f1", "x", { status: "dismissed" }));
    await insertFinding(dbPath, fixtureFinding("f2", "x", { status: "false_positive" }));

    const failure = await repairFindingDuplicates(dbPath).catch((error: unknown) => error);
    expect(failure).toBeInstanceOf(RepairError);
    expect(failure).toMatchObject({ code: "REPAIR_UNRESOLVED_RELATIONSHIP" });
    const reasons = (failure as RepairError).report?.unresolved.map((item) => item.reason) ?? [];
    expect(reasons).toContain("CONFLICTING_OPERATOR_DECISIONS");

    // Nothing was written. The operator's rows are exactly as they were.
    expect(await findingCount(dbPath, "t16-d", "t16-v")).toBe(2);
    expect(await hasFindingUniqueIndex(dbPath)).toBe(false);

    // And the marker says so, which is what stops the migration from treating
    // an abandoned repair as a finished one.
    expect(await preflightMarker(dbPath)).toMatchObject({ status: "unresolved", unresolvedGroups: 1 });
    // runSqliteMigrations re-runs the preflight, and an unresolved repair is an
    // error whether or not a deploy was asked for: there is no "repair-only,
    // ignore the result" mode.
    const deployAttempt = await runSqliteMigrations(dbPath).catch((error: unknown) => error);
    expect(deployAttempt).toBeInstanceOf(RepairError);
    expect(deployAttempt).toMatchObject({ code: "REPAIR_UNRESOLVED_RELATIONSHIP" });
    // Refused means no deploy happened.
    expect(await appliedSqliteMigrations(dbPath)).not.toContain(REPAIR_MIGRATION_NAME);
  }, 300_000);

  it("aborts rather than guessing when two rows disagree on tenant", async () => {
    const dbPath = applySqliteHistory(scratch("crosstenant"), { until: DEDUP_MIGRATION_NAME });
    await seedScope(dbPath, "a", "CVE-2026-3333");
    await insertTenant(dbPath, "t16-b");
    await insertFinding(dbPath, fixtureFinding("f1", "a"));
    await insertFinding(dbPath, fixtureFinding("f2", "b"));
    const failure = await repairFindingDuplicates(dbPath).catch((error: unknown) => error);
    expect(failure).toMatchObject({ code: "REPAIR_UNRESOLVED_RELATIONSHIP" });
    expect((failure as RepairError).report?.unresolved[0]?.reason).toBe("CROSS_TENANT_DUPLICATE");
    expect(await findingCount(dbPath, "t16-d", "t16-v")).toBe(2);
  }, 300_000);

  it("aborts rather than destroying evidence when two rows carry different evidence", async () => {
    const dbPath = applySqliteHistory(scratch("evidence"), { until: DEDUP_MIGRATION_NAME });
    await seedScope(dbPath, "x", "CVE-2026-4444");
    await insertFinding(dbPath, fixtureFinding("f1", "x", { evidenceJson: JSON.stringify({ kind: "trivy", a: 1 }) }));
    await insertFinding(dbPath, fixtureFinding("f2", "x", { evidenceJson: JSON.stringify({ kind: "correlation", b: 2 }) }));
    const failure = await repairFindingDuplicates(dbPath).catch((error: unknown) => error);
    expect((failure as RepairError).report?.unresolved[0]?.reason).toBe("CONFLICTING_EVIDENCE");
    expect(await findingCount(dbPath, "t16-d", "t16-v")).toBe(2);
  }, 300_000);

  it("merges evidence that differs only in key order instead of aborting", async () => {
    const dbPath = applySqliteHistory(scratch("evidence-same"), { until: DEDUP_MIGRATION_NAME });
    await seedScope(dbPath, "x", "CVE-2026-5555");
    await insertFinding(dbPath, fixtureFinding("f1", "x", { evidenceJson: JSON.stringify({ kind: "trivy", a: 1, b: 2 }) }));
    await insertFinding(dbPath, fixtureFinding("f2", "x", { evidenceJson: JSON.stringify({ b: 2, a: 1, kind: "trivy" }) }));
    const report = await repairFindingDuplicates(dbPath);
    expect(report.status).toBe("resolved");
    expect(await findingCount(dbPath, "t16-d", "t16-v")).toBe(1);
    expect(await preservedEvidenceCount(dbPath, "t16-d", "t16-v")).toBe(1);
  }, 300_000);
});

describe("Task 16: the repair migration refuses to certify a broken invariant", () => {
  /** A database migrated to everything except this task's own migration. */
  function beforeRepairMigration(name: string): string {
    return applySqliteHistory(scratch(name), { until: REPAIR_MIGRATION_NAME });
  }

  it("records a measured audit row for a healthy database", async () => {
    const dbPath = beforeRepairMigration("audit-ok");
    await runSqliteMigrations(dbPath, { deploy: false });
    const { deploy } = await runSqliteMigrations(dbPath);
    expect(deploy.ok).toBe(true);
    const rows = await repairAuditRows(dbPath);
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ migration: REPAIR_MIGRATION_NAME, provider: "sqlite", preflight: "resolved", duplicateGroups: 0, unresolved: 0 });
    expect(rows[0].resolvedRows).toBe(0);
  }, 300_000);

  it("still applies under a plain `migrate deploy` that never ran the preflight", async () => {
    // This is the path run-windows.ps1, backend/e2e-test.ps1 and
    // tests/provision-isolated-db.mjs all take: a bare `prisma migrate deploy`
    // against a database that already has the Finding table and the dedup index.
    // The repair migration must NOT require a marker - demanding one would break
    // every sanctioned deploy caller, including the operator-approved live
    // migration - and it must record that no preflight ran rather than implying
    // one did.
    const dbPath = beforeRepairMigration("audit-nopreflight");
    expect(await hasFindingUniqueIndex(dbPath)).toBe(true);
    // No preflight has run: the marker table does not exist yet.
    expect(await preflightMarker(dbPath)).toBeNull();

    runPrisma(["migrate", "deploy", "--schema=prisma/schema.sqlite.prisma"], { databaseUrl: databaseUrlFor(dbPath) });

    expect(await appliedSqliteMigrations(dbPath)).toContain(REPAIR_MIGRATION_NAME);
    const rows = await repairAuditRows(dbPath);
    expect(rows).toHaveLength(1);
    // "absent" is the honest answer: the invariant was verified, but no repair
    // was needed and none was run.
    expect(rows[0]).toMatchObject({ provider: "sqlite", preflight: "absent", duplicateGroups: 0, unresolved: 0 });
    // The report it stores says the same thing, so an operator reading the row
    // is never told a repair happened when it did not.
    const stored = (await sql(dbPath, `SELECT "reportJson" FROM "SchemaRepairAudit"`)) as Array<{ reportJson: string }>;
    expect(JSON.parse(stored[0].reportJson)).toMatchObject({ source: "no-preflight", marker: REPAIR_MIGRATION_NAME });
  }, 300_000);

  it("refuses to apply while a duplicate group survives, and leaves no audit row behind", async () => {
    const dbPath = beforeRepairMigration("audit-dupe");
    // Remove the dedup guarantee and plant a duplicate: exactly the state a
    // database assembled outside the ledger can be in.
    await execute(dbPath, `DROP INDEX IF EXISTS "Finding_deviceId_vulnerabilityId_key"`);
    await seedScope(dbPath, "y", "CVE-2026-6666");
    await insertFinding(dbPath, fixtureFinding("f1", "y"));
    await insertFinding(dbPath, fixtureFinding("f2", "y"));
    expect(await findingCount(dbPath, "t16-d", "t16-v")).toBe(2);

    // Deploy WITHOUT the preflight: this is `prisma migrate deploy` exactly as
    // every other caller (run-windows.ps1, the test provisioner) runs it, and
    // the migration SQL is the only thing left to notice.
    const deploy = () => runPrisma(["migrate", "deploy", "--schema=prisma/schema.sqlite.prisma"], { databaseUrl: databaseUrlFor(dbPath) });
    let deployError: unknown = null;
    try {
      deploy();
    } catch (error) {
      deployError = error;
    }
    expect(deployError, "the repair migration must refuse a database that still holds a duplicate").toBeTruthy();
    // And it refused BEFORE certifying anything: no audit row, and the migration
    // is not recorded as applied.
    expect(await repairAuditRows(dbPath)).toEqual([]);
    expect(await appliedSqliteMigrations(dbPath)).not.toContain(REPAIR_MIGRATION_NAME);
    // The data is untouched - a refusal is not a silent repair.
    expect(await findingCount(dbPath, "t16-d", "t16-v")).toBe(2);
  }, 300_000);

  it("refuses to apply when the dedup index is missing even with zero duplicates", async () => {
    const dbPath = beforeRepairMigration("audit-noindex");
    await execute(dbPath, `DROP INDEX IF EXISTS "Finding_deviceId_vulnerabilityId_key"`);
    expect(await findingCount(dbPath, "no-such-device", "no-such-vuln")).toBe(0);

    let deployError: unknown = null;
    try {
      runPrisma(["migrate", "deploy", "--schema=prisma/schema.sqlite.prisma"], { databaseUrl: databaseUrlFor(dbPath) });
    } catch (error) {
      deployError = error;
    }
    expect(deployError, "a database with no dedup guarantee must not be certified").toBeTruthy();
    expect(await repairAuditRows(dbPath)).toEqual([]);
  }, 300_000);

  it("refuses to apply on a preflight marker that recorded an unresolved group", async () => {
    const dbPath = beforeRepairMigration("audit-unresolved");
    await repairFindingDuplicates(dbPath, { marker: REPAIR_MARKER });
    await execute(
      dbPath,
      `UPDATE "VmrSchemaRepairPreflight" SET "status" = 'unresolved', "unresolvedGroups" = 3 WHERE "marker" = '${REPAIR_MIGRATION_NAME}'`,
    );
    let deployError: unknown = null;
    try {
      runPrisma(["migrate", "deploy", "--schema=prisma/schema.sqlite.prisma"], { databaseUrl: databaseUrlFor(dbPath) });
    } catch (error) {
      deployError = error;
    }
    expect(deployError, "an abandoned repair must not be mistaken for a finished one").toBeTruthy();
    expect(await repairAuditRows(dbPath)).toEqual([]);
  }, 300_000);
});

describe("Task 16: the provider gate tells BLOCKED from FAILED", () => {
  const gateArgs = (dbPath: string) => ({
    sqliteUrl: `file:${dbPath.replace(/\\/g, "/")}`,
    sqliteSchema: "prisma/schema.sqlite.prisma",
    postgresSchema: "prisma/schema.prisma",
    migrationDir: "prisma/postgres-migrations",
    baseline: "prisma/postgres-migrations/20260924000000_baseline/migration.sql",
  });

  it("reports MIGRATION_BLOCKED - never a pass - when no PostgreSQL URL is supplied", async () => {
    const dbPath = scratch("gate-nourl");
    const report = await runProviderGate(gateArgs(dbPath));
    expect(report.status).toBe("blocked");
    expect(report.code).toBe("MIGRATION_BLOCKED");
    expect(report.postgres.attempted).toBe(false);
    // The SQLite half still really ran, and really passed - a blocked check is
    // not a check that failed.
    expect(report.sqlite.repairReport).toBeDefined();
    expect(report.steps.filter((step) => step.half === "sqlite").every((step) => step.ok)).toBe(true);
  }, 300_000);

  it("reports MIGRATION_BLOCKED, not FAIL, for an unreachable PostgreSQL", async () => {
    const dbPath = scratch("gate-unreachable");
    const report = await runProviderGate({
      ...gateArgs(dbPath),
      // A syntactically valid URL on a port nothing listens on.
      postgresUrl: "postgresql://nobody:nobody@127.0.0.1:1/none",
    });
    expect(report.status).toBe("blocked");
    expect(report.code).toBe("MIGRATION_BLOCKED");
    expect(report.postgres.attempted).toBe(true);
    expect(report.postgres.blocked).toBe(true);
    // The whole point: the native history was never executed, and the report
    // must not pretend otherwise.
    expect(report.postgres.applied).toEqual([]);
  }, 300_000);

  needsRealPostgres(
    "reports FAIL, not BLOCKED, when a REACHABLE PostgreSQL migration fails",
    async () => {
      const url = await disposablePostgresUrl("vmr_t16_gatefail");
      const dbPath = scratch("gate-pgfail");
      // A baseline that is not the directory's real baseline: the runner reaches
      // the database, reads it, and refuses on a checksum. That is a
      // deterministic failure and must never be reported as "blocked".
      const report = await runProviderGate({ ...gateArgs(dbPath), postgresUrl: url, baseline: "prisma/postgres-migrations/20260925000000_command_security/migration.sql" });
      expect(report.status).toBe("fail");
      expect(report.code).not.toBe("MIGRATION_BLOCKED");
      expect(report.postgres.blocked).toBe(false);
      expect(report.postgres.applied).toEqual([]);
    },
    300_000,
  );

  it("reports FAIL for a broken SQLite half even with no PostgreSQL at all", async () => {
    const dbPath = scratch("gate-sqlitefail");
    const report = await runProviderGate({ ...gateArgs(dbPath), sqliteSchema: "prisma/schema.does-not-exist.prisma" });
    // Rule 1: the SQLite half can only ever fail, and a missing PostgreSQL must
    // never absorb it into a "blocked".
    expect(report.status).toBe("fail");
    expect(report.code).toBe("GATE_SCHEMA_MISSING");
    expect(report.postgres.attempted).toBe(false);
  }, 300_000);

  it("refuses to touch the live database", async () => {
    // The real live path, in a worktree that HAS one. This test used to assert
    // only the report's status and code, and PASSED while the gate's own cleanup
    // deleted a 118 MB dev.db: the gate refused to migrate it in the try block,
    // returned early, and the `finally` then unlinked the very path it had
    // refused. A refusal that still destroys the file is not a refusal, and a
    // test named "refuses to touch the live database" that does not check the
    // file is still there is a test that asserts the opposite of its name.
    const live = LIVE_DATABASE;
    // A clean checkout has no dev.db, and EVERY CI runner is a clean checkout,
    // so demanding one that is not there made this assertion - the one guarding
    // a real data-loss bug - fail for a reason that has nothing to do with the
    // guard. When there is no live database, plant a SENTINEL at the real path
    // instead, and assert the same two things about it. The sentinel is written
    // with `wx`, so if an operator's dev.db appears between the check and the
    // write this throws rather than overwriting a byte of theirs, and it is
    // removed only when this test is the one that created it.
    const plantedSentinel = !existsSync(live);
    if (plantedSentinel) writeFileSync(live, LIVE_SENTINEL, { flag: "wx" });
    try {
      expect(existsSync(live), "this test is only meaningful where a live dev.db exists, or where the sentinel it planted").toBe(true);
      const before = fingerprintSync(live);
      const sidecarsBefore = LIVE_SIDECARS.map((suffix) => existsSync(live + suffix));

      const report = await runProviderGate({ ...gateArgs(live) });
      expect(report.status).toBe("fail");
      expect(report.code).toBe("GATE_REFUSED_LIVE_DATABASE");

      // The refusal must be a refusal, not a report about a deletion.
      expect(existsSync(live), "the gate DELETED the live database it refused to migrate").toBe(true);
      expect(fingerprintSync(live), "the live database was MODIFIED").toBe(before);
      // A sidecar the gate created (or removed) would mean it opened the
      // database it refused. An operator's own WAL sidecar is not evidence of
      // anything, so the comparison is against the state before the run.
      for (const [index, suffix] of LIVE_SIDECARS.entries()) {
        expect(existsSync(live + suffix), `the gate ${sidecarsBefore[index] ? "removed" : "created"} the live database's ${suffix} sidecar`).toBe(sidecarsBefore[index]);
      }
      // And the report must say so, so an operator can see the refusal was honoured.
      expect(
        report.steps.some((s: { name: string; ok: boolean }) => s.name === "refused-live-database-preserved" && s.ok),
        "the gate did not record that it preserved the refused file"
      ).toBe(true);
    } finally {
      if (plantedSentinel) rmSync(live, { force: true });
    }
  }, 120_000);

  it("FAILS when the checkout is left holding the PostgreSQL client, instead of calling a lock the reason", async () => {
    // The gate's side-effect contract is "leave the SQLite client behind",
    // because `prisma generate` replaced it. Until now that claim was settled
    // from the restore child's exit status and a textual match on "being used
    // by another process" - an INFERENCE. On a loaded machine, where that
    // generate is slow enough to collide with the query engine the vitest
    // process is holding, the inference is exactly what is least reliable, and
    // being wrong is not this gate's verdict: it is every LATER SQLite test in
    // the checkout dying with "the URL must start with the protocol
    // postgresql://" and no visible cause.
    //
    // So the end state is read off the filesystem. The client's provider is
    // injected here (the seam exists for exactly this) to be `postgresql`,
    // which is what the PostgreSQL generate leaves behind, and the restore is
    // made to fail with a message that DOES look like a lock - the shape that
    // used to be waved through as "the SQLite client was never displaced".
    const dbPath = scratch("gate-displaced");
    const report = await runProviderGate({
      ...gateArgs(dbPath),
      runCommand: (args: string[]) => {
        const generating = args[0] === "generate";
        if (!generating) return { ok: true, stdout: "", stderr: "" };
        if (args.some((a) => a.includes("schema.prisma") && !a.includes("sqlite"))) {
          return { ok: true, stdout: "", stderr: "" }; // the PostgreSQL generate
        }
        // The restore: failed, and unmistakably a locked engine.
        return { ok: false, status: 1, stdout: "", stderr: "Error: EPERM: operation not permitted, rename 'C:\\repo\\node_modules\\.prisma\\client\\query_engine-windows.dll.node' - the query_engine binary is being used by another process" };
      },
      readClientProvider: () => "postgresql",
    });

    expect(report.code, JSON.stringify(report.steps, null, 2)).toBe("GATE_SQLITE_CLIENT_NOT_RESTORED");
    // NOT `blocked`. A blocked gate means a check did not happen; leaving the
    // checkout unusable is something that went wrong, and reporting it as
    // blocked is how a green run hides a broken tree.
    expect(report.status).toBe("fail");
    const step = report.steps.find((s: { name: string }) => s.name === "restore-sqlite-client");
    expect(step?.ok, "the gate recorded a displaced PostgreSQL client as restored").toBe(false);
    expect(step?.deferred, "a displaced client is not a deferred restore").toBeFalsy();
  }, 30_000);

  it("still calls a locked restore deferred when the SQLite client really is on disk", async () => {
    // The counterweight, and the reason the check above is not a blanket
    // failure: a vitest process holding the query engine makes the restore fail
    // on Windows, and that is genuinely harmless WHEN the client was never
    // displaced. Requiring the files to back the claim keeps the cheap case
    // cheap.
    const dbPath = scratch("gate-locked");
    const report = await runProviderGate({
      ...gateArgs(dbPath),
      runCommand: (args: string[]) => {
        if (args[0] !== "generate") return { ok: true, stdout: "", stderr: "" };
        return { ok: false, status: 1, stdout: "", stderr: "Error: EPERM: operation not permitted, rename 'C:\\repo\\node_modules\\.prisma\\client\\query_engine-windows.dll.node' - the query_engine binary is being used by another process" };
      },
      readClientProvider: () => "sqlite",
    });

    expect(report.code).not.toBe("GATE_SQLITE_CLIENT_NOT_RESTORED");
    const step = report.steps.find((s: { name: string }) => s.name === "restore-sqlite-client");
    expect(step?.ok, "a locked engine with the SQLite client on disk is not a failure").toBe(true);
    expect(step?.deferred).toBe(true);
  }, 30_000);

  it("removes the disposable SQLite file and leaves the SQLite client usable", async () => {
    const dbPath = scratch("gate-cleanup");
    expect(existsSync(dbPath)).toBe(false);
    await runProviderGate(gateArgs(dbPath));
    // Disposable means disposable.
    expect(existsSync(dbPath)).toBe(false);
    // And the working tree still has a SQLite client: running the gate (which
    // generates the PostgreSQL client) must not break every later SQLite test.
    const { PrismaClient } = await import("@prisma/client");
    const probe = applySqliteHistory(scratch("gate-probe"), { until: REPAIR_MIGRATION_NAME });
    const client = new PrismaClient({ datasources: { db: { url: databaseUrlFor(probe) } } });
    try {
      await client.$connect();
      const rows = await client.$queryRawUnsafe<Array<{ n: number }>>(`SELECT COUNT(*) AS n FROM sqlite_master WHERE type='table'`);
      expect(rows[0].n).toBeGreaterThan(0);
    } finally {
      await client.$disconnect();
    }
  }, 300_000);

  it("exits 2 for blocked and 1 for failed, so a caller can tell them apart", async () => {
    const cli = (name: string, schema: string) => [
      "--sqlite-url",
      `file:${scratch(name).replace(/\\/g, "/")}`,
      "--sqlite-schema",
      schema,
      "--postgres-schema",
      "prisma/schema.prisma",
      "--migration-dir",
      "prisma/postgres-migrations",
      "--baseline",
      "prisma/postgres-migrations/20260924000000_baseline/migration.sql",
    ];
    // No URL: the CLI must report blocked, and the exit code must be 2 - not 0.
    expect(await runProviderGateCli(cli("gate-cli-blocked", "prisma/schema.sqlite.prisma"))).toBe(2);
    expect(await runProviderGateCli(cli("gate-cli-failed", "prisma/schema.nope.prisma"))).toBe(1);
  }, 300_000);
});

describe("Task 16: the native PostgreSQL history is executed, not assumed", () => {
  needsRealPostgres(
    "applies the whole ordered history to a real disposable PostgreSQL and records the repair audit",
    async () => {
      const url = await disposablePostgresUrl("vmr_t16_real");
      const dbPath = scratch("pg-real");
      const report = await runProviderGate({
        sqliteUrl: `file:${dbPath.replace(/\\/g, "/")}`,
        sqliteSchema: "prisma/schema.sqlite.prisma",
        postgresSchema: "prisma/schema.prisma",
        migrationDir: "prisma/postgres-migrations",
        baseline: "prisma/postgres-migrations/20260924000000_baseline/migration.sql",
        postgresUrl: url,
      });

      expect(report.status, JSON.stringify(report, null, 2)).toBe("pass");
      expect(report.postgres.attempted).toBe(true);
      expect(report.postgres.blocked).toBe(false);

      // The native history really ran, in order, and includes this task's twin.
      const applied = await postgresAppliedMigrations(url);
      expect(applied[0]).toBe("20260924000000_baseline");
      expect(applied).toContain("20260925000000_command_security");
      expect(applied).toContain(REPAIR_MIGRATION_NAME);
      expect(applied).toEqual([...applied].sort());

      // The provider-native types are provider-native: JSON on PostgreSQL, and
      // the repair audit exists in the same shape the SQLite side produced.
      expect(await postgresHasTable(url, "Finding")).toBe(true);
      expect(await postgresColumnType(url, "Finding", "evidenceJson")).toBe("jsonb");
      const audit = await postgresRepairAuditRows(url);
      expect(audit).toHaveLength(1);
      expect(audit[0]).toMatchObject({ migration: REPAIR_MIGRATION_NAME, provider: "postgresql", preflight: "absent", duplicateGroups: 0, unresolved: false });
    },
    600_000,
  );

  needsRealPostgres(
    "is idempotent: a second gate run skips the applied history and changes nothing",
    async () => {
      const url = await disposablePostgresUrl("vmr_t16_idem");
      const args = {
        sqliteUrl: `file:${scratch("pg-idem").replace(/\\/g, "/")}`,
        sqliteSchema: "prisma/schema.sqlite.prisma",
        postgresSchema: "prisma/schema.prisma",
        migrationDir: "prisma/postgres-migrations",
        baseline: "prisma/postgres-migrations/20260924000000_baseline/migration.sql",
        postgresUrl: url,
      };
      const first = await runProviderGate(args);
      expect(first.status).toBe("pass");
      expect(first.postgres.applied.length).toBeGreaterThan(0);

      const second = await runProviderGate(args);
      expect(second.status).toBe("pass");
      expect(second.postgres.applied).toEqual([]);
      expect(second.postgres.skipped.length).toBe(first.postgres.applied.length);
      // Exactly one audit row: re-running must not pile up records.
      expect(await postgresRepairAuditRows(url)).toHaveLength(1);
    },
    600_000,
  );
});

/* -------------------------------------------------------------------------- */
/* The ratchet: a stand-down nobody can see is a silent pass                   */
/* -------------------------------------------------------------------------- */

/** The three tests whose subject is a native history executed on real PostgreSQL. */
const REAL_POSTGRES_TESTS = [
  "reports FAIL, not BLOCKED, when a REACHABLE PostgreSQL migration fails",
  "applies the whole ordered history to a real disposable PostgreSQL and records the repair audit",
  "is idempotent: a second gate run skips the applied history and changes nothing",
] as const;

function vitestCliPath(): string {
  const require = createRequire(join(BACKEND_DIR, "noop.js"));
  const pkgPath = require.resolve("vitest/package.json");
  const pkg = JSON.parse(readFileSync(pkgPath, "utf8")) as { bin?: string | Record<string, string> };
  const binRel = typeof pkg.bin === "string" ? pkg.bin : pkg.bin?.vitest;
  if (!binRel) throw new Error("ratchet: could not resolve the vitest CLI entry");
  return join(pkgPath.replace(/package\.json$/, ""), binRel);
}

/** A -t pattern that selects exactly the three, without hand-copying them. */
const REAL_POSTGRES_FILTER = REAL_POSTGRES_TESTS.map((name) => name.split(" ").slice(0, 4).join(" ")).join("|");

/**
 * Run THIS FILE's real-PostgreSQL group again, in a child process, under a
 * chosen environment, and report what the run actually did.
 *
 * A child process is the point: the question is "what does a human reading the
 * run see", and the only honest way to answer that is to produce a run and read
 * it. It is the shape this repo already trusts for its other ratchets - the
 * Pester contract suites assert a process contract, never a source string.
 */
function runRealPostgresGroupInChild({ strict }: { strict: boolean }): { status: number | null; output: string } {
  const env: NodeJS.ProcessEnv = { ...process.env };
  for (const name of POSTGRES_URL_ENV_VARS) delete env[name];
  delete env.VMR_TEST_MSU_ROOT;
  // Its own throwaway database, so the child can never rewrite the one this run
  // is using, and its own strictness decision.
  const childDatabase = `test-pgci-ratchet-${randomUUID().replace(/-/g, "").slice(0, 8)}.db`;
  env.VMR_TEST_DB = childDatabase;
  env.DATABASE_URL = `file:./${childDatabase}`;
  if (strict) {
    env[POSTGRES_REQUIRED_ENV] = "1";
  } else {
    delete env[POSTGRES_REQUIRED_ENV];
    delete env.CI;
  }
  const result = spawnSync(
    process.execPath,
    [vitestCliPath(), "run", "tests/migration-provider.test.ts", "--fileParallelism", "false", "--reporter", "verbose", "-t", REAL_POSTGRES_FILTER],
    { cwd: BACKEND_DIR, env, encoding: "utf8", timeout: 20 * 60_000, maxBuffer: 64 * 1024 * 1024 },
  );
  // The child provisions its own throwaway database and never removes it, so
  // every run of this ratchet left a test-pgci-ratchet-*.db in backend/prisma.
  // Four had accumulated before this was noticed, and gitignore is exactly why
  // they were invisible: `git status` stayed clean the whole time. A per-run
  // artifact that nobody deletes is a slow leak into the developer's tree, and
  // the same class as the snapshot directory this campaign moved to TEMP.
  //
  // Cleaned in a finally because a thrown spawn or a timeout must not leak either.
  try {
    return { status: result.status, output: `${String(result.stdout ?? "")}\n${String(result.stderr ?? "")}` };
  } finally {
    for (const suffix of ["", "-wal", "-shm", "-journal"]) {
      try { rmSync(join(BACKEND_DIR, "prisma", childDatabase + suffix), { force: true }); } catch { /* temp will do */ }
    }
  }
}

describe("Task 16: a missing PostgreSQL is a recorded limitation, never a silent pass", () => {
  it("announces every stand-down with the test name, the reason, and the way to run it", async () => {
    const availability = await probePostgresAvailability();
    const limitations = postgresLimitations();

    if (availability.available) {
      // The CI guard, and the one that matters most there: a run that HAD a
      // reachable PostgreSQL and still stood a gate down is claiming coverage it
      // did not produce. This is where that claim dies.
      expect(limitations, `a reachable PostgreSQL (${availability.reason}) must never be reported as unavailable`).toEqual([]);
      return;
    }

    // No PostgreSQL: every gate in the group must have stood down - all of them,
    // each by name, with a reason, and announced in a form that cannot be read as
    // ordinary output. A partial stand-down is the quiet version of the same lie:
    // one of the three is reported as neither run nor skipped.
    expect(
      limitations.map((limitation) => limitation.test).sort(),
      "the number of recorded stand-downs does not match the number of tests that need a real PostgreSQL. If you ran a single test with -t, run the file instead - a stand-down is only countable when the group actually ran",
    ).toEqual([...REAL_POSTGRES_TESTS].sort());
    for (const limitation of limitations) {
      expect(limitation.reason.length, `the stand-down of "${limitation.test}" recorded no reason`).toBeGreaterThan(20);
      expect(limitation.announced).toContain("THE POSTGRESQL HALF DID NOT RUN");
      expect(limitation.announced).toContain("THIS IS NOT A PASS");
      expect(limitation.announced).toContain(limitation.test);
      expect(limitation.announced).toContain(POSTGRES_URL_ENV_VARS[0]);
    }
  }, 60_000);

  it("refuses to stand a test down in an environment that PROMISED a PostgreSQL", () => {
    // This is the guarantee CI rests on, and it is the branch that must not rot:
    // GitHub Actions sets CI on every runner, so a runner that somehow has no
    // service fails the job instead of reporting an unverified gate as green.
    expect(postgresIsMandatory({ CI: "true" })).toBe(true);
    expect(postgresIsMandatory({ [POSTGRES_REQUIRED_ENV]: "1" })).toBe(true);
    expect(postgresIsMandatory({})).toBe(false);
    expect(postgresIsMandatory({ CI: "false", [POSTGRES_REQUIRED_ENV]: "0" })).toBe(false);

    const failure = (() => {
      try {
        standDownPostgresTest("ratchet: a promised database", "forced for this assertion", { mandatory: true });
        return null;
      } catch (error) {
        return error;
      }
    })();
    expect(failure, "a mandatory stand-down returned normally, so a missing database would read as a skip").toBeInstanceOf(MigrationBlockedError);
    const message = String((failure as Error).message);
    expect(message).toContain("ratchet: a promised database");
    expect(message).toContain("MANDATORY");
    // Even the refusal is announced and recorded: a hard failure that says
    // nothing about which check could not run is half a failure.
    const recorded = postgresLimitations();
    expect(recorded[recorded.length - 1]?.test).toBe("ratchet: a promised database");
    expect(recorded[recorded.length - 1]?.announced).toContain("THIS IS NOT A PASS");
  });

  it("reports the three gates as skipped with the reason on the console when nothing was promised, and FAILS when a database was promised", async () => {
    const availability = await probePostgresAvailability();
    if (availability.available) {
      // With a real PostgreSQL there is nothing to stand down, and the three
      // tests above have already executed the native history for real. Re-running
      // them in a child would double CI's cost to re-prove it.
      return;
    }

    // 1. The developer path: no database, no promise. The run exits cleanly,
    //    the three tests are SKIPPED, and each one is named on the console.
    const optional = runRealPostgresGroupInChild({ strict: false });
    expect(optional.status, `the stand-down run did not exit cleanly:\n${optional.output}`).toBe(0);
    for (const name of REAL_POSTGRES_TESTS) {
      expect(optional.output, `the run never named the test it stood down: ${name}`).toContain(name);
    }
    const announcements = optional.output.split("THE POSTGRESQL HALF DID NOT RUN").length - 1;
    expect(announcements, "a stand-down was not announced on the console, so the absence was silent").toBe(REAL_POSTGRES_TESTS.length);

    // 2. The CI path: the same absence, but the environment promised a database,
    //    so the run must FAIL. This is what stops "no service" from ever reading
    //    as "the gate's PostgreSQL half is fine".
    const strict = runRealPostgresGroupInChild({ strict: true });
    expect(strict.status, `a promised-but-missing PostgreSQL did not fail the run:\n${strict.output}`).not.toBe(0);
    expect(strict.output).toContain("THE POSTGRESQL HALF DID NOT RUN");
    expect(strict.output).toContain("MANDATORY");
  }, 25 * 60_000);
});
