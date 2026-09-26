/**
 * Task 16 test fixtures: temporary SQLite schema/data construction, duplicate
 * counting, and the disposable-PostgreSQL seam.
 *
 * This is a REAL repository helper, imported explicitly by
 * tests/migration-provider.test.ts - not an implicit global, and not copied
 * from another test file. It owns three things and nothing else:
 *
 *   1. Building a throwaway SQLite database whose migration history stops
 *      where the test needs it to stop. `applySqliteHistory(db, { until })`
 *      materialises a private migration directory containing only the
 *      migrations up to (and excluding) a named one, alongside a copy of the
 *      schema, and points `prisma migrate deploy` at that pair. That is what
 *      makes "a database from before the dedup migration existed" a real
 *      database rather than a hand-rolled table: the unique index is genuinely
 *      ABSENT because the migration that creates it has not run.
 *   2. Counting the things the repair claims to have preserved or collapsed.
 *   3. Creating and destroying a DISPOSABLE PostgreSQL database. It throws
 *      MIGRATION_BLOCKED rather than skipping when none is reachable: a
 *      silently skipped PostgreSQL assertion is how a whole wave of migrations
 *      ended up "green" without ever being executed.
 *
 * It NEVER opens backend/prisma/dev.db. Every path it hands out is a fresh file
 * under the OS temp directory, and it asserts that before creating anything.
 */
import { execFileSync } from "node:child_process";
import { createRequire } from "node:module";
import { randomUUID } from "node:crypto";
import { copyFileSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { Client } from "pg";
import { PrismaClient } from "@prisma/client";

const here = dirname(fileURLToPath(import.meta.url));
export const BACKEND_DIR = resolve(here, "..");
const REPO_ROOT = resolve(BACKEND_DIR, "..");
const PRISMA_DIR = join(BACKEND_DIR, "prisma");
const SQLITE_SCHEMA = "prisma/schema.sqlite.prisma";
const MIGRATIONS_DIR = join(PRISMA_DIR, "migrations");
const REPAIR_MIGRATION = "20260925080000_finding_duplicate_repair";
const DEDUP_MIGRATION = "20260908200000_finding_unique_device_vuln";

/** Every temp root this module created, for the caller's afterEach/afterAll. */
const temporaryRoots = new Set<string>();

export function makeTemporaryRoot(label = "vmr-task16-"): string {
  const root = join(tmpdir(), `${label}${randomUUID().replace(/-/g, "")}`);
  mkdirSync(root, { recursive: true });
  temporaryRoots.add(root);
  return root;
}

export function releaseTemporaryRoot(root: string): void {
  temporaryRoots.delete(root);
  rmSync(root, { recursive: true, force: true });
}

export async function releaseAllTemporaryRoots(): Promise<void> {
  for (const root of [...temporaryRoots]) releaseTemporaryRoot(root);
  await disconnectAll();
}

/** The live snapshot. Fixtures refuse to build anything that names it. */
function assertNotLiveDatabase(dbPath: string): string {
  const path = resolve(dbPath);
  const live = resolve(PRISMA_DIR, "dev.db");
  if (path === live) throw new Error(`fixture refused: ${path} is the live database`);
  if (path.endsWith("dev.db")) throw new Error(`fixture refused: ${path} names the live database`);
  return path;
}

export function databaseUrlFor(dbPath: string): string {
  return `file:${assertNotLiveDatabase(dbPath).replace(/\\/g, "/")}`;
}

/* -------------------------------------------------------------------------- */
/* SQLite history                                                              */
/* -------------------------------------------------------------------------- */

function prismaCliPath(): string {
  const require = createRequire(join(BACKEND_DIR, "noop.js"));
  const pkgPath = require.resolve("prisma/package.json");
  const pkg = JSON.parse(readFileSync(pkgPath, "utf8")) as { bin?: string | Record<string, string> };
  const binRel = typeof pkg.bin === "string" ? pkg.bin : pkg.bin?.prisma;
  if (!binRel) throw new Error("fixture: could not resolve the prisma CLI entry");
  return join(dirname(pkgPath), binRel);
}

export function runPrisma(args: string[], { databaseUrl, cwd = BACKEND_DIR }: { databaseUrl?: string; cwd?: string } = {}): string {
  const env: NodeJS.ProcessEnv = { ...process.env };
  if (databaseUrl !== undefined) env.DATABASE_URL = databaseUrl;
  return execFileSync(process.execPath, [prismaCliPath(), ...args], { cwd, env, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
}

export function listSqliteMigrations(): string[] {
  return readdirSync(MIGRATIONS_DIR, { withFileTypes: true })
    .filter((entry) => entry.isDirectory() && existsSync(join(MIGRATIONS_DIR, entry.name, "migration.sql")))
    .map((entry) => entry.name)
    .sort();
}

/**
 * Materialise a private schema + migration pair holding the SQLite history up
 * to (and excluding) `until`, then apply it to `dbPath`.
 *
 * `until` omitted applies the WHOLE history. The temp copy is a copy of the
 * applied migration files verbatim - this never edits applied history, it only
 * stops applying it, which is how a pre-dedup database is built honestly.
 */
export function applySqliteHistory(dbPath: string, { until }: { until?: string } = {}): string {
  const path = assertNotLiveDatabase(dbPath);
  // A cached client would be bound to the file we are about to delete and
  // recreate, so drop it before the rm.
  const stale = clients.get(path);
  if (stale) {
    clients.delete(path);
    void stale.$disconnect().catch(() => undefined);
  }
  for (const suffix of ["", "-journal", "-wal", "-shm"]) rmSync(path + suffix, { force: true });
  const root = makeTemporaryRoot("vmr-task16-history-");
  const schemaDir = join(root, "prisma");
  mkdirSync(schemaDir, { recursive: true });
  const targetMigrations = join(schemaDir, "migrations");
  mkdirSync(targetMigrations, { recursive: true });

  const names = listSqliteMigrations();
  const keep = until ? names.slice(0, names.indexOf(until)) : names;
  if (until && keep.length === names.length) throw new Error(`fixture: no migration named ${until} in the SQLite history`);
  for (const name of keep) {
    mkdirSync(join(targetMigrations, name), { recursive: true });
    copyFileSync(join(MIGRATIONS_DIR, name, "migration.sql"), join(targetMigrations, name, "migration.sql"));
  }
  copyFileSync(join(MIGRATIONS_DIR, "migration_lock.toml"), join(targetMigrations, "migration_lock.toml"));
  copyFileSync(join(PRISMA_DIR, "schema.sqlite.prisma"), join(schemaDir, "schema.sqlite.prisma"));

  runPrisma(["migrate", "deploy", "--schema=prisma/schema.sqlite.prisma"], { databaseUrl: `file:${path.replace(/\\/g, "/")}`, cwd: root });
  releaseTemporaryRoot(root);
  return path;
}

/** The immutable migration that creates the dedup unique index. */
export const DEDUP_MIGRATION_NAME = DEDUP_MIGRATION;
/** The migration this task adds, in both dialects. */
export const REPAIR_MIGRATION_NAME = REPAIR_MIGRATION;
// Both spellings are exported so a test can use whichever reads better at the
// call site; they are the same constants, not two sources of truth.
export { DEDUP_MIGRATION, REPAIR_MIGRATION };

/** One long-lived client per throwaway file: a spawn per query would dominate the suite runtime. */
const clients = new Map<string, PrismaClient>();

async function clientFor(dbPath: string): Promise<PrismaClient> {
  const path = assertNotLiveDatabase(dbPath);
  const existing = clients.get(path);
  if (existing) return existing;
  const client = new PrismaClient({ datasources: { db: { url: `file:${path.replace(/\\/g, "/")}` } } });
  await client.$connect();
  clients.set(path, client);
  return client;
}

export async function disconnectAll(): Promise<void> {
  for (const client of clients.values()) await client.$disconnect().catch(() => undefined);
  clients.clear();
}

export async function sql(dbPath: string, statement: string): Promise<unknown[]> {
  const client = await clientFor(dbPath);
  return (await client.$queryRawUnsafe(statement)) as unknown[];
}

export async function execute(dbPath: string, statement: string): Promise<number> {
  const client = await clientFor(dbPath);
  return client.$executeRawUnsafe(statement);
}

export async function scalar(dbPath: string, statement: string): Promise<number> {
  const rows = (await sql(dbPath, statement)) as Array<Record<string, unknown>>;
  const first = rows[0] ?? {};
  return Number(Object.values(first)[0] ?? 0);
}

export async function hasFindingUniqueIndex(dbPath: string): Promise<boolean> {
  return (
    (await scalar(dbPath, `SELECT COUNT(*) AS n FROM sqlite_master WHERE type = 'index' AND name = 'Finding_deviceId_vulnerabilityId_key'`)) > 0
  );
}

/* -------------------------------------------------------------------------- */
/* Duplicate fixtures                                                          */
/* -------------------------------------------------------------------------- */

const DUPLICATE_TENANT = "tenant-task16";
const DUPLICATE_DEVICE = "device-1";
const DUPLICATE_VULN = "vuln-1";

export const DUPLICATE_IDS = {
  tenantId: DUPLICATE_TENANT,
  deviceId: DUPLICATE_DEVICE,
  vulnerabilityId: DUPLICATE_VULN,
  /** Oldest row: firstSeen earliest, lowest rowid. This one survives. */
  oldest: "finding-t16-oldest",
  /** Middle row: has the only evidence payload, so the repair must adopt it. */
  withEvidence: "finding-t16-evidence",
  /** Newest row: has a remediation task pointing at it, which must be repointed. */
  withTask: "finding-t16-task",
  taskId: "task-t16-pointing-at-duplicate",
};

/**
 * A PRE-DEDUP database: the real migration history is applied only up to the
 * migration before the unique index, then two extra duplicate findings for the
 * same (device, vulnerability) are inserted. Nothing here fakes the absence of
 * the index - the index is absent because the migration that creates it has
 * genuinely not been applied.
 */
export async function seedDuplicateFindings(dbPath: string): Promise<string> {
  const path = applySqliteHistory(dbPath, { until: DEDUP_MIGRATION });
  const at = (minutes: number) => new Date(Date.UTC(2026, 8, 1, 0, minutes)).toISOString();
  const base = { tenantId: DUPLICATE_TENANT, deviceId: DUPLICATE_DEVICE, vulnerabilityId: DUPLICATE_VULN, riskScore: 10 };

  await insertTenant(path, DUPLICATE_TENANT);
  await insertDevice(path, DUPLICATE_DEVICE, DUPLICATE_TENANT);
  await insertVulnerability(path, DUPLICATE_VULN, "CVE-2026-1111");
  // Oldest row: the survivor, chosen by (firstSeen, rowid, id).
  await insertFinding(path, { ...base, id: DUPLICATE_IDS.oldest, status: "open", firstSeen: at(0), lastSeen: at(0), evidenceJson: null });
  // Same (device, vulnerability), later firstSeen, and the only row carrying
  // evidence: a correct repair must not lose it.
  await insertFinding(path, {
    ...base,
    id: DUPLICATE_IDS.withEvidence,
    status: "open",
    firstSeen: at(60),
    lastSeen: at(60),
    evidenceJson: JSON.stringify({ kind: "trivy", stdout: "t16-evidence" }),
  });
  // Newest row, and the one a remediation task points at. Also triaged, so the
  // repair's "advance, never rewind" merge is observable.
  await insertFinding(path, { ...base, id: DUPLICATE_IDS.withTask, status: "triaged", firstSeen: at(120), lastSeen: at(120), evidenceJson: null });
  await insertRow(path, "RemediationTask", {
    id: DUPLICATE_IDS.taskId,
    tenantId: DUPLICATE_TENANT,
    deviceId: DUPLICATE_DEVICE,
    findingId: DUPLICATE_IDS.withTask,
    action: "pkg_update",
    paramsJson: "{}",
    payloadHash: "a".repeat(64),
    status: "pending_approval",
    dryRun: 0,
    createdAt: at(120),
    updatedAt: at(120),
  });
  return path;
}

/** How many findings remain for this (device, vulnerability). Must end at 1. */
export async function findingCount(dbPath: string, deviceId: string, vulnerabilityId: string): Promise<number> {
  return scalar(
    dbPath,
    `SELECT COUNT(*) AS n FROM "Finding" WHERE "deviceId" = '${deviceId}' AND "vulnerabilityId" = '${vulnerabilityId}'`,
  );
}

/** How many surviving findings still carry evidence. Must never reach 0. */
export async function preservedEvidenceCount(dbPath: string, deviceId: string, vulnerabilityId: string): Promise<number> {
  return scalar(
    dbPath,
    `SELECT COUNT(*) AS n FROM "Finding" WHERE "deviceId" = '${deviceId}' AND "vulnerabilityId" = '${vulnerabilityId}' AND "evidenceJson" IS NOT NULL`,
  );
}

export async function survivingFindingId(dbPath: string, deviceId: string, vulnerabilityId: string): Promise<string> {
  const rows = (await sql(dbPath, `SELECT "id" FROM "Finding" WHERE "deviceId" = '${deviceId}' AND "vulnerabilityId" = '${vulnerabilityId}'`)) as Array<{
    id: string;
  }>;
  return rows[0]?.id ?? "";
}

export async function evidenceJsonOf(dbPath: string, findingId: string): Promise<string | null> {
  const rows = (await sql(dbPath, `SELECT "evidenceJson" FROM "Finding" WHERE "id" = '${findingId}'`)) as Array<{ evidenceJson: string | null }>;
  return rows[0]?.evidenceJson ?? null;
}

export async function taskFindingId(dbPath: string, taskId: string): Promise<string | null> {
  const rows = (await sql(dbPath, `SELECT "findingId" FROM "RemediationTask" WHERE "id" = '${taskId}'`)) as Array<{ findingId: string | null }>;
  return rows[0]?.findingId ?? null;
}

export async function statusOf(dbPath: string, findingId: string): Promise<string> {
  const rows = (await sql(dbPath, `SELECT "status" FROM "Finding" WHERE "id" = '${findingId}'`)) as Array<{ status: string }>;
  return rows[0]?.status ?? "";
}

/* -------------------------------------------------------------------------- */
/* Column-aware row builders                                                   */
/* -------------------------------------------------------------------------- */

/**
 * These fixtures deliberately build databases at ARBITRARY points in the
 * migration history, so they cannot assume a column exists: the pre-dedup
 * Finding table has no evidenceKind/evidencePkg/evidenceKb (round 6 added them
 * later) and Vulnerability has no createdAt. Every builder below reads
 * `PRAGMA table_info` first and emits only the columns that genuinely exist, so
 * a fixture failure can never be mistaken for a repair failure.
 */
export async function insertRow(dbPath: string, table: string, values: Record<string, string | number | null>): Promise<void> {
  const info = (await sql(dbPath, `PRAGMA table_info(${quoteIdent(table)})`)) as Array<{ name: string }>;
  const available = new Set(info.map((row) => row.name));
  const columns = Object.keys(values).filter((column) => available.has(column));
  if (columns.length === 0) throw new Error(`fixture: none of ${Object.keys(values).join(",")} exist on ${table}`);
  const cells = columns.map((column) => {
    const value = values[column];
    if (value === null) return "NULL";
    return typeof value === "number" ? String(value) : quoteLiteral(String(value));
  });
  await execute(dbPath, `INSERT INTO ${quoteIdent(table)} (${columns.map(quoteIdent).join(", ")}) VALUES (${cells.join(", ")})`);
}

function quoteIdent(name: string): string {
  return `"${name.replace(/"/g, '""')}"`;
}

function quoteLiteral(value: string): string {
  return `'${value.replace(/'/g, "''")}'`;
}

export async function insertFinding(dbPath: string, values: Record<string, string | number | null>): Promise<void> {
  await insertRow(dbPath, "Finding", { status: "open", riskScore: 0, ...values });
}

export async function insertVulnerability(dbPath: string, id: string, cveId: string): Promise<void> {
  await insertRow(dbPath, "Vulnerability", { id, cveId });
}

export async function insertTenant(dbPath: string, id: string): Promise<void> {
  await insertRow(dbPath, "Tenant", { id, name: id, createdAt: new Date("2026-09-01T00:00:00.000Z").toISOString() });
}

export async function insertDevice(dbPath: string, id: string, tenantId: string): Promise<void> {
  await insertRow(dbPath, "Device", { id, tenantId, hostname: id, os: "Linux", osVersion: "1", arch: "amd64", createdAt: new Date("2026-09-01T00:00:00.000Z").toISOString() });
}

export interface PreflightMarker {
  status: string;
  duplicateGroups: number;
  resolvedRows: number;
  unresolvedGroups: number;
  reportJson: string;
}

export async function preflightMarker(dbPath: string): Promise<PreflightMarker | null> {
  // The marker table only exists once a preflight has run OR the repair
  // migration has been applied, so its absence is a real, observable state
  // ("no preflight ever ran here"), not an error.
  if ((await scalar(dbPath, `SELECT COUNT(*) AS n FROM sqlite_master WHERE type='table' AND name='VmrSchemaRepairPreflight'`)) === 0) return null;
  const rows = (await sql(
    dbPath,
    `SELECT "status","duplicateGroups","resolvedRows","unresolvedGroups","reportJson" FROM "VmrSchemaRepairPreflight" WHERE "marker" = '${REPAIR_MIGRATION}'`,
  )) as Array<PreflightMarker>;
  const row = rows[0];
  return row ? { ...row } : null;
}

export interface RepairAuditRow {
  migration: string;
  provider: string;
  preflight: string;
  duplicateGroups: number;
  resolvedRows: number;
  unresolved: number;
}

export async function hasRepairAuditTable(dbPath: string): Promise<boolean> {
  return (await scalar(dbPath, `SELECT COUNT(*) AS n FROM sqlite_master WHERE type='table' AND name='SchemaRepairAudit'`)) > 0;
}

export async function repairAuditRows(dbPath: string): Promise<RepairAuditRow[]> {
  if (!(await hasRepairAuditTable(dbPath))) return [];
  const rows = (await sql(
    dbPath,
    `SELECT "migration","provider","preflight","duplicateGroups","resolvedRows","unresolved" FROM "SchemaRepairAudit"`,
  )) as Array<RepairAuditRow>;
  return rows.map((row) => ({ ...row, unresolved: Number(row.unresolved) }));
}

/** Migrations Prisma actually recorded as finished in this throwaway file. */
export async function appliedSqliteMigrations(dbPath: string): Promise<string[]> {
  if ((await scalar(dbPath, `SELECT COUNT(*) AS n FROM sqlite_master WHERE type='table' AND name='_prisma_migrations'`)) === 0) return [];
  const rows = (await sql(dbPath, `SELECT migration_name FROM _prisma_migrations WHERE finished_at IS NOT NULL`)) as Array<{ migration_name: string }>;
  return rows.map((row) => row.migration_name).sort();
}

/* -------------------------------------------------------------------------- */
/* Disposable PostgreSQL                                                       */
/* -------------------------------------------------------------------------- */

export class MigrationBlockedError extends Error {
  readonly code = "MIGRATION_BLOCKED";

  constructor(detail: string) {
    super(`MIGRATION_BLOCKED: ${detail}`);
    this.name = "MigrationBlockedError";
  }
}

export function configuredPostgresUrl(): string | null {
  const value = process.env.VMR_MIGRATION_POSTGRES_URL;
  return value && value.trim() !== "" ? value.trim() : null;
}

/**
 * The server URL to CREATE a disposable database on. Defaults to the configured
 * VMR_MIGRATION_POSTGRES_URL (which may itself point at an already-disposable
 * database; the created child is the one the gate uses).
 */
export function disposablePostgresServerUrl(): string {
  const configured = configuredPostgresUrl();
  if (!configured) {
    throw new MigrationBlockedError(
      "VMR_MIGRATION_POSTGRES_URL is not set, so the native PostgreSQL history was never executed against a live PostgreSQL",
    );
  }
  return configured;
}

const disposableDatabases: string[] = [];

async function connect(url: string): Promise<Client> {
  const client = new Client({ connectionString: url, connectionTimeoutMillis: 10_000 });
  await client.connect();
  return client;
}

function isUnreachable(error: unknown): boolean {
  const candidate = error as { code?: string; message?: string };
  const code = String(candidate?.code ?? "").toUpperCase();
  if (["ECONNREFUSED", "ECONNRESET", "EHOSTUNREACH", "ENOTFOUND", "ETIMEDOUT", "EAI_AGAIN"].includes(code)) return true;
  return /p1001|p1002|connect econnrefused|connection terminated|connection timeout|getaddrinfo/i.test(String(candidate?.message ?? ""));
}

/**
 * Create a real, empty, disposable PostgreSQL database and return its URL.
 * THROWS MigrationBlockedError when no PostgreSQL can be reached - it never
 * returns null and never silently skips.
 */
export async function disposablePostgresUrl(label = "vmr_t16"): Promise<string> {
  const serverUrl = disposablePostgresServerUrl();
  let admin: Client;
  try {
    admin = await connect(serverUrl);
  } catch (error) {
    if (isUnreachable(error)) throw new MigrationBlockedError(`the configured PostgreSQL is unreachable (${String((error as Error).message)})`);
    throw error;
  }
  const name = `${label}_${randomUUID().replace(/-/g, "").slice(0, 12)}`;
  try {
    await admin.query(`CREATE DATABASE "${name}"`);
  } finally {
    await admin.end().catch(() => undefined);
  }
  disposableDatabases.push(name);
  const url = new URL(serverUrl);
  url.pathname = `/${name}`;
  return url.toString();
}

export async function dropAllDisposablePostgresDatabases(): Promise<void> {
  const serverUrl = configuredPostgresUrl();
  if (!serverUrl || disposableDatabases.length === 0) {
    disposableDatabases.length = 0;
    return;
  }
  const admin = await connect(serverUrl).catch(() => undefined);
  if (!admin) {
    disposableDatabases.length = 0;
    return;
  }
  for (const name of disposableDatabases) {
    await admin.query(`DROP DATABASE IF EXISTS "${name}" WITH (FORCE)`).catch(() => undefined);
  }
  disposableDatabases.length = 0;
  await admin.end().catch(() => undefined);
}

export async function postgresHasTable(url: string, table: string): Promise<boolean> {
  const client = await connect(url);
  try {
    // pg_class.relname compared EXACTLY: these identifiers are quoted and
    // mixed-case, and to_regclass()/any case-folding lookup reports the
    // baseline's own tables as missing.
    const result = await client.query(
      `SELECT COUNT(*)::int AS present
         FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = current_schema() AND c.relname = $1 AND c.relkind IN ('r','p','v','m','f')`,
      [table],
    );
    return Number(result.rows[0]?.present ?? 0) > 0;
  } finally {
    await client.end().catch(() => undefined);
  }
}

/** The declared SQL type of a column, so JSON-on-pg cannot silently become TEXT. */
export async function postgresColumnType(url: string, table: string, column: string): Promise<string> {
  const client = await connect(url);
  try {
    const result = await client.query(
      `SELECT data_type AS t FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = $1 AND column_name = $2`,
      [table, column],
    );
    return String(result.rows[0]?.t ?? "");
  } finally {
    await client.end().catch(() => undefined);
  }
}

export async function postgresQuery(url: string, statement: string, values: unknown[] = []): Promise<Array<Record<string, unknown>>> {
  const client = await connect(url);
  try {
    const result = await client.query(statement, values as never[]);
    return result.rows as Array<Record<string, unknown>>;
  } finally {
    await client.end().catch(() => undefined);
  }
}

/** Applied native history, newest last - the PostgreSQL mirror of the SQLite one. */
export async function postgresAppliedMigrations(url: string): Promise<string[]> {
  const rows = await postgresQuery(url, `SELECT "name" FROM "vmr_schema_migrations" ORDER BY "name" ASC`);
  return rows.map((row) => String(row.name));
}

export async function postgresRepairAuditRows(url: string): Promise<Array<{ migration: string; provider: string; preflight: string; duplicateGroups: number; resolvedRows: number; unresolved: boolean }>> {
  const rows = await postgresQuery(
    url,
    `SELECT "migration","provider","preflight","duplicateGroups","resolvedRows","unresolved" FROM "SchemaRepairAudit"`,
  );
  return rows.map((row) => ({
    migration: String(row.migration),
    provider: String(row.provider),
    preflight: String(row.preflight),
    duplicateGroups: Number(row.duplicateGroups),
    resolvedRows: Number(row.resolvedRows),
    unresolved: row.unresolved === true,
  }));
}

/** A Prisma client bound to a throwaway SQLite file, for behavioural checks. */
export async function withSqliteClient<T>(dbPath: string, action: (db: PrismaClient) => Promise<T>): Promise<T> {
  const db = new PrismaClient({ datasources: { db: { url: databaseUrlFor(dbPath) } } });
  try {
    await db.$connect();
    return await action(db);
  } finally {
    await db.$disconnect().catch(() => undefined);
  }
}

export const REPO_PATHS = { BACKEND_DIR, REPO_ROOT, PRISMA_DIR, MIGRATIONS_DIR, SQLITE_SCHEMA, DEDUP_MIGRATION, REPAIR_MIGRATION };
