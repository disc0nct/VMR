import { createHash } from "node:crypto";
import { readdir, readFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { PrismaClient } from "@prisma/client";

/** A migration directory is a provider-native history, never a Prisma shadow database. */
export interface MigrationFile {
  name: string;
  path: string;
  sql: string;
  checksum: string;
}

export interface MigrationClient {
  $queryRawUnsafe(query: string, ...values: unknown[]): Promise<unknown>;
  $executeRawUnsafe(query: string, ...values: unknown[]): Promise<unknown>;
  $transaction<T>(fn: (tx: MigrationClient) => Promise<T>): Promise<T>;
  $disconnect?(): Promise<void>;
}

export interface MigratePostgresOptions {
  databaseUrl: string;
  dir: string;
  baseline: string;
  /** A client seam is intentionally injectable so repository tests never connect to PostgreSQL. */
  client?: MigrationClient;
}

export interface MigrationRunResult {
  applied: string[];
  skipped: string[];
}

export type MigrationErrorCode =
  | "MIGRATION_ARGUMENTS_INVALID"
  | "MIGRATION_BASELINE_MISSING"
  | "MIGRATION_BASELINE_MISMATCH"
  | "MIGRATION_CHECKSUM_MISMATCH"
  | "MIGRATION_HISTORY_ORDER"
  | "MIGRATION_UNKNOWN_APPLIED"
  | "MIGRATION_BASELINE_REQUIRED"
  | "MIGRATION_SQL_FAILED"
  | "MIGRATION_BLOCKED"
  | "MIGRATION_FAILED";

export class MigrationError extends Error {
  readonly code: MigrationErrorCode;
  readonly cause?: unknown;

  constructor(code: MigrationErrorCode, message: string, cause?: unknown) {
    super(message);
    this.name = "MigrationError";
    this.code = code;
    this.cause = cause;
  }
}

const MIGRATION_NAME_RE = /^\d{14}_[A-Za-z0-9][A-Za-z0-9_-]*$/;
const HISTORY_TABLE = "vmr_schema_migrations";
const ADVISORY_LOCK_NAME = "vmr-postgres-migrations";

const CREATE_HISTORY_SQL = `
CREATE TABLE IF NOT EXISTS "vmr_schema_migrations" (
  "name" TEXT NOT NULL PRIMARY KEY,
  "checksum" TEXT NOT NULL,
  "applied_at" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
)`.trim();

const SELECT_HISTORY_SQL = `SELECT "name", "checksum" FROM "vmr_schema_migrations" ORDER BY "name" ASC`;
const LIST_USER_TABLES_SQL = `
SELECT "table_name"
FROM information_schema.tables
WHERE "table_schema" = 'public' AND "table_type" = 'BASE TABLE'
ORDER BY "table_name" ASC`.trim();
const INSERT_HISTORY_SQL = `INSERT INTO "vmr_schema_migrations" ("name", "checksum", "applied_at") VALUES ($1, $2, CURRENT_TIMESTAMP)`;
const LOCK_SQL = `SELECT pg_advisory_lock(hashtext('${ADVISORY_LOCK_NAME}'))`;
const UNLOCK_SQL = `SELECT pg_advisory_unlock(hashtext('${ADVISORY_LOCK_NAME}'))`;

export function sha256(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

function compareNames(left: string, right: string): number {
  return left < right ? -1 : left > right ? 1 : 0;
}

function migrationError(code: MigrationErrorCode, message: string, cause?: unknown): MigrationError {
  return new MigrationError(code, message, cause);
}

/** Return only complete migration directories, in deterministic lexical order. */
export async function orderedMigrationFiles(dir: string): Promise<MigrationFile[]> {
  const root = resolve(dir);
  const entries = await readdir(root, { withFileTypes: true });
  const candidates = entries
    .filter((entry) => entry.isDirectory() && MIGRATION_NAME_RE.test(entry.name))
    .sort((left, right) => compareNames(left.name, right.name));

  const files: MigrationFile[] = [];
  for (const entry of candidates) {
    const path = join(root, entry.name, "migration.sql");
    let sql: string;
    try {
      sql = await readFile(path, "utf8");
    } catch (error) {
      throw migrationError("MIGRATION_BASELINE_MISSING", `migration.sql is missing for ${entry.name}`, error);
    }
    files.push({ name: entry.name, path, sql, checksum: sha256(sql) });
  }
  return files;
}

/**
 * Verify all applied rows before a runner is allowed to execute any pending SQL.
 * A changed historical file is a hard stop, never an automatic re-apply.
 */
export function verifyMigrationChecksums(
  files: Array<Pick<MigrationFile, "name" | "checksum">>,
  applied: Map<string, string>,
): { ok: true } | { ok: false; code: "MIGRATION_CHECKSUM_MISMATCH" | "MIGRATION_UNKNOWN_APPLIED" | "MIGRATION_HISTORY_ORDER"; name: string } {
  const byName = new Map(files.map((file) => [file.name, file.checksum]));
  for (const [name, checksum] of applied) {
    const expected = byName.get(name);
    if (expected === undefined) {
      return { ok: false, code: "MIGRATION_UNKNOWN_APPLIED", name };
    }
    if (expected !== checksum) {
      return { ok: false, code: "MIGRATION_CHECKSUM_MISMATCH", name };
    }
  }

  const orderedNames = files.map((file) => file.name);
  const appliedNames = [...applied.keys()].sort(compareNames);
  const prefix = orderedNames.slice(0, appliedNames.length);
  if (appliedNames.some((name, index) => prefix[index] !== name)) {
    const firstGap = appliedNames.find((name) => !prefix.includes(name)) || appliedNames[0] || "";
    return { ok: false, code: "MIGRATION_HISTORY_ORDER", name: firstGap };
  }
  return { ok: true };
}

function assertPostgresUrl(databaseUrl: string): void {
  if (!/^postgres(?:ql)?:\/\//i.test(databaseUrl)) {
    throw migrationError("MIGRATION_ARGUMENTS_INVALID", "--database-url must be a PostgreSQL URL");
  }
}

function assertBaselineFile(files: MigrationFile[], baselinePath: string): MigrationFile {
  const absoluteBaseline = resolve(baselinePath);
  const baseline = files.find((file) => resolve(file.path) === absoluteBaseline);
  if (!baseline) {
    throw migrationError("MIGRATION_BASELINE_MISSING", "the baseline migration is not in --dir");
  }
  if (files[0]?.name !== baseline.name) {
    throw migrationError("MIGRATION_BASELINE_MISMATCH", "the baseline must be the first lexical PostgreSQL migration");
  }
  return baseline;
}

function readHistoryRows(value: unknown): Map<string, string> {
  const rows = Array.isArray(value) ? value : [];
  const history = new Map<string, string>();
  for (const row of rows) {
    if (!row || typeof row !== "object") continue;
    const item = row as { name?: unknown; checksum?: unknown };
    if (typeof item.name !== "string" || typeof item.checksum !== "string") continue;
    history.set(item.name, item.checksum);
  }
  return history;
}

function readTableNames(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value
    .map((row) => row && typeof row === "object" ? (row as { table_name?: unknown }).table_name : undefined)
    .filter((name): name is string => typeof name === "string");
}

function stripSqlComments(sql: string): string {
  return sql
    .split(/\r?\n/)
    .filter((line) => !/^\s*--/.test(line))
    .join("\n")
    .trim();
}

/**
 * Split provider SQL into statements without breaking quoted semicolons. The
 * F0 baseline is ordinary DDL, but keeping this seam conservative prevents a
 * future migration string/comment from being partially executed.
 */
export function splitSqlStatements(sql: string): string[] {
  const statements: string[] = [];
  let start = 0;
  let quote: "'" | '"' | null = null;
  let lineComment = false;
  let blockComment = false;
  let dollarTag: string | null = null;

  for (let index = 0; index < sql.length; index += 1) {
    const char = sql[index];
    const next = sql[index + 1];

    if (lineComment) {
      if (char === "\n") lineComment = false;
      continue;
    }
    if (blockComment) {
      if (char === "*" && next === "/") {
        blockComment = false;
        index += 1;
      }
      continue;
    }
    if (dollarTag) {
      if (sql.startsWith(dollarTag, index)) {
        index += dollarTag.length - 1;
        dollarTag = null;
      }
      continue;
    }
    if (quote) {
      if (char === "\\" && quote === "'") {
        index += 1;
      } else if (char === quote) {
        if (next === quote) index += 1;
        else quote = null;
      }
      continue;
    }

    if (char === "-" && next === "-") {
      lineComment = true;
      index += 1;
      continue;
    }
    if (char === "/" && next === "*") {
      blockComment = true;
      index += 1;
      continue;
    }
    if (char === "'" || char === '"') {
      quote = char;
      continue;
    }
    if (char === "$") {
      const match = sql.slice(index).match(/^\$[A-Za-z_][A-Za-z0-9_]*\$|^\$\$/);
      if (match) {
        dollarTag = match[0];
        index += dollarTag.length - 1;
        continue;
      }
    }
    if (char === ";") {
      const statement = stripSqlComments(sql.slice(start, index));
      if (statement) statements.push(statement);
      start = index + 1;
    }
  }

  const tail = stripSqlComments(sql.slice(start));
  if (tail) statements.push(tail);
  return statements;
}

async function executeFile(client: MigrationClient, file: MigrationFile): Promise<void> {
  await client.$transaction(async (tx) => {
    for (const statement of splitSqlStatements(file.sql)) {
      await tx.$executeRawUnsafe(statement);
    }
    // The history row is deliberately inside this callback: SQL and applied
    // state become one atomic unit for every provider-native file.
    await tx.$executeRawUnsafe(INSERT_HISTORY_SQL, file.name, file.checksum);
  });
}

function isConnectionFailure(error: unknown): boolean {
  const text = `${String((error as { message?: unknown })?.message || "")} ${String((error as { code?: unknown })?.code || "")}`.toLowerCase();
  return text.includes("p1001") || text.includes("p1000") || text.includes("p1002") ||
    text.includes("can't reach database") || text.includes("connection refused") ||
    text.includes("connection terminated") || text.includes("timed out") || text.includes("econnrefused");
}

function migrationCodeForError(error: unknown): MigrationErrorCode {
  if (error instanceof MigrationError) return error.code;
  return isConnectionFailure(error) ? "MIGRATION_BLOCKED" : "MIGRATION_FAILED";
}

function errorMessage(error: unknown): string {
  if (error instanceof Error && error.message.trim()) return error.message.trim();
  const text = String(error || "");
  return text || "unknown migration error";
}

/** Apply a PostgreSQL-native migration history using an advisory lock and per-file transactions. */
export async function migratePostgres(options: MigratePostgresOptions): Promise<MigrationRunResult> {
  assertPostgresUrl(options.databaseUrl);
  const files = await orderedMigrationFiles(options.dir);
  if (files.length === 0) throw migrationError("MIGRATION_BASELINE_MISSING", "no PostgreSQL migration files were found");
  const baseline = assertBaselineFile(files, options.baseline);

  const suppliedBaselineSql = await readFile(resolve(options.baseline), "utf8").catch((error) => {
    throw migrationError("MIGRATION_BASELINE_MISSING", "unable to read --baseline", error);
  });
  if (sha256(suppliedBaselineSql) !== baseline.checksum) {
    throw migrationError("MIGRATION_BASELINE_MISMATCH", "the supplied baseline checksum does not match the migration directory");
  }

  const ownsClient = !options.client;
  let client: MigrationClient | undefined;
  let locked = false;

  try {
    client = (options.client || new PrismaClient({
      datasources: { db: { url: options.databaseUrl } },
    })) as unknown as MigrationClient;
    await client.$executeRawUnsafe(CREATE_HISTORY_SQL);
    await client.$queryRawUnsafe(LOCK_SQL);
    locked = true;

    const history = readHistoryRows(await client.$queryRawUnsafe(SELECT_HISTORY_SQL));
    const checksumResult = verifyMigrationChecksums(files, history);
    if (checksumResult.ok === false) {
      throw migrationError(checksumResult.code, `migration ${checksumResult.name} failed checksum verification`);
    }

    const baselineApplied = history.has(baseline.name);
    if (!baselineApplied) {
      const tables = readTableNames(await client.$queryRawUnsafe(LIST_USER_TABLES_SQL))
        .filter((name) => name !== HISTORY_TABLE);
      if (tables.length > 0) {
        throw migrationError("MIGRATION_BASELINE_REQUIRED", "refusing to adopt a non-empty PostgreSQL database without the F0 baseline");
      }
    }

    const applied: string[] = [];
    const skipped: string[] = [];
    for (const file of files) {
      if (history.has(file.name)) {
        skipped.push(file.name);
        continue;
      }
      try {
        await executeFile(client, file);
        applied.push(file.name);
      } catch (error) {
        throw migrationError("MIGRATION_SQL_FAILED", `migration ${file.name} failed; its transaction was rolled back`, error);
      }
    }
    return { applied, skipped };
  } finally {
    if (client) {
      if (locked) {
        try {
          await client.$queryRawUnsafe(UNLOCK_SQL);
        } catch {
          // Preserve the migration error; PostgreSQL releases session locks when
          // the connection closes, and the caller still receives the root cause.
        }
      }
      if (ownsClient) await client.$disconnect?.();
    }
  }
}

export function parseMigrationArgs(argv: string[]): MigratePostgresOptions {
  const values = new Map<string, string>();
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (!arg.startsWith("--")) throw migrationError("MIGRATION_ARGUMENTS_INVALID", `unexpected argument: ${arg}`);
    const key = arg.slice(2);
    if (!["database-url", "dir", "baseline"].includes(key)) {
      throw migrationError("MIGRATION_ARGUMENTS_INVALID", `unknown argument: ${arg}`);
    }
    const value = argv[index + 1];
    if (!value || value.startsWith("--")) throw migrationError("MIGRATION_ARGUMENTS_INVALID", `${arg} requires a value`);
    values.set(key, value);
    index += 1;
  }
  const databaseUrl = values.get("database-url");
  const dir = values.get("dir");
  const baseline = values.get("baseline");
  if (!databaseUrl || !dir || !baseline) {
    throw migrationError("MIGRATION_ARGUMENTS_INVALID", "--database-url, --dir, and --baseline are required");
  }
  return { databaseUrl, dir, baseline };
}

export async function runMigrationCli(argv = process.argv.slice(2)): Promise<number> {
  try {
    const options = parseMigrationArgs(argv);
    const result = await migratePostgres(options);
    console.log(JSON.stringify({ ok: true, ...result }));
    return 0;
  } catch (error) {
    const code = migrationCodeForError(error);
    const message = errorMessage(error);
    console.error(`${code}: ${message}`);
    return code === "MIGRATION_BLOCKED" ? 2 : 1;
  }
}

function isMainModule(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  return resolve(entry) === fileURLToPath(import.meta.url) || pathToFileURL(resolve(entry)).href === import.meta.url;
}

if (isMainModule()) {
  void runMigrationCli().then((exitCode) => {
    process.exitCode = exitCode;
  });
}
