import { createHash } from "node:crypto";
import { readdir, readFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { Client } from "pg";

export interface MigrationFile {
  name: string;
  path: string;
  sql: string;
  checksum: string;
}

export interface MigrationQueryResult<Row extends Record<string, unknown> = Record<string, unknown>> {
  rows: Row[];
  rowCount?: number | null;
}

/** A single pinned PostgreSQL session. All migration operations use this object. */
export interface MigrationSession {
  readonly sessionId?: string;
  connect?(): Promise<void>;
  query<Row extends Record<string, unknown> = Record<string, unknown>>(sql: string, values?: unknown[]): Promise<MigrationQueryResult<Row>>;
  end?(): Promise<void>;
}

export interface MigratePostgresOptions {
  databaseUrl: string;
  dir: string;
  baseline: string;
  /** Injectable only for repository tests; production creates one pinned pg Client. */
  client?: MigrationSession;
}

export interface MigrationRunResult {
  applied: string[];
  skipped: string[];
}

export type MigrationErrorCode =
  | "MIGRATION_ARGUMENTS_INVALID"
  | "MIGRATION_DISCOVERY_INVALID"
  | "MIGRATION_BASELINE_MISSING"
  | "MIGRATION_BASELINE_MISMATCH"
  | "MIGRATION_CHECKSUM_MISMATCH"
  | "MIGRATION_HISTORY_INVALID"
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
const INSERT_HISTORY_SQL = `INSERT INTO "vmr_schema_migrations" ("name", "checksum", "applied_at") VALUES ($1, $2, CURRENT_TIMESTAMP)`;
const LOCK_SQL = `SELECT pg_advisory_lock(hashtext('${ADVISORY_LOCK_NAME}'))`;
const UNLOCK_SQL = `SELECT pg_advisory_unlock(hashtext('${ADVISORY_LOCK_NAME}'))`;
const LIST_NON_SYSTEM_OBJECTS_SQL = `
SELECT n.nspname AS schema_name, c.relname AS object_name, c.relkind::text AS object_type
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
  AND n.nspname NOT LIKE 'pg_temp_%'
UNION ALL
SELECT n.nspname AS schema_name, p.proname AS object_name, 'FUNCTION' AS object_type
FROM pg_proc p
JOIN pg_namespace n ON n.oid = p.pronamespace
WHERE n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
  AND n.nspname NOT LIKE 'pg_temp_%'
UNION ALL
SELECT n.nspname AS schema_name, t.typname AS object_name, 'TYPE' AS object_type
FROM pg_type t
JOIN pg_namespace n ON n.oid = t.typnamespace
WHERE n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
  AND n.nspname NOT LIKE 'pg_temp_%'
  AND t.typtype IN ('c', 'd', 'e', 'm', 'r')
UNION ALL
SELECT n.nspname AS schema_name, e.extname AS object_name, 'EXTENSION' AS object_type
FROM pg_extension e
JOIN pg_namespace n ON n.oid = e.extnamespace
WHERE n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
UNION ALL
SELECT n.nspname AS schema_name, '' AS object_name, 'SCHEMA' AS object_type
FROM pg_namespace n
WHERE n.nspname NOT IN ('public', 'pg_catalog', 'information_schema', 'pg_toast')
  AND n.nspname NOT LIKE 'pg_%'
ORDER BY schema_name, object_type, object_name`.trim();

export function sha256(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

function compareNames(left: string, right: string): number {
  return left < right ? -1 : left > right ? 1 : 0;
}

function migrationError(code: MigrationErrorCode, message: string, cause?: unknown): MigrationError {
  return new MigrationError(code, message, cause);
}

function discoveryError(message: string): MigrationError {
  return migrationError("MIGRATION_DISCOVERY_INVALID", message);
}

/** Discover the complete provider history; unknown entries are never ignored. */
export async function orderedMigrationFiles(dir: string): Promise<MigrationFile[]> {
  const root = resolve(dir);
  const entries = await readdir(root, { withFileTypes: true });
  const candidates: Array<{ name: string; path: string }> = [];

  for (const entry of entries) {
    if (entry.name === "migration_lock.toml") {
      if (!entry.isFile()) throw discoveryError("migration_lock.toml must be a file");
      continue;
    }
    if (!entry.isDirectory() || !MIGRATION_NAME_RE.test(entry.name)) {
      throw discoveryError(`unrecognized migration-root entry: ${entry.name}`);
    }
    const path = join(root, entry.name);
    const children = await readdir(path, { withFileTypes: true });
    if (children.length !== 1 || !children[0].isFile() || children[0].name !== "migration.sql") {
      throw discoveryError(`migration directory ${entry.name} must contain only migration.sql`);
    }
    candidates.push({ name: entry.name, path });
  }

  candidates.sort((left, right) => compareNames(left.name, right.name));
  const files: MigrationFile[] = [];
  for (const entry of candidates) {
    const path = join(entry.path, "migration.sql");
    let sql: string;
    try {
      sql = await readFile(path, "utf8");
    } catch (error) {
      throw discoveryError(`unable to read ${path}`);
    }
    if (splitSqlStatements(sql).length === 0) {
      throw discoveryError(`migration ${entry.name} contains no executable SQL statements`);
    }
    files.push({ name: entry.name, path, sql, checksum: sha256(sql) });
  }
  return files;
}

export function verifyMigrationChecksums(
  files: Array<Pick<MigrationFile, "name" | "checksum">>,
  applied: Map<string, string>,
): { ok: true } | { ok: false; code: "MIGRATION_CHECKSUM_MISMATCH" | "MIGRATION_UNKNOWN_APPLIED" | "MIGRATION_HISTORY_ORDER"; name: string } {
  const byName = new Map(files.map((file) => [file.name, file.checksum]));
  for (const [name, checksum] of applied) {
    const expected = byName.get(name);
    if (expected === undefined) return { ok: false, code: "MIGRATION_UNKNOWN_APPLIED", name };
    if (expected !== checksum) return { ok: false, code: "MIGRATION_CHECKSUM_MISMATCH", name };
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
  if (!baseline) throw migrationError("MIGRATION_BASELINE_MISSING", "the baseline migration is not in --dir");
  if (files[0]?.name !== baseline.name) throw migrationError("MIGRATION_BASELINE_MISMATCH", "the baseline must be the first lexical PostgreSQL migration");
  return baseline;
}

function readHistoryRows(value: unknown): Map<string, string> {
  if (!Array.isArray(value)) throw migrationError("MIGRATION_HISTORY_INVALID", "migration history query returned no rows");
  const history = new Map<string, string>();
  for (const row of value) {
    if (!row || typeof row !== "object") throw migrationError("MIGRATION_HISTORY_INVALID", "migration history row is malformed");
    const item = row as { name?: unknown; checksum?: unknown };
    if (typeof item.name !== "string" || typeof item.checksum !== "string") {
      throw migrationError("MIGRATION_HISTORY_INVALID", "migration history row is missing name/checksum");
    }
    history.set(item.name, item.checksum);
  }
  return history;
}

function readObjectRows(value: unknown): Array<{ schema_name: string; object_name: string; object_type: string }> {
  if (!Array.isArray(value)) throw migrationError("MIGRATION_FAILED", "database object inspection returned no rows");
  return value.map((row) => {
    if (!row || typeof row !== "object") throw migrationError("MIGRATION_FAILED", "database object row is malformed");
    const item = row as { schema_name?: unknown; object_name?: unknown; object_type?: unknown };
    if (typeof item.schema_name !== "string" || typeof item.object_name !== "string" || typeof item.object_type !== "string") {
      throw migrationError("MIGRATION_FAILED", "database object row is incomplete");
    }
    return { schema_name: item.schema_name, object_name: item.object_name, object_type: item.object_type };
  });
}

function isHistoryObject(row: { schema_name: string; object_name: string; object_type: string }): boolean {
  return row.schema_name === "public" &&
    (row.object_name === HISTORY_TABLE || row.object_name === `${HISTORY_TABLE}_pkey`) &&
    ["r", "p", "i", "TABLE", "TYPE"].includes(row.object_type);
}

function stripSqlComments(sql: string): string {
  let output = "";
  let quote: "'" | '"' | null = null;
  let lineComment = false;
  let blockComment = false;
  let dollarTag: string | null = null;

  for (let index = 0; index < sql.length; index += 1) {
    const char = sql[index];
    const next = sql[index + 1];
    if (lineComment) {
      if (char === "\n") {
        lineComment = false;
        output += char;
      }
      continue;
    }
    if (blockComment) {
      if (char === "*" && next === "/") {
        blockComment = false;
        index += 1;
      } else if (char === "\n") {
        output += char;
      }
      continue;
    }
    if (dollarTag) {
      if (sql.startsWith(dollarTag, index)) {
        output += dollarTag;
        index += dollarTag.length - 1;
        dollarTag = null;
      } else {
        output += char;
      }
      continue;
    }
    if (quote) {
      output += char;
      if (char === "\\" && quote === "'" && next !== undefined) {
        output += next;
        index += 1;
      } else if (char === quote) {
        if (next === quote) {
          output += next;
          index += 1;
        } else {
          quote = null;
        }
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
      output += " ";
      index += 1;
      continue;
    }
    if (char === "'" || char === '"') {
      quote = char;
      output += char;
      continue;
    }
    if (char === "$") {
      const match = sql.slice(index).match(/^\$[A-Za-z_][A-Za-z0-9_]*\$|^\$\$/);
      if (match) {
        dollarTag = match[0];
        output += dollarTag;
        index += dollarTag.length - 1;
        continue;
      }
    }
    output += char;
  }
  return output.trim();
}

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
      if (char === "\\" && quote === "'") index += 1;
      else if (char === quote) {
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
      const statement = sql.slice(start, index).trim();
      if (statement && stripSqlComments(statement)) statements.push(statement);
      start = index + 1;
    }
  }
  const tail = sql.slice(start).trim();
  if (tail && stripSqlComments(tail)) statements.push(tail);
  return statements;
}

const POSTGRES_CONNECTION_ERROR_CODES = new Set([
  "P1000",
  "P1001",
  "P1002",
  "ECONNREFUSED",
  "ECONNRESET",
  "ECONNABORTED",
  "EHOSTUNREACH",
  "EHOSTDOWN",
  "ENETUNREACH",
  "ENETDOWN",
  "ENETRESET",
  "EADDRNOTAVAIL",
  "ENOTFOUND",
  "EAI_AGAIN",
  "EAI_FAIL",
  "ETIMEDOUT",
  "EPIPE",
  "EPROTO",
  "57014",
  "57P01",
]);

function isConnectionFailure(error: unknown): boolean {
  const candidate = error as { code?: unknown; message?: unknown; name?: unknown } | undefined;
  const code = String(candidate?.code || "").trim().toUpperCase();
  if (POSTGRES_CONNECTION_ERROR_CODES.has(code) || /^08\d{3}$/.test(code)) return true;
  const text = `${code} ${String(candidate?.message || "")} ${String(candidate?.name || "")}`.toLowerCase();
  return /p100[0-2]|econnrefused|econnreset|econnaborted|ehostunreach|ehostdown|enetunreach|enetdown|enetreset|eaddrnotavail|enotfound|eai_again|eai_fail|etimedout|epipe|eproto|57014|57p01|connection terminated|connection closed|terminating connection|connection timeout|query timeout/.test(text);
}

function migrationCodeForError(error: unknown): MigrationErrorCode {
  if (error instanceof MigrationError) return error.code;
  return isConnectionFailure(error) ? "MIGRATION_BLOCKED" : "MIGRATION_FAILED";
}

export function migrationExitCode(error: unknown): 1 | 2 {
  return migrationCodeForError(error) === "MIGRATION_BLOCKED" ? 2 : 1;
}

function errorMessage(error: unknown): string {
  if (error instanceof Error && error.message.trim()) return error.message.trim();
  return String(error || "unknown migration error") || "unknown migration error";
}

async function executeFile(session: MigrationSession, file: MigrationFile): Promise<void> {
  try {
    await session.query("BEGIN");
    for (const statement of splitSqlStatements(file.sql)) await session.query(statement);
    await session.query(INSERT_HISTORY_SQL, [file.name, file.checksum]);
    await session.query("COMMIT");
  } catch (error) {
    try {
      await session.query("ROLLBACK");
    } catch {
      // A lost connection cannot roll back locally; PostgreSQL will do so on disconnect.
    }
    if (isConnectionFailure(error)) throw migrationError("MIGRATION_BLOCKED", `connection lost while applying ${file.name}`, error);
    throw migrationError("MIGRATION_SQL_FAILED", `migration ${file.name} failed; its transaction was rolled back`, error);
  }
}

function createPinnedSession(databaseUrl: string): MigrationSession {
  const client = new Client({ connectionString: databaseUrl, application_name: "vmr-postgres-migrations" });
  return {
    connect: async () => { await client.connect(); },
    query: (sql, values) => client.query(sql, values as any[]),
    end: () => client.end(),
  };
}

export async function migratePostgres(options: MigratePostgresOptions): Promise<MigrationRunResult> {
  assertPostgresUrl(options.databaseUrl);
  const files = await orderedMigrationFiles(options.dir);
  if (files.length === 0) throw migrationError("MIGRATION_BASELINE_MISSING", "no PostgreSQL migration files were found");
  const baseline = assertBaselineFile(files, options.baseline);
  const suppliedBaselineSql = await readFile(resolve(options.baseline), "utf8").catch((error) => {
    throw migrationError("MIGRATION_BASELINE_MISSING", "unable to read --baseline", error);
  });
  if (sha256(suppliedBaselineSql) !== baseline.checksum) throw migrationError("MIGRATION_BASELINE_MISMATCH", "the supplied baseline checksum does not match the migration directory");

  const session = options.client || createPinnedSession(options.databaseUrl);
  let locked = false;
  try {
    await session.connect?.();
    await session.query(CREATE_HISTORY_SQL);
    await session.query(LOCK_SQL);
    locked = true;

    const history = readHistoryRows((await session.query(SELECT_HISTORY_SQL)).rows);
    const checksumResult = verifyMigrationChecksums(files, history);
    if (checksumResult.ok === false) throw migrationError(checksumResult.code, `migration ${checksumResult.name} failed checksum verification`);

    if (!history.has(baseline.name)) {
      const objects = readObjectRows((await session.query(LIST_NON_SYSTEM_OBJECTS_SQL)).rows).filter((row) => !isHistoryObject(row));
      if (objects.length > 0) throw migrationError("MIGRATION_BASELINE_REQUIRED", "refusing to adopt a non-empty PostgreSQL database without the F0 baseline");
    }

    const applied: string[] = [];
    const skipped: string[] = [];
    for (const file of files) {
      if (history.has(file.name)) {
        skipped.push(file.name);
        continue;
      }
      await executeFile(session, file);
      applied.push(file.name);
    }
    return { applied, skipped };
  } catch (error) {
    if (error instanceof MigrationError) throw error;
    if (isConnectionFailure(error)) throw migrationError("MIGRATION_BLOCKED", "PostgreSQL connection lost during migration", error);
    throw error;
  } finally {
    if (locked) {
      try {
        await session.query(UNLOCK_SQL);
      } catch {
        // A lost session releases its advisory lock when PostgreSQL closes it.
      }
    }
    try {
      await session.end?.();
    } catch {
      // Preserve the migration result/error when disconnect cleanup fails.
    }
  }
}

export function parseMigrationArgs(argv: string[]): MigratePostgresOptions {
  const values = new Map<string, string>();
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (!arg.startsWith("--")) throw migrationError("MIGRATION_ARGUMENTS_INVALID", `unexpected argument: ${arg}`);
    const key = arg.slice(2);
    if (!["database-url", "dir", "baseline"].includes(key)) throw migrationError("MIGRATION_ARGUMENTS_INVALID", `unknown argument: ${arg}`);
    const value = argv[index + 1];
    if (!value || value.startsWith("--")) throw migrationError("MIGRATION_ARGUMENTS_INVALID", `${arg} requires a value`);
    values.set(key, value);
    index += 1;
  }
  const databaseUrl = values.get("database-url");
  const dir = values.get("dir");
  const baseline = values.get("baseline");
  if (!databaseUrl || !dir || !baseline) throw migrationError("MIGRATION_ARGUMENTS_INVALID", "--database-url, --dir, and --baseline are required");
  return { databaseUrl, dir, baseline };
}

export async function runMigrationCli(argv = process.argv.slice(2)): Promise<number> {
  try {
    const result = await migratePostgres(parseMigrationArgs(argv));
    console.log(JSON.stringify({ ok: true, ...result }));
    return 0;
  } catch (error) {
    const code = migrationCodeForError(error);
    console.error(`${code}: ${errorMessage(error)}`);
    return migrationExitCode(error);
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
