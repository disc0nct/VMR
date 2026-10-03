/**
 * P1 Task 16 / OP-002: the ONE reusable provider validation command.
 *
 * WHY THIS FILE EXISTS. Every migration task in the P1 wave added a migration
 * to BOTH dialects, and every one of them ended up with the same honest
 * caveat attached: the PostgreSQL half was schema-validated and
 * statement-compared against its SQLite twin, and was never executed against a
 * live PostgreSQL. Nothing in the repository made that visible. A broken
 * PostgreSQL migration was indistinguishable from an unrun one, and "MIGRATION
 * BLOCKED" and "the migration failed" were the same shrug. This is the gate
 * that turns that into a machine-checkable result.
 *
 * THE RESULT VOCABULARY - and the whole point of it:
 *
 *   exit 0  PASS. Both provider halves ran and both succeeded. A real
 *           PostgreSQL was reached, the native history was applied to it, and
 *           the SQLite half generated/validated/repaired/migrated a disposable
 *           file.
 *   exit 1  FAIL. Something actually went wrong. A migration failed, a schema
 *           did not validate, a gate was refused, a checksum disagreed. The
 *           half that failed is named in the report.
 *   exit 2  MIGRATION_BLOCKED. A required database was NOT REACHED, so the
 *           check did not happen. Explicitly NOT a pass: the caller (the
 *           PowerShell snippet in the plan, CI, an operator) is expected to
 *           surface it as a recorded limitation rather than a green gate.
 *
 * A GATE THAT CANNOT TELL "NO DATABASE" FROM "MIGRATION FAILED" IS NOT A GATE.
 * Three rules enforce that here, and each one is covered by a test:
 *
 *   1. The SQLite half runs FIRST and its failure ALWAYS exits 1. A broken
 *      SQLite migration can never be reported as blocked, and a missing
 *      PostgreSQL can never hide it - the halves are not allowed to share a
 *      verdict.
 *   2. A PostgreSQL connection failure exits 2; a reachable PostgreSQL whose
 *      migration fails exits 1. That is the whole blocked-vs-failed boundary,
 *      and it is decided by the P0 runner's own error taxonomy
 *      (`migrationExitCode`), not by string-matching output.
 *   3. An absent `--postgres-url` exits 2, not 0. There is no implicit default
 *      URL to fall back to, precisely so "nobody pointed me at a database" is
 *      never mistaken for "the PostgreSQL path is fine".
 *
 * SIDE-EFFECT BOUNDARY. `prisma generate --schema=prisma/schema.prisma`
 * overwrites the ONE generated client in node_modules with the PostgreSQL
 * client, which would silently break every subsequent SQLite test run in the
 * checkout. The gate therefore ALWAYS regenerates the SQLite client in its
 * `finally`, so running the gate leaves the working tree exactly as usable as
 * it found it. The plan's "keep both Prisma clients generated from their
 * selected schema" is honoured by re-selecting, not by leaving the last
 * provider's client behind.
 *
 * USAGE (from backend/; the plan's own invocation):
 *   npx tsx scripts/provider-gate.ts \
 *     --sqlite-url file:/abs/path/to/disposable.db \
 *     --sqlite-schema prisma/schema.sqlite.prisma \
 *     --postgres-schema prisma/schema.prisma \
 *     --migration-dir prisma/postgres-migrations \
 *     --baseline prisma/postgres-migrations/20260924000000_baseline/migration.sql \
 *     [--postgres-url postgresql://user:pw@host:5432/disposable]
 */
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { MigrationError, migratePostgres } from "./migrate-postgres.js";
import { runPrismaCli, sqliteFilePath, SQLITE_SCHEMA } from "./repair-finding-duplicates.js";

/** The live snapshot. This gate creates and migrates throwaway files only. */
const LIVE_DATABASE_NAME = "dev.db";

export type ProviderGateHalf = "sqlite" | "postgres";

export interface ProviderGateStep {
  half: ProviderGateHalf;
  name: string;
  ok: boolean;
  detail?: string;
  /** True when the step was deliberately not performed, and why. */
  deferred?: boolean;
}

export interface ProviderGateReport {
  status: "pass" | "fail" | "blocked";
  /** The reason for a non-pass, as a stable machine-readable code. */
  code: string;
  message: string;
  steps: ProviderGateStep[];
  sqlite: { url: string; migrationsApplied: number; repairReport?: { duplicateGroups: number; resolvedRows: number; repointedTasks: number } };
  postgres: { attempted: boolean; blocked: boolean; url?: string; applied: string[]; skipped: string[] };
  /** Always true: the gate refuses the live database and cleans up after itself. */
  disposable: true;
}

export interface ProviderGateOptions {
  sqliteUrl: string;
  sqliteSchema: string;
  postgresSchema: string;
  migrationDir: string;
  baseline: string;
  postgresUrl?: string;
  backendDir?: string;
  /** Injectable only for repository tests; production runs the real child. */
  runCommand?: typeof runPrismaCli;
  log?: (message: string) => void;
  /** Cleanup hook for the disposable SQLite file. */
  removeFile?: (path: string) => void;
  /**
   * Reads the datasource provider of the ONE generated Prisma client in the
   * checkout, or null when it cannot be determined. Injectable only so the
   * repository can drive the end-state check without running real
   * `prisma generate` children.
   */
  readClientProvider?: (backendDir: string) => string | null;
}

export class ProviderGateError extends Error {
  readonly code: string;
  readonly half: ProviderGateHalf;
  readonly steps: ProviderGateStep[];

  constructor(code: string, message: string, half: ProviderGateHalf, steps: ProviderGateStep[]) {
    super(message);
    this.name = "ProviderGateError";
    this.code = code;
    this.half = half;
    this.steps = steps;
  }
}

function refuseLiveDatabase(sqliteUrl: string): void {
  const path = sqliteFilePath(sqliteUrl);
  if (isLiveDatabasePath(path)) {
    throw new ProviderGateError(
      "GATE_REFUSED_LIVE_DATABASE",
      `refusing to migrate the live ${LIVE_DATABASE_NAME} (${path}); this gate only touches a disposable file`,
      "sqlite",
      [],
    );
  }
}

/**
 * Run the gate. Resolves with the report and never throws for a check that did
 * not happen - a blocked result is a value, not an exception, because the
 * caller has to be able to tell it apart from a failure.
 */
export async function runProviderGate(options: ProviderGateOptions): Promise<ProviderGateReport> {
  const backendDir = options.backendDir ?? resolve(fileURLToPath(new URL("..", import.meta.url)));
  const log = options.log ?? (() => undefined);
  const run = options.runCommand ?? runPrismaCli;
  // Last line of defence, and deliberately NOT overridable by a caller: the
  // default remover refuses the live database outright. The ownership gate in
  // the finally block is the real fix; this exists so a future edit that
  // reintroduces an unguarded remove cannot silently become data loss again.
  const removeFile = options.removeFile ?? ((path: string) => {
    if (isLiveDatabasePath(path)) {
      throw new ProviderGateError(
        "GATE_REFUSED_LIVE_DATABASE",
        `refusing to delete the live ${LIVE_DATABASE_NAME} (${path})`,
        "sqlite",
        [],
      );
    }
    rmSync(path, { force: true });
  });
  const steps: ProviderGateStep[] = [];

  const sqlitePath = sqliteFilePath(options.sqliteUrl);
  const sqliteFileUrl = `file:${sqlitePath.replace(/\\/g, "/")}`;
  const report: ProviderGateReport = {
    status: "fail",
    code: "GATE_FAILED",
    message: "",
    steps,
    sqlite: { url: sqliteFileUrl, migrationsApplied: 0 },
    postgres: { attempted: false, blocked: false, applied: [], skipped: [] },
    disposable: true,
  };

  const push = (half: ProviderGateHalf, name: string, ok: boolean, detail?: string, deferred = false) => {
    steps.push(detail === undefined && !deferred ? { half, name, ok } : { half, name, ok, detail, deferred });
  };

  /**
   * `prisma generate` replaces the ONE query-engine binary in node_modules, and
   * on Windows a process that has already loaded it cannot be overwritten
   * (EPERM on the rename). That makes the PostgreSQL generate a
   * best-effort-by-necessity step: when the engine is held, the SQLite client
   * in the checkout is ALREADY the one the gate guarantees at exit, so the
   * desired end state holds without the write - and `prisma validate`, which
   * resolves the same generator/datasource config without touching the engine,
   * still fails on a schema that could not generate. The state is recorded as
   * `deferred`, never as a silent ok, so a caller can see it.
   */
  const generate = (half: ProviderGateHalf, schema: string, databaseUrl: string): void => {
    const result = run(["generate", `--schema=${schema}`], { databaseUrl, cwd: backendDir });
    if (result.ok) {
      push(half, "generate", true);
      return;
    }
    const detail = tail(result.stderr || result.stdout);
    if (isEngineLocked(detail)) {
      push(half, "generate", true, "query engine already in use by this process; the SQLite client stays in place and `prisma validate` covered the schema", true);
      return;
    }
    throw new ProviderGateError(half === "sqlite" ? "GATE_SQLITE_GENERATE_FAILED" : "GATE_POSTGRES_GENERATE_FAILED", detail, half, steps);
  };

  try {
    // ---------------------------------------------------------------- SQLite
    // Runs FIRST and can only ever produce a failure. A missing PostgreSQL must
    // not be able to absorb a broken SQLite half.
    try {
      refuseLiveDatabase(options.sqliteUrl);
      if (!existsSync(resolve(backendDir, options.sqliteSchema))) {
        throw new ProviderGateError("GATE_SCHEMA_MISSING", `no such schema: ${options.sqliteSchema}`, "sqlite", steps);
      }
      if (!existsSync(resolve(backendDir, options.postgresSchema))) {
        throw new ProviderGateError("GATE_SCHEMA_MISSING", `no such schema: ${options.postgresSchema}`, "sqlite", steps);
      }
      if (!existsSync(resolve(backendDir, options.baseline))) {
        throw new ProviderGateError("GATE_BASELINE_MISSING", `no such baseline: ${options.baseline}`, "sqlite", steps);
      }
      push("sqlite", "refused-live-database", true);
    } catch (error) {
      const gateError = asGateError(error, "sqlite", steps);
      push("sqlite", "refused-live-database", false, gateError.message);
      return fail(report, gateError, 1);
    }

    try {
      generate("sqlite", options.sqliteSchema, sqliteFileUrl);

      const validated = run(["validate", `--schema=${options.sqliteSchema}`], { databaseUrl: sqliteFileUrl, cwd: backendDir });
      if (!validated.ok) throw new ProviderGateError("GATE_SQLITE_VALIDATE_FAILED", tail(validated.stderr || validated.stdout), "sqlite", steps);
      push("sqlite", "validate", true);

      // The preflight and the deploy are ONE step on purpose: the whole point of
      // the repair is that `migrate deploy` never runs without it, so a gate
      // that could report "migrated" while skipping the repair would be
      // reporting something untrue. It is also run as the real CLI in a CHILD
      // process, exactly as an operator runs it, which keeps the Prisma query
      // engine out of this process's address space so the PostgreSQL generate
      // below can still replace it.
      const repair = runRepairCliChild(backendDir, sqliteFileUrl);
      if (!repair.ok) throw new ProviderGateError("GATE_SQLITE_MIGRATE_FAILED", tail(repair.stderr || repair.stdout), "sqlite", steps);
      report.sqlite.migrationsApplied = 1;
      report.sqlite.repairReport = {
        duplicateGroups: repair.report.duplicateGroups,
        resolvedRows: repair.report.resolvedRows,
        repointedTasks: repair.report.repointedTasks,
      };
      push("sqlite", "repair+migrate-deploy", true, `${repair.report.resolvedRows} duplicate row(s) collapsed`);
    } catch (error) {
      const gateError = asGateError(error, "sqlite", steps);
      push("sqlite", "migrate", false, gateError.message);
      return fail(report, gateError, 1);
    }

    // ----------------------------------------------------------- PostgreSQL
    if (!options.postgresUrl || options.postgresUrl.trim() === "") {
      // Rule 3: no URL is BLOCKED, never a pass. The caller is expected to
      // record it as a limitation; a silent green here is exactly the failure
      // mode this gate was written to remove.
      report.postgres.blocked = true;
      push("postgres", "not-attempted", false, "no --postgres-url was supplied");
      report.status = "blocked";
      report.code = "MIGRATION_BLOCKED";
      report.message = "MIGRATION_BLOCKED: no PostgreSQL URL was supplied, so the native migration history was never executed";
      log(report.message);
      return report;
    }

    report.postgres.attempted = true;
    report.postgres.url = options.postgresUrl;
    try {
      const pgUrl = options.postgresUrl;
      generate("postgres", options.postgresSchema, pgUrl);

      const validated = run(["validate", `--schema=${options.postgresSchema}`], { databaseUrl: pgUrl, cwd: backendDir });
      if (!validated.ok) throw new ProviderGateError("GATE_POSTGRES_VALIDATE_FAILED", tail(validated.stderr || validated.stdout), "postgres", steps);
      push("postgres", "validate", true);

      const result = await migratePostgres({
        databaseUrl: pgUrl,
        dir: resolve(backendDir, options.migrationDir),
        baseline: resolve(backendDir, options.baseline),
      });
      report.postgres.applied = result.applied;
      report.postgres.skipped = result.skipped;
      push("postgres", "migrate", true, `${result.applied.length} applied, ${result.skipped.length} skipped`);
    } catch (error) {
      // Rule 2: the ONLY thing that makes a PostgreSQL failure "blocked" is a
      // failure to REACH the database, and that classification comes from the
      // P0 runner's own taxonomy rather than from matching output text.
      if (isBlocked(error)) {
        report.postgres.blocked = true;
        push("postgres", "migrate", false, messageOf(error));
        report.status = "blocked";
        report.code = "MIGRATION_BLOCKED";
        report.message = `MIGRATION_BLOCKED: the PostgreSQL history was never executed (${messageOf(error)})`;
        log(report.message);
        return report;
      }
      const gateError = asGateError(error, "postgres", steps);
      push("postgres", "migrate", false, gateError.message);
      return fail(report, gateError, 1);
    }

    report.status = "pass";
    report.code = "GATE_PASS";
    report.message = `provider gate passed: sqlite migrated, ${report.postgres.applied.length} PostgreSQL migration(s) applied`;
    log(report.message);
    return report;
  } finally {
    // Always: a failed or partial gate must not leave the working tree holding
    // the PostgreSQL client, and must not leave a half-migrated file behind.
    // Re-selecting the SQLite client is what makes running this gate a no-op
    // for every SQLite test that follows.
    //
    // OWNERSHIP GATE. `removeFile` runs on EVERY exit path, including the early
    // `return fail(..., GATE_REFUSED_LIVE_DATABASE)`. Without the guard below,
    // passing the live prisma/dev.db made this gate refuse to migrate it - and
    // then delete it in this cleanup. That is not hypothetical: it destroyed a
    // 118 MB live database, and the test named "refuses to touch the live
    // database" passed while doing it, because it only asserted the report's
    // status and code. A refusal that still destroys the file is not a refusal.
    //
    // The rule is OWNERSHIP, not a name check: this gate only removes a file it
    // was actually allowed to migrate. `refused` is set by refuseLiveDatabase,
    // so the protected path can never reach an unlink.
    const refused = isLiveDatabasePath(sqlitePath);
    if (refused) {
      steps.push({
        half: "sqlite",
        name: "refused-live-database-preserved",
        ok: true,
        detail: `${sqlitePath} was refused and deliberately NOT removed`,
      });
    }
    const restored = run(["generate", `--schema=${options.sqliteSchema}`], { databaseUrl: sqliteFileUrl, cwd: backendDir });
    const restoreDetail = restored.ok ? "" : tail(restored.stderr || restored.stdout);
    const restoreLocked = !restored.ok && isEngineLocked(restoreDetail);
    // READ THE END STATE BACK. Everything above reasons about the restore from
    // the child's exit status and its stderr, and both are inferences: a locked
    // engine is ASSUMED not to have displaced the SQLite client, and a restore
    // that failed for an unrecognised reason is recorded and shrugged off. The
    // consequence of being wrong is not this gate's verdict - it is every LATER
    // SQLite test in the checkout failing against a PostgreSQL client that
    // cannot connect, a false red with no visible cause. So the generated files
    // are the evidence, and a client that cannot be read is "unknown", never
    // "fine".
    const provider = (options.readClientProvider ?? generatedClientProvider)(backendDir);
    const displaced = provider !== null && provider !== "sqlite";
    if (!displaced && restored.ok) {
      steps.push({ half: "sqlite", name: "restore-sqlite-client", ok: true });
    } else if (!displaced && restoreLocked) {
      steps.push({ half: "sqlite", name: "restore-sqlite-client", ok: true, detail: "query engine already in use; the SQLite client was never displaced", deferred: true });
    } else {
      steps.push({
        half: "sqlite",
        name: "restore-sqlite-client",
        ok: false,
        detail: displaced
          ? "this checkout now holds the " + provider + " Prisma client" + (restoreDetail ? ": " + restoreDetail : "")
          : restoreDetail || "the generated client's provider could not be read and the restore did not report success",
      });
      if (displaced) {
        // A gate that cannot leave the tree usable must say so as a FAILURE.
        // "blocked" means a check did not happen; this is something that went
        // wrong, and swallowing it is how a green run hides a broken checkout.
        report.status = "fail";
        report.code = "GATE_SQLITE_CLIENT_NOT_RESTORED";
        report.message = "GATE_SQLITE_CLIENT_NOT_RESTORED: this checkout now holds the " + provider +
          " Prisma client, so every later SQLite test run in it fails. Repair with: npx prisma generate --schema=" + options.sqliteSchema;
        log(report.message);
      }
    }
    if (!refused) {
      removeFile(sqlitePath);
      for (const suffix of ["-wal", "-shm", "-journal"]) removeFile(sqlitePath + suffix);
    }
  }
}

/**
 * The datasource provider the ONE generated Prisma client in this checkout was
 * built for, read back off disk, or null when it cannot be determined.
 *
 * There is a single generated client per checkout and `prisma generate`
 * replaces it, so "leave the SQLite one behind" is a claim about the
 * FILESYSTEM. A child's exit code is not evidence of it.
 *
 * Every generated file that names a provider is read, and the first one that is
 * not SQLite wins, because they are written at different moments: `index.js`
 * carries `activeProvider` (what the client actually uses) and is written
 * before `schema.prisma` (the schema it was generated from), so a generate
 * interrupted part-way leaves the two disagreeing and reading either one alone
 * can report the provider the client is ABOUT to have.
 */
export function generatedClientProvider(backendDir: string): string | null {
  const sources: Array<[string, RegExp]> = [
    ["node_modules/.prisma/client/index.js", /"activeProvider"\s*:\s*"(\w+)"/],
    ["node_modules/@prisma/client/index.js", /"activeProvider"\s*:\s*"(\w+)"/],
    ["node_modules/.prisma/client/schema.prisma", /datasource\s+\w+\s*\{[^}]*?provider\s*=\s*"(\w+)"/s],
  ];
  let first: string | null = null;
  for (const [rel, pattern] of sources) {
    try {
      const match = pattern.exec(readFileSync(join(backendDir, ...rel.split("/")), "utf8"));
      if (!match) continue;
      if (first === null) first = match[1];
      // A disagreement is itself the answer: the tree is mid-generate.
      if (match[1] !== "sqlite") return match[1];
    } catch {
      // Not generated, or not readable: this source has no opinion.
    }
  }
  return first;
}

/** True when `dbPath` names the live database this gate must never touch. */
export function isLiveDatabasePath(dbPath: string): boolean {
  return resolve(dbPath).endsWith(LIVE_DATABASE_NAME);
}

/** A locked query engine is the one `generate` failure that is not a failure. */
function isEngineLocked(detail: string): boolean {
  return /EPERM|EBUSY|EACCES|being used by another process|resource busy or locked/i.test(detail) && /query_engine|\.prisma|prisma[\\/]client/i.test(detail);
}

function tsxCliPath(backendDir: string): string {
  const require = createRequire(join(backendDir, "noop.js"));
  try {
    return require.resolve("tsx/cli");
  } catch {
    const pkgPath = require.resolve("tsx/package.json");
    const pkg = JSON.parse(readFileSync(pkgPath, "utf8")) as { bin?: string | Record<string, string> };
    const binRel = typeof pkg.bin === "string" ? pkg.bin : pkg.bin?.tsx;
    if (!binRel) throw new ProviderGateError("GATE_TSX_MISSING", "could not resolve the tsx CLI entry", "sqlite", []);
    return join(dirname(pkgPath), binRel);
  }
}

interface RepairChildResult {
  ok: boolean;
  status: number | null;
  stdout: string;
  stderr: string;
  report: { duplicateGroups: number; resolvedRows: number; repointedTasks: number };
}

/**
 * Run the REAL repair CLI (`scripts/repair-finding-duplicates.ts --db X
 * --migrate --json`) in a child process, which is how an operator and the
 * deployment path run it. Two reasons it is not called in-process: the gate
 * must exercise the shipped command, and holding the Prisma query engine here
 * would make the PostgreSQL `generate` below impossible to write on Windows.
 */
function runRepairCliChild(
  backendDir: string,
  sqliteFileUrl: string,
): RepairChildResult {
  const empty = { duplicateGroups: 0, resolvedRows: 0, repointedTasks: 0 };
  try {
    const stdout = execFileSync(process.execPath, [tsxCliPath(backendDir), join(backendDir, "scripts", "repair-finding-duplicates.ts"), "--db", sqliteFileUrl, "--migrate", "--json"], {
      cwd: backendDir,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
      timeout: 15 * 60_000,
    });
    return { ...parseRepairJson(stdout), ok: true, status: 0, stdout, stderr: "" };
  } catch (error) {
    const e = error as { status?: number | null; stdout?: string; stderr?: string };
    const stdout = String(e.stdout ?? "");
    return { ...parseRepairJson(stdout), ok: false, status: e.status ?? null, stdout, stderr: String(e.stderr ?? "") };
  }
}

function parseRepairJson(stdout: string): { report: { duplicateGroups: number; resolvedRows: number; repointedTasks: number } } {
  for (const line of stdout.split("\n").reverse()) {
    const trimmed = line.trim();
    if (!trimmed.startsWith("{")) continue;
    try {
      const parsed = JSON.parse(trimmed) as { duplicateGroups?: number; resolvedRows?: number; repointedTasks?: number };
      return {
        report: {
          duplicateGroups: Number(parsed.duplicateGroups ?? 0),
          resolvedRows: Number(parsed.resolvedRows ?? 0),
          repointedTasks: Number(parsed.repointedTasks ?? 0),
        },
      };
    } catch {
      // Not the JSON line; keep looking.
    }
  }
  return { report: { duplicateGroups: 0, resolvedRows: 0, repointedTasks: 0 } };
}

function fail(report: ProviderGateReport, error: ProviderGateError, exitCode: 1): ProviderGateReport {
  report.status = "fail";
  report.code = error.code;
  report.message = `${error.code}: ${error.message} (${error.half})`;
  return report;
}

function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function tail(text: string): string {
  return String(text || "").trim().split("\n").slice(-6).join(" | ").slice(0, 500);
}

/**
 * "Blocked" means the check did not happen because the database was not
 * REACHEDED - never "something went wrong". The P0 runner already owns that
 * taxonomy (`MigrationError.code === "MIGRATION_BLOCKED"`), so this defers to
 * it rather than matching output text. Two extra cases are classified here
 * because they are unambiguously "not reached" and the runner never saw them:
 * a `pg` connection error raised before/around the runner, and the
 * `prisma generate`/`validate` children, which cannot connect either way.
 */
function isBlocked(error: unknown): boolean {
  if (error instanceof MigrationError) return error.code === "MIGRATION_BLOCKED";
  if (error instanceof ProviderGateError) return false;
  const candidate = error as { code?: string; message?: string } | null;
  const code = String(candidate?.code ?? "").toUpperCase();
  if (["ECONNREFUSED", "ECONNRESET", "ENOTFOUND", "EHOSTUNREACH", "ETIMEDOUT", "EAI_AGAIN", "EPIPE", "EHOSTDOWN"].includes(code)) return true;
  return /p1001|p1002|connect econnrefused|connection terminated|connection closed|connect timeout|getaddrinfo/i.test(String(candidate?.message ?? ""));
}

function asGateError(error: unknown, half: ProviderGateHalf, steps: ProviderGateStep[]): ProviderGateError {
  if (error instanceof ProviderGateError) return error;
  if (error instanceof Error && (error as { code?: string }).code) {
    // A RepairError / MigrationError that got here is a deterministic failure
    // with a stable code; keep it rather than flattening it to a message.
    return new ProviderGateError(String((error as { code?: string }).code), error.message, half, steps);
  }
  return new ProviderGateError("GATE_FAILED", messageOf(error), half, steps);
}

/* -------------------------------------------------------------------------- */
/* CLI                                                                         */
/* -------------------------------------------------------------------------- */

const KNOWN_ARGS = new Set([
  "--sqlite-url",
  "--sqlite-schema",
  "--postgres-schema",
  "--migration-dir",
  "--baseline",
  "--postgres-url",
]);

export function parseGateArgs(argv: string[]): Omit<ProviderGateOptions, "backendDir" | "log" | "runCommand" | "removeFile"> {
  const values = new Map<string, string>();
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (!arg.startsWith("--")) throw new ProviderGateError("GATE_ARGUMENTS_INVALID", `unexpected argument: ${arg}`, "sqlite", []);
    if (!KNOWN_ARGS.has(arg)) throw new ProviderGateError("GATE_ARGUMENTS_INVALID", `unknown argument: ${arg}`, "sqlite", []);
    const value = argv[index + 1];
    if (value === undefined || value.startsWith("--")) {
      throw new ProviderGateError("GATE_ARGUMENTS_INVALID", `${arg} requires a value`, "sqlite", []);
    }
    values.set(arg, value);
    index += 1;
  }
  const required = (flag: string, fallback?: string): string => {
    const value = values.get(flag) ?? fallback;
    if (!value) throw new ProviderGateError("GATE_ARGUMENTS_INVALID", `${flag} is required`, "sqlite", []);
    return value;
  };
  return {
    sqliteUrl: required("--sqlite-url"),
    sqliteSchema: required("--sqlite-schema", SQLITE_SCHEMA),
    postgresSchema: required("--postgres-schema", "prisma/schema.prisma"),
    migrationDir: required("--migration-dir", "prisma/postgres-migrations"),
    baseline: required("--baseline", "prisma/postgres-migrations/20260924000000_baseline/migration.sql"),
    postgresUrl: values.get("--postgres-url"),
  };
}

export async function runProviderGateCli(argv = process.argv.slice(2), log = (message: string) => console.log(message)): Promise<number> {
  let report: ProviderGateReport;
  try {
    report = await runProviderGate({ ...parseGateArgs(argv), log });
  } catch (error) {
    const gateError = error instanceof ProviderGateError ? error : asGateError(error, "sqlite", []);
    console.error(JSON.stringify({ status: "fail", code: gateError.code, message: gateError.message, half: gateError.half }));
    return 1;
  }
  // The machine-readable last line: a caller can read this instead of parsing
  // prose, which is what lets a blocked check be surfaced as a limitation
  // rather than quietly treated as a pass.
  console.log(JSON.stringify(report));
  if (report.status === "pass") return 0;
  if (report.status === "blocked") {
    console.error(report.message);
    return 2;
  }
  console.error(report.message);
  return 1;
}

function isMainModule(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  return resolve(entry) === fileURLToPath(import.meta.url) || pathToFileURL(resolve(entry)).href === import.meta.url;
}

if (isMainModule()) {
  void runProviderGateCli().then((code) => {
    process.exitCode = code;
  });
}
