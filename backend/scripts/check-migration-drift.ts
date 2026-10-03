// Migration-drift preflight (P1 follow-up to OP-018 / the unmigrated-dev.db
// class).
//
// WHY THIS EXISTS. `run-windows.ps1` already runs `prisma migrate deploy`
// before boot, so the LAUNCHER cannot start on a stale database. But anything
// else that boots `dist/main.js` directly does not: `backend/e2e-test.ps1`
// rebuilds and starts the server, and nothing migrates first.
//
// That gap is not cosmetic. A dev.db missing a migration boots fine, serves
// /health, and then fails every authenticated request. Observed live on
// 2026-09-26: dev.db was one migration behind (20260925010000_session_version,
// so User had no `enabled`/`sessionVersion` column) and the symptom was
// `401 {"error":"Invalid credentials"}` from a correct admin password. Nothing
// in that failure says "your database is behind", and an operator would
// reasonably conclude their credentials or MFA were broken.
//
// The unit suite cannot catch it either: the provisioner always builds a fresh
// database from the full migration history, so drift is only ever observable
// against a long-lived database.
//
// CONTRACT. Exits 0 when the applied set covers every migration directory,
// non-zero otherwise, and names the missing migrations. It never migrates and
// never writes: this is a read-only gate, and the fix is the operator's to make.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const backendDir = path.resolve(here, "..");

export type DriftResult = {
  ok: boolean;
  /** Migration directories present on disk but absent from _prisma_migrations. */
  missing: string[];
  /** Applied migrations with no matching directory (a renamed/deleted history). */
  unknown: string[];
  appliedCount: number;
  onDiskCount: number;
  error?: string;
};

export function listMigrationDirs(migrationsDir: string): string[] {
  if (!fs.existsSync(migrationsDir)) return [];
  return fs
    .readdirSync(migrationsDir, { withFileTypes: true })
    .filter((d) => d.isDirectory())
    .map((d) => d.name)
    .filter((n) => fs.existsSync(path.join(migrationsDir, n, "migration.sql")))
    .sort();
}

/**
 * Read the applied migration names without importing the app's PrismaClient.
 * better-sqlite3 is not a dependency and lib/db.ts constructs a live client at
 * import time, so the query goes through the already-instantiated Prisma client
 * the caller passes in. Deliberately scalar-only: no JSON filtering.
 */
export async function readAppliedMigrations(
  prisma: { $queryRawUnsafe: (sql: string) => Promise<any[]> },
): Promise<string[]> {
  const rows = await prisma.$queryRawUnsafe(
    "select migration_name from _prisma_migrations where finished_at is not null",
  );
  return rows.map((r: any) => String(r.migration_name));
}

export async function checkMigrationDrift(
  prisma: { $queryRawUnsafe: (sql: string) => Promise<any[]> },
  migrationsDir = path.join(backendDir, "prisma", "migrations"),
): Promise<DriftResult> {
  const onDisk = listMigrationDirs(migrationsDir);
  let applied: string[];
  try {
    applied = await readAppliedMigrations(prisma);
  } catch (e: any) {
    return {
      ok: false,
      missing: [],
      unknown: [],
      appliedCount: 0,
      onDiskCount: onDisk.length,
      error: String(e?.message || e).slice(0, 200),
    };
  }
  const appliedSet = new Set(applied);
  const onDiskSet = new Set(onDisk);
  const missing = onDisk.filter((m) => !appliedSet.has(m));
  const unknown = applied.filter((m) => !onDiskSet.has(m));
  return {
    ok: missing.length === 0,
    missing,
    unknown,
    appliedCount: applied.length,
    onDiskCount: onDisk.length,
  };
}

export function formatDriftResult(r: DriftResult): string {
  if (r.error) {
    return [
      `MIGRATION DRIFT CHECK ERROR: could not read _prisma_migrations - ${r.error}`,
      "  This gate cannot confirm the database is current, so it fails closed.",
    ].join("\n");
  }
  if (r.ok) {
    return `Migration drift check OK: ${r.appliedCount} applied, all ${r.onDiskCount} migrations on disk are present.`;
  }
  const lines = [
    `MIGRATION DRIFT: the database is BEHIND the schema.`,
    `  applied: ${r.appliedCount}   on disk: ${r.onDiskCount}`,
    `  not applied: ${r.missing.join(", ")}`,
  ];
  if (r.unknown.length) {
    lines.push(`  applied but absent from disk (renamed or deleted history?): ${r.unknown.join(", ")}`);
  }
  lines.push(
    "",
    "  The server will boot and serve /health, but every authenticated request",
    "  will fail - typically as a misleading 401 'Invalid credentials'. Apply the",
    "  missing migrations first:",
    "",
    "    cd backend",
    "    npx prisma migrate deploy --schema=prisma/schema.sqlite.prisma",
    "",
    "  This gate only reports. It never migrates and never writes.",
  );
  return lines.join("\n");
}

/** Entry point when invoked directly (`npx tsx scripts/check-migration-drift.ts`). */
export async function main(): Promise<number> {
  const { prisma, isDbAvailable } = await import("../src/lib/prisma.js");
  if (!(await isDbAvailable())) {
    console.error(
      "MIGRATION DRIFT CHECK ERROR: the database is unreachable, so the applied\n" +
        "  migration set cannot be confirmed. Failing closed.",
    );
    return 2;
  }
  const result = await checkMigrationDrift(prisma as any);
  const text = formatDriftResult(result);
  if (result.ok) console.log(text);
  else console.error(text);
  try {
    await (prisma as any).$disconnect();
  } catch {
    /* nothing to do */
  }
  return result.ok ? 0 : 1;
}

const invokedDirectly = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (invokedDirectly) {
  main()
    .then((code) => process.exit(code))
    .catch((e) => {
      console.error(`MIGRATION DRIFT CHECK ERROR: ${String(e?.stack || e).slice(0, 400)}`);
      process.exit(2);
    });
}
