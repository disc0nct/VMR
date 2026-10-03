/**
 * Contract test for the migration-drift preflight (backend/scripts/check-migration-drift.ts).
 *
 * The bug this guards against is real and was observed live: dev.db was one
 * migration behind, the server booted and served /health, and every
 * authenticated request failed with a misleading 401 "Invalid credentials".
 * Nothing in that failure points at a stale database, and the unit suite cannot
 * see it because the provisioner always builds a fresh database from the full
 * migration history.
 *
 * The drift-detection cases run against a REAL SQLite file that is genuinely
 * behind (a real `_prisma_migrations` table holding a deliberate subset), not a
 * mock — a stub would only prove the comparison operator works. The formatting
 * cases are pure and assert the operator is actually told what to do.
 */
import { describe, expect, it, afterAll } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { PrismaClient } from "@prisma/client";
import {
  checkMigrationDrift,
  formatDriftResult,
  listMigrationDirs,
  type DriftResult,
} from "../scripts/check-migration-drift.js";

const backendDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const realMigrationsDir = path.join(backendDir, "prisma", "migrations");

/**
 * Locate the tsx CLI the way the E2E actually invokes it (`npx tsx <script>`).
 * npm workspaces hoist it to the repo root, so look there first and fall back to
 * backend/node_modules for a non-hoisted install. Throws rather than silently
 * spawning nothing, which would turn these two cases into false greens.
 */
function tsxCli(): string {
  const candidates = [
    path.resolve(backendDir, "..", "node_modules", "tsx", "dist", "cli.mjs"),
    path.resolve(backendDir, "node_modules", "tsx", "dist", "cli.mjs"),
  ];
  const found = candidates.find((c) => fs.existsSync(c));
  if (!found) throw new Error(`tsx CLI not found; looked in:\n  ${candidates.join("\n  ")}`);
  return found;
}

/** Spawn the gate exactly as e2e-test.ps1 does, and capture its real exit code. */
function runGate(databaseFile: string) {
  return spawnSync(process.execPath, [tsxCli(), "scripts/check-migration-drift.ts"], {
    cwd: backendDir,
    encoding: "utf8",
    timeout: 120_000,
    env: { ...process.env, DATABASE_URL: `file:${databaseFile.replace(/\\/g, "/")}` },
  });
}

const tmpDirs: string[] = [];
function tmpDir(): string {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), "vmr-drift-"));
  tmpDirs.push(d);
  return d;
}
afterAll(() => {
  for (const d of tmpDirs) {
    try {
      fs.rmSync(d, { recursive: true, force: true });
    } catch {
      /* best effort */
    }
  }
});

/**
 * Insert one applied-migration row.
 *
 * Values are inlined rather than bound: Prisma's SQLite raw path rejects bound
 * parameters in $executeRawUnsafe (it fails with an opaque "N/A"), and these
 * values are migration DIRECTORY NAMES read from the repository, not user
 * input. The pattern check makes that explicit rather than assumed - if a name
 * ever failed it, the test would throw instead of building a bogus row.
 */
async function insertApplied(client: PrismaClient, id: string, name: string, finishedAt: string | null): Promise<void> {
  if (!/^[A-Za-z0-9_]+$/.test(id) || !/^[A-Za-z0-9_]+$/.test(name)) {
    throw new Error(`refusing to inline a non-conforming migration name: ${JSON.stringify({ id, name })}`);
  }
  const fin = finishedAt === null ? "NULL" : finishedAt;
  await client.$executeRawUnsafe(
    `insert into _prisma_migrations (id, migration_name, finished_at, applied_steps_count) values ('${id}', '${name}', ${fin}, 1)`,
  );
}

/** A real SQLite database whose applied-migration set is exactly `applied`. */
async function realDbWithApplied(applied: string[]): Promise<{ client: PrismaClient; file: string }> {
  const file = path.join(tmpDir(), "drift.db");
  const client = new PrismaClient({ datasources: { db: { url: `file:${file.replace(/\\/g, "/")}` } } });
  await client.$executeRawUnsafe(
    "create table _prisma_migrations (id text primary key, migration_name text, finished_at datetime, rolled_back_at datetime, logs text, applied_steps_count integer)",
  );
  let n = 0;
  for (const name of applied) {
    await insertApplied(client, `mig_${++n}`, name, "datetime('now')");
  }
  return { client, file };
}

/** A migration directory tree containing exactly `names`. */
function migrationsDirWith(names: string[]): string {
  const dir = tmpDir();
  for (const n of names) {
    fs.mkdirSync(path.join(dir, n), { recursive: true });
    fs.writeFileSync(path.join(dir, n, "migration.sql"), "-- test\n");
  }
  return dir;
}

describe("migration-drift preflight", () => {
  it("reports a database that is behind the migration history", async () => {
    const onDisk = ["001_init", "002_add_users", "003_session_version"];
    const { client } = await realDbWithApplied(["001_init", "002_add_users"]);
    try {
      const r = await checkMigrationDrift(client as any, migrationsDirWith(onDisk));
      expect(r.ok).toBe(false);
      expect(r.missing).toEqual(["003_session_version"]);
      expect(r.unknown).toEqual([]);
      expect(r.appliedCount).toBe(2);
      expect(r.onDiskCount).toBe(3);
    } finally {
      await client.$disconnect();
    }
  });

  it("is clean when every migration on disk has been applied", async () => {
    const onDisk = ["001_init", "002_add_users", "003_session_version"];
    const { client } = await realDbWithApplied(onDisk);
    try {
      const r = await checkMigrationDrift(client as any, migrationsDirWith(onDisk));
      expect(r.ok).toBe(true);
      expect(r.missing).toEqual([]);
    } finally {
      await client.$disconnect();
    }
  });

  it("treats an unfinished migration as not applied", async () => {
    // A row with finished_at NULL means the migration never completed, so the
    // column it adds is absent. Counting it as applied is exactly how a
    // half-migrated database slips through a naive count comparison.
    const file = path.join(tmpDir(), "unfinished.db");
    const client = new PrismaClient({ datasources: { db: { url: `file:${file.replace(/\\/g, "/")}` } } });
    try {
      await client.$executeRawUnsafe(
        "create table _prisma_migrations (id text primary key, migration_name text, finished_at datetime, rolled_back_at datetime, logs text, applied_steps_count integer)",
      );
      await client.$executeRawUnsafe(
        "insert into _prisma_migrations (id, migration_name, finished_at, applied_steps_count) values ('a','001_init', datetime('now'), 1)",
      );
      await client.$executeRawUnsafe(
        "insert into _prisma_migrations (id, migration_name, finished_at, applied_steps_count) values ('b','002_half', NULL, 0)",
      );
      const r = await checkMigrationDrift(client as any, migrationsDirWith(["001_init", "002_half"]));
      expect(r.ok).toBe(false);
      expect(r.missing).toEqual(["002_half"]);
    } finally {
      await client.$disconnect();
    }
  });

  it("reports an applied migration that no longer exists on disk", async () => {
    // A deleted or renamed migration directory is drift too, and it means the
    // history is not reproducible from the repository.
    const { client } = await realDbWithApplied(["001_init", "002_removed"]);
    try {
      const r = await checkMigrationDrift(client as any, migrationsDirWith(["001_init"]));
      expect(r.unknown).toEqual(["002_removed"]);
    } finally {
      await client.$disconnect();
    }
  });

  it("fails closed when the applied set cannot be read", async () => {
    const broken = {
      $queryRawUnsafe: async () => {
        throw new Error("no such table: _prisma_migrations");
      },
    };
    const r = await checkMigrationDrift(broken as any, migrationsDirWith(["001_init"]));
    expect(r.ok).toBe(false);
    expect(r.error).toMatch(/_prisma_migrations/);
    expect(formatDriftResult(r)).toMatch(/fails closed/i);
  });

  it("ignores a directory with no migration.sql", () => {
    const dir = migrationsDirWith(["001_init"]);
    fs.mkdirSync(path.join(dir, "002_not_a_migration"), { recursive: true });
    expect(listMigrationDirs(dir)).toEqual(["001_init"]);
  });
});

describe("migration-drift output", () => {
  const behind: DriftResult = {
    ok: false,
    missing: ["20260925010000_session_version"],
    unknown: [],
    appliedCount: 18,
    onDiskCount: 19,
  };

  it("names the missing migration and the exact command that fixes it", () => {
    const text = formatDriftResult(behind);
    expect(text).toContain("20260925010000_session_version");
    expect(text).toMatch(/prisma migrate deploy/);
    // The whole point of the gate: the failure an operator would otherwise see
    // is a 401 that looks like bad credentials, so the message has to name it.
    expect(text).toMatch(/401/);
    expect(text).toMatch(/never migrates and never writes/i);
  });

  it("is quiet and reassuring when clean", () => {
    const text = formatDriftResult({ ok: true, missing: [], unknown: [], appliedCount: 19, onDiskCount: 19 });
    expect(text).toMatch(/^Migration drift check OK/);
    expect(text).not.toMatch(/DRIFT:/);
  });

  it("surfaces applied-but-absent history alongside the missing list", () => {
    const text = formatDriftResult({ ...behind, unknown: ["002_gone"] });
    expect(text).toContain("002_gone");
    expect(text).toContain("20260925010000_session_version");
  });
});

describe("migration-drift is wired where it is needed", () => {
  it("the real migrations directory is readable and non-trivial", () => {
    // Guards the premise of every case above: if listMigrationDirs silently
    // returned [] the drift checks would be vacuous.
    const dirs = listMigrationDirs(realMigrationsDir);
    expect(dirs.length).toBeGreaterThan(5);
    expect(dirs).toContain("20260925010000_session_version");
  });
});

describe("the drift gate fails a real process against a real behind-database", () => {
  // The cases above test the comparison. This one proves the GATE: the script is
  // spawned exactly as e2e-test.ps1 invokes it (`npx tsx scripts/check-migration-drift.ts`)
  // and must exit non-zero with an actionable message, which is what makes
  // e2e-test.ps1 abort before booting a server that would otherwise 401.
  //
  // Asserting that e2e-test.ps1 *mentions* the script would be a source-text
  // test, which this campaign has already shipped twice and had pass while the
  // bug was live. Proving the gate's exit code does not have that failure mode.
  it("exits non-zero and names the missing migration", async () => {
    const file = path.join(tmpDir(), "behind.db");
    const seed = new PrismaClient({ datasources: { db: { url: `file:${file.replace(/\\/g, "/")}` } } });
    await seed.$executeRawUnsafe(
      "create table _prisma_migrations (id text primary key, migration_name text, finished_at datetime, rolled_back_at datetime, logs text, applied_steps_count integer)",
    );
    // One migration short of the real history, which is the live failure mode.
    const real = listMigrationDirs(realMigrationsDir);
    let n = 0;
    for (const name of real.slice(0, -1)) {
      await insertApplied(seed, `mig_${++n}`, name, "datetime('now')");
    }
    await seed.$disconnect();
    const withheld = real[real.length - 1];

    const res = runGate(file);

    expect(res.status, `stdout: ${res.stdout}\nstderr: ${res.stderr}`).toBe(1);
    const combined = `${res.stdout}${res.stderr}`;
    expect(combined).toContain("MIGRATION DRIFT");
    expect(combined).toContain(withheld);
    expect(combined).toMatch(/prisma migrate deploy/);
    // It must not have "fixed" anything on the way past.
    expect(combined).toMatch(/never migrates and never writes/i);
  }, 150_000);

  it("exits 0 when the real history is fully applied", async () => {
    const file = path.join(tmpDir(), "current.db");
    const seed = new PrismaClient({ datasources: { db: { url: `file:${file.replace(/\\/g, "/")}` } } });
    await seed.$executeRawUnsafe(
      "create table _prisma_migrations (id text primary key, migration_name text, finished_at datetime, rolled_back_at datetime, logs text, applied_steps_count integer)",
    );
    let n = 0;
    for (const name of listMigrationDirs(realMigrationsDir)) {
      await insertApplied(seed, `mig_${++n}`, name, "datetime('now')");
    }
    await seed.$disconnect();

    const res = runGate(file);

    expect(res.status, `stdout: ${res.stdout}\nstderr: ${res.stderr}`).toBe(0);
    expect(`${res.stdout}${res.stderr}`).toMatch(/Migration drift check OK/);
  }, 150_000);
});
