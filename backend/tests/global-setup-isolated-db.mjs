import { copyFileSync, existsSync, rmSync, statSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { execSync } from "node:child_process";

// Isolated test DB — the vitest suite must never write to the live dev.db.
// (Live E2E 2026-09-09: suite fixtures CVE-2099-* polluted fleet aggregates.)
//
// Strategy: refresh a THROWAWAY COPY of dev.db (-> test.db) at the start of
// every run; vitest's test.env points DATABASE_URL at the copy. Suites keep
// the realistic seeded data they were written against, the live file is never
// opened for writing by a test process, and fixtures vanish with the next
// copy. dotenv (main.ts -> dotenv/config) does NOT override pre-set env vars,
// so this wins over backend/.env in every worker.

const here = path.dirname(fileURLToPath(import.meta.url)); // backend/tests
const backend = path.dirname(here); // backend/
const prismaDir = path.join(backend, "prisma");
const src = path.join(prismaDir, "dev.db");

// The throwaway copy is named by VMR_TEST_DB (default "test.db"). Two vitest
// runs in the same checkout would otherwise rm/copy the SAME file and
// contaminate each other's fixtures and audit hash-chain, so a parallel run
// sets VMR_TEST_DB=test-<lane>.db to get its own isolated database. Prisma
// resolves a relative sqlite URL against backend/prisma/, so the bare filename
// is all that is needed here.
const testDbName = process.env.VMR_TEST_DB || "test.db";
if (path.basename(testDbName) !== testDbName) {
  throw new Error(`VMR_TEST_DB must be a bare filename, got ${JSON.stringify(testDbName)}`);
}
// dst is rm'd and then overwritten with a copy of src below. If a caller ever
// points VMR_TEST_DB at the live snapshot, that becomes
// `rm dev.db; copyFileSync(dev.db, dev.db)` and destroys the only real data in
// the checkout. Refuse anything that is not a distinct throwaway name.
if (path.resolve(prismaDir, testDbName) === path.resolve(src)) {
  throw new Error(
    `VMR_TEST_DB must not be the live snapshot ${JSON.stringify(testDbName)}; it is deleted and overwritten on every run`
  );
}
const dst = path.join(prismaDir, testDbName);
const testDbUrl = `file:./${testDbName}`;

// Apply the pending migrations to the throwaway copy only. A failure here is
// fatal on purpose: a test.db that is silently behind the schema would fail
// later, far from the cause, and would look like a bug in the code under test.
function migrateThrowawayCopy() {
  execSync("npx prisma migrate deploy --schema=prisma/schema.sqlite.prisma", {
    cwd: backend,
    env: { ...process.env, DATABASE_URL: testDbUrl },
    stdio: "pipe",
  });
}

export default function setupIsolatedTestDb() {
  // Remove previous run's copy + any stale SQLite sidecars before copying.
  for (const suffix of ["", "-wal", "-shm", "-journal"]) {
    try { rmSync(dst + suffix, { force: true }); } catch {}
  }

  if (existsSync(src)) {
    copyFileSync(src, dst);
    // If the live server runs WAL mode, carry the sidecars so the copy is
    // consistent; SQLite recovers/replays them on first open of test.db.
    for (const suffix of ["-wal", "-shm"]) {
      const f = src + suffix;
      if (existsSync(f)) { try { copyFileSync(f, dst + suffix); } catch {} }
    }
    // Bring the THROWAWAY copy up to the current schema before any test opens
    // it. dev.db is a local snapshot that can predate the newest migrations (it
    // did for the command-security tables), and a stale copy makes schema-
    // current code untestable for everyone except whoever happened to migrate
    // their local dev.db. `migrate deploy` only ever APPLIES pending
    // migrations - it never drops or rewrites - and it runs against the copy,
    // so dev.db is still only ever read.
    migrateThrowawayCopy();
    const mb = Math.max(1, Math.round(statSync(dst).size / 1024 / 1024));
    console.log(`[isolated-db] test.db ready — ${mb} MB copy of dev.db (live DB untouched)`);
    return;
  }

  // Fresh checkout / CI: no dev.db to copy — build an empty schema-correct
  // test DB instead. (Tests that require data self-seed; DB-less suites run
  // against the in-memory fallback exactly as before.)
  console.log("[isolated-db] dev.db not found — creating fresh schema-only test.db via prisma db push");
  execSync("npx prisma db push --skip-generate --schema=prisma/schema.sqlite.prisma", {
    cwd: backend,
    env: { ...process.env, DATABASE_URL: testDbUrl },
    stdio: "inherit",
  });
}
