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
const dst = path.join(prismaDir, "test.db");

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
    env: { ...process.env, DATABASE_URL: "file:./test.db" },
    stdio: "inherit",
  });
}
