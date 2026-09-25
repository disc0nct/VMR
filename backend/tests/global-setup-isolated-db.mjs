import { rmSync } from 'node:fs';
import { provisionIsolatedTestDb } from './provision-isolated-db.mjs';

// Isolated test DB — the vitest suite must never write to the live dev.db.
// (Live E2E 2026-09-09: suite fixtures CVE-2099-* polluted fleet aggregates.)
//
// This module used to copy prisma/dev.db -> prisma/test.db and, when dev.db was
// absent, fall back to `prisma db push` — schema with zero rows. Both branches
// made the suite depend on a hand-maintained local snapshot: the P0 live E2E run
// failed 4 assertions because dev.db had never been migrated (no
// command-security tables) so every dispatch 503'd, while the unit suite stayed
// green because vitest provisions its own copy. The environment, not the code,
// decided what was testable.
//
// It now delegates to provision-isolated-db.mjs, which from a CLEAN CHECKOUT
// (no dev.db anywhere):
//   - applies the SQLite MIGRATION HISTORY to the throwaway test.db
//     (never `db push`, never a copy of a local snapshot),
//   - seeds + verifies the required rows (tenant/user/policy/finding/audit plus
//     the tracked lifecycle-release snapshot),
//   - stages the hash-checked MSU fixtures into a per-run mirror and publishes
//     the mirror through the VMR_TEST_MSU_ROOT test-only seam,
//   - hashes dev.db before and after and aborts the run if it changed.
//
// VMR_TEST_DB parameterisation and the dev.db refusal guard are unchanged and
// now live in provision-isolated-db.mjs (resolveTestDatabase): two vitest runs
// in one checkout set VMR_TEST_DB=test-<lane>.db, and naming dev.db is refused
// before anything is deleted. backend/vitest.config.js publishes the same
// DATABASE_URL to every worker; dotenv (main.ts -> dotenv/config) does NOT
// override pre-set env vars, so this wins over backend/.env.

export default async function setupIsolatedTestDb() {
  const result = await provisionIsolatedTestDb({
    mode: process.env.CI ? 'ci' : 'local',
    log: (m) => console.log(m),
  });

  // The MSU store seam: src/lib/msu-store.ts honors VMR_TEST_MSU_ROOT only
  // under NODE_ENV=test, so a suite reads and writes its own mirror instead of
  // agent/dist/msu + the shipped msu-catalog.json. Set here (global setup runs
  // before any worker imports src/main.js) and consumed by
  // tests/msu-fetch.integration.test.ts and tests/e2e/t01-t10.e2e.test.ts.
  if (result.msuDir) process.env.VMR_TEST_MSU_ROOT = result.msuDir;

  // The mirror is a per-run copy of ~12 MB of signed MSU bytes; drop it when the
  // runner exits so repeated runs do not fill the temp directory. Best-effort:
  // a failed cleanup must never fail a green run.
  if (result.msuDir) {
    const mirror = result.msuDir;
    process.on('exit', () => { try { rmSync(mirror, { recursive: true, force: true }); } catch { /* temp will do */ } });
  }

  const devNote = result.liveDevDbHash
    ? `live dev.db untouched (${result.liveDevDbHash.slice(0, 12)}…)`
    : 'no dev.db in this checkout';
  console.log(
    `[isolated-db] ${result.databaseName} provisioned — rows: ${result.requiredRows.join(', ')}; ` +
    `${result.msuHashes.length} MSU fixture(s) hash-verified; ${devNote}`,
  );
}
