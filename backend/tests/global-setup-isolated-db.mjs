import { rmSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { provisionIsolatedTestDb } from './provision-isolated-db.mjs';
import { reapMsuMirrors, describeMirrorReap } from './msu-mirror-reaper.mjs';
import { snapshotAgentDist, diffAgentDist, describeSnapshot } from './agent-dist-guard.mjs';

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

// The repo root, for the agent/dist guard below.
const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
let agentDistBefore = null;

/**
 * The shape agent-dist-guard.mjs's snapshotAgentDist() returns. Named here so
 * the teardown's parameter has a real type: without it TypeScript infers the
 * `agentDistBefore = null` default as `null`, and a caller that passes a
 * genuine snapshot is rejected. A test that cannot compile is not a test.
 *
 * @typedef {{root: string, present: boolean, files: Record<string, string>, dirs: string[], bytes: number}} AgentDistSnapshot
 */

export default async function setupIsolatedTestDb() {
  // VMR_PROVISION_MODE=none exists for ONE consumer: a test that must observe the
  // suite's behaviour when there is NO database. `tests/e2e-gate-locked.test.ts`
  // runs `tests/e2e/t01-t10.e2e.test.ts` in a child process with no DATABASE_URL to
  // prove the release-blocking 10/10 gate still FAILS instead of quietly reporting
  // 10/10 against the in-memory fallback.
  //
  // Without this, that child run **re-provisions test.db from the migration
  // history** (globalSetup runs in the child too), so `isDbAvailable()` is true,
  // the gate never trips, and the lock measures nothing. A first draft set only
  // DATABASE_URL='' and got a green child run - the provisioner ignores it.
  //
  // It is deliberately a separate, explicit token rather than a value of `mode`:
  // 'ci' and 'local' both provision, and a test that cannot get a database must
  // be unmistakable in the environment it runs in. VMR_PROVISION_MODE was already
  // READ by provision-isolated-db.mjs:626 and branched on NOWHERE, so this makes
  // an existing dead knob live instead of adding a second one.
  if ((process.env.VMR_PROVISION_MODE || '').toLowerCase() === 'none') {
    delete process.env.DATABASE_URL;
    return;
  }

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
  //
  // This covers only THIS run's own mirror, and only if the runner exits
  // normally. The mirrors that actually accumulated were made elsewhere and
  // outlived it: five per run inside vitest WORKERS (provisioning.integration
  // .test.ts provisions five times) where this handler does not reach, plus
  // whatever a killed run left behind. Those are the reaper's problem, and the
  // reaper runs twice - once before staging (to bound the backlog) and once
  // here, at teardown, when the workers that owned them are provably gone.
  if (result.msuDir) {
    const mirror = result.msuDir;
    process.on('exit', () => { try { rmSync(mirror, { recursive: true, force: true }); } catch { /* temp will do */ } });
  }

  // Snapshot the operator-owned agent/dist BEFORE any worker runs. The suite
  // must not write into it: four test files used to stage fixtures there, which
  // is both a mutation of a tree that cannot be regenerated from a clean checkout
  // and cross-test interference. lib/agent-mirror.ts gives the suite a seam;
  // this is what notices when that seam stops being used.
  agentDistBefore = snapshotAgentDist(repoRoot);

  const devNote = result.liveDevDbHash
    ? `live dev.db untouched (${result.liveDevDbHash.slice(0, 12)}…)`
    : 'no dev.db in this checkout';
  console.log(
    `[isolated-db] ${result.databaseName} provisioned — rows: ${result.requiredRows.join(', ')}; ` +
    `${result.msuHashes.length} MSU fixture(s) hash-verified; ${devNote}; ` +
    `agent/dist ${describeSnapshot(agentDistBefore)}`,
  );

  // Vitest 4 removed the named `teardown` EXPORT from a globalSetup module - it
  // was the 0.x/1.x API. The supported form is to RETURN a teardown function from
  // the default export. This was found the hard way: the named export compiled,
  // type-checked, ran a full suite green, and never executed once, because
  // nothing called it. A guard that cannot run is the vacuous-guard shape this
  // campaign keeps shipping, so the hook is now the documented one AND there is a
  // test that calls the same function directly.
  return () => teardownIsolatedRun({
    agentDistBefore,
    agentDistRoot: repoRoot,
    protect: result.msuDir ? [result.msuDir] : [],
  });
}

/**
 * What the run teardown does, as a plain function so a test can drive it.
 *
 * Two jobs, in this order.
 *
 *   1. REAP the MSU mirrors this run abandoned. By teardown the vitest workers
 *      that staged mirrors inside themselves (provisioning.integration.test.ts
 *      provisions five times) have exited, so their mirrors are PROVABLY dead
 *      and this is the cheapest moment to reclaim tens of MB a run. The reaper
 *      still asks each mirror's owner pid and never guesses - a concurrent
 *      lane's mirror is retained, because that lane's pid is alive.
 *   2. VERIFY agent/dist is unchanged, which is the part that can fail the run.
 *
 * The order is the point. The guard throws; if it ran first, a drift would skip
 * the reap, and a cleanup that gets skipped on the runs that need it is not a
 * cleanup. Equally, the reap must not be able to swallow the guard's verdict -
 * agent/dist is operator-owned, and a mirror reaper is never what decides
 * whether a run passes.
 *
 * `protect` carries the mirror this run is still using, so the teardown can
 * never be the thing that deletes the fixtures the suite reads. It is matched
 * spelling-insensitively (see canonicalPath): `os.tmpdir()` hands back the
 * Windows 8.3 short form on some boxes, and a protect list that missed it would
 * make this function the thing that deletes the live run's own fixtures.
 *
 * @param {{
 *   agentDistBefore?: AgentDistSnapshot|null,
 *   agentDistRoot?: string,
 *   protect?: string[],
 *   root?: string,
 * }} [opts]
 * @returns {import('./msu-mirror-reaper.mjs').ReapResult} the reap result, so a
 *   caller can see what was reclaimed rather than take a log line on trust.
 *   NOTE this value does not survive the guard throwing, which is why the reap's
 *   effect is asserted on the FILESYSTEM and not on this return value.
 */
export function teardownIsolatedRun({ agentDistBefore = null, agentDistRoot = repoRoot, protect = [], root = undefined } = {}) {
  const reap = reapMsuMirrors({ protect, root });
  if (reap.removed.length || reap.retained.length) console.log(`[isolated-db] ${describeMirrorReap(reap)}`);
  verifyAgentDistUnchanged(agentDistBefore, agentDistRoot);
  return reap;
}

/**
 * Compare agent/dist after the run and fail it if a test wrote there.
 *
 * Throwing is the point. A guard that only logs would be a comment, and a
 * comment is what the four original test files had - an in-code note saying the
 * directories "are wired to DIST_DIR with no seam" - which is exactly how the
 * hole survived this long.
 *
 * Exported so agent-dist-guard.test.ts can drive it directly. A hook that is only
 * ever exercised by a real run is a hook nobody notices is dead.
 */
export function verifyAgentDistUnchanged(before, root = repoRoot) {
  if (!before) return;
  const diff = diffAgentDist(before, snapshotAgentDist(root));
  if (diff) throw new Error(diff);
  console.log('[isolated-db] agent/dist unchanged by the suite');
}
