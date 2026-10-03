import { rmSync } from 'node:fs';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { provisionIsolatedTestDb, sweepRunClones, unsealRunDatabase, runDatabaseSealState, PRISMA_DIR } from './provision-isolated-db.mjs';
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
 * The run database's bytes, as this run left them.
 *
 * WHAT THIS MEASURES, and why a hash rather than a tripwire. The per-file clone is a
 * byte copy of the run database, so the run database is the PARENT of every clone, and
 * the per-file setup file seals it read-only for the duration of the run. A seal makes
 * a write impossible, so "nothing wrote to the parent" ought to need no check — and it
 * would be a property with no OBSERVABLE, which is the absence class this repository
 * keeps shipping. So the parent's bytes are hashed the moment provisioning finishes and
 * hashed again after every worker has exited, and a difference fails the run by name.
 * That difference is the only thing a deliberate override can produce, and the run
 * teardown is the only place in a run where "after every worker" is a fact.
 */
let runDatabaseAfterProvision = null;

/** sha256 of a file, or a marker saying why there is not one. Never throws. */
function fileFingerprint(file) {
  try {
    return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
  } catch (e) {
    return `unreadable: ${e?.code || e}`;
  }
}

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

  // The PARENT's fingerprint, taken before any worker exists. See the note on
  // `runDatabaseAfterProvision`: this is the only run-scoped reading of "the run
  // database was not written to", and it is what a deliberate override has to beat.
  runDatabaseAfterProvision = { path: result.databasePath, sha256: fileFingerprint(result.databasePath) };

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
    runDatabaseName: result.databaseName,
    runDatabasePath: result.databasePath,
    runDatabaseSha256: runDatabaseAfterProvision.sha256,
  });
}

/**
 * What the run teardown does, as a plain function so a test can drive it.
 *
 * FOUR jobs, and the ORDER is the argument:
 *
 *   1. REAP the MSU mirrors this run abandoned. By teardown the vitest workers
 *      that staged mirrors inside themselves (provisioning.integration.test.ts
 *      provisions five times) have exited, so their mirrors are PROVABLY dead
 *      and this is the cheapest moment to reclaim tens of MB a run. The reaper
 *      still asks each mirror's owner pid and never guesses - a concurrent
 *      lane's mirror is retained, because that lane's pid is alive.
 *   2. RECLAIM this run's per-file clones. Same reason, and it is here rather than
 *      in the worker for a reason that was MEASURED rather than argued: 17 orphan
 *      clones totalling 7,999,488 bytes survived a 342-file run, with 17 warnings
 *      for 17 orphans, so the in-worker `afterAll` and its `process.on('exit')`
 *      backstop recovered NONE of them. The holder was measured with a positive
 *      control - a connected PrismaClient that is never disconnected answers EPERM
 *      in 0.16 ms, and the same file is removable in 0.47 ms the instant that
 *      client disconnects - so the handle is not late, it is open, and no retry
 *      length can win against it. `src/lib/prisma.ts` is a module-level singleton
 *      whose cleanup disconnects only that one, so the holder is a client a FILE
 *      created for itself. By the time this function runs, every worker of this run
 *      has exited: the one moment a handle provably cannot still be held.
 *   3. UNSEAL the run database, so the throwaway is left the way a reader expects.
 *   4. VERIFY agent/dist is unchanged and the run database was not written to. These
 *      are the two that can fail the run.
 *
 * The order is the point. The guards throw; if they ran first, a drift would skip
 * both reaps, and a cleanup that gets skipped on the runs that need it is not a
 * cleanup. Equally, a reap must not be able to swallow a guard's verdict -
 * agent/dist is operator-owned, and a reaper is never what decides whether a run
 * passes.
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
 *   runDatabaseName?: string|null,
 *   runDatabasePath?: string|null,
 *   runDatabaseSha256?: string|null,
 *   sweepDir?: string,
 * }} [opts]
 * @returns {import('./msu-mirror-reaper.mjs').ReapResult & { clones?: object }} the
 *   results, so a caller can see what was reclaimed rather than take a log line on
 *   trust. NOTE they do not survive a guard throwing, which is why the reaps' effects
 *   are asserted on the FILESYSTEM and not on this return value.
 *
 * `sweepDir` exists so a test can drive THIS function against a disposable directory.
 * Without it, the only way to exercise the call site is a real full suite — and a
 * guard that can only be exercised that way is a guard nobody notices is dead, which is
 * exactly how `verifyAgentDistUnchanged` came to be exported and tested directly. It
 * defaults to the provisioner's own PRISMA_DIR, so the production path names exactly
 * one directory and there is no second derivation to keep in agreement.
 */
export function teardownIsolatedRun({
  agentDistBefore = null,
  agentDistRoot = repoRoot,
  protect = [],
  root = undefined,
  runDatabaseName = null,
  runDatabasePath = null,
  runDatabaseSha256 = null,
  sweepDir = PRISMA_DIR,
} = {}) {
  const reap = reapMsuMirrors({ protect, root });
  if (reap.removed.length || reap.retained.length) console.log(`[isolated-db] ${describeMirrorReap(reap)}`);

  // 2. THIS RUN's clones, by a shape derived from this run's own name. The report is
  //    printed UNCONDITIONALLY, including the zeros: "0 reclaimed" is the load-bearing
  //    claim here, and a sweep that says nothing on a clean run is indistinguishable
  //    from a sweep aimed at the wrong directory.
  const clones = sweepRunClones({ dir: sweepDir, runDatabaseName, log: (m) => console.log(`[isolated-db] ${m}`) });
  if (clones.notApplicable) {
    console.log(`[isolated-db] per-file clones: nothing to sweep (${clones.notApplicable})`);
  } else if (clones.scanError) {
    console.warn(`[isolated-db] the per-file clone sweep DID NOT RUN: ${clones.scanError}`);
  }

  // 3. The two checks that can fail the run, and then the parent goes back to being an
  //    ordinary throwaway. The order is deliberate: unsealing FIRST would destroy the
  //    very evidence `verifyRunDatabaseUnwritten` needs, and unsealing LAST means the
  //    file is left readable by whoever inspects it after a red run.
  verifyRunDatabaseUnwritten(runDatabasePath, runDatabaseSha256);
  if (runDatabasePath) {
    const unsealed = unsealRunDatabase(runDatabasePath);
    if (!unsealed.unsealed) {
      console.warn(`[isolated-db] the run database was left sealed (${unsealed.reason}): ${runDatabasePath} — ${runDatabaseSealState(runDatabasePath).note}`);
    }
  }
  verifyAgentDistUnchanged(agentDistBefore, agentDistRoot);
  return Object.assign(reap, { clones });
}

/**
 * The run database must be byte-identical to what provisioning left.
 *
 * This is the run-level reading of the property the seal establishes. While the
 * parent is sealed a write is impossible, so the honest cases are (a) nothing wrote
 * and this compares equal, and (b) a suite used `withWritableRunDatabase` and this
 * catches it. Case (b) is why the check is a THROW and not a log line: an override
 * that leaves the parent mutated has handed every clone made after it rows it did not
 * write, which is the shared-database defect `WK-038` and `WK-041` record, and a
 * green run that says nothing about it is exactly the failure this closes.
 *
 * Both halves are needed for the claim to mean anything. Without a fingerprint to
 * compare, "unchanged" has no content; without a run that really provisioned, there
 * is no fingerprint and the check is skipped rather than passed.
 */
export function verifyRunDatabaseUnwritten(runDatabasePath, expectedSha256) {
  if (!runDatabasePath || !expectedSha256) return;
  // THE SEAL IS THE MARKER, and this branch is why the check can be honest about what
  // it did not do.
  //
  // A repo-root run loads no `setupFiles`, so it never seals, and its run database IS
  // its working database — written to legitimately by every suite. Failing such a run
  // for "the parent was written to" would be failing it for doing its job. A backend
  // run seals on its first file and never lifts the seal on the happy path, so the
  // seal is exactly the thing that separates "this run clones per file, so the parent
  // must be untouched" from "this run has no clones, so there is nothing to check" —
  // and it is read off the FILE rather than off a flag, so the two vitest configs
  // cannot disagree about which kind of run they are.
  //
  // THE COST OF USING IT AS THE MARKER, stated rather than hidden: if a suite unsealed
  // the parent and never re-sealed it during the LAST file of a run, the per-file
  // tripwire has no later file left to fire for and this branch reports a SKIP instead
  // of a failure. The only sanctioned way to unseal is `withWritableRunDatabase`, which
  // re-seals in a `finally` and whose only failure mode is a crash mid-override — and
  // a crash fails the run anyway. The warning says all of this, because a skip nobody
  // reads is the same as a pass.
  const seal = runDatabaseSealState(runDatabasePath);
  if (!seal.sealed) {
    console.warn(
      `[isolated-db] the run database ${path.basename(runDatabasePath)} is NOT sealed (${seal.note}), so the ` +
        'parent-write check is SKIPPED, not passed. A repo-root run loads no setupFiles and uses this file as its ' +
        'working database, which is legitimate. If this was a backend run then the seal was lost, and the per-file ' +
        'tripwire should have named the file that lost it.',
    );
    return;
  }
  const after = fileFingerprint(runDatabasePath);
  if (after === expectedSha256) {
    console.log(`[isolated-db] run database ${path.basename(runDatabasePath)} unwritten by the suite (${after.slice(0, 12)}…)`);
    return;
  }
  throw new Error(
    `RUN_DATABASE_WRITTEN: ${runDatabasePath} was ${String(expectedSha256).slice(0, 12)}… when this run finished ` +
      `provisioning and ${String(after).slice(0, 12)}… now, after every worker exited. It is the PARENT of every ` +
      'per-file clone, so every clone made after the write inherited it — which is the shared-database defect WK-038 ' +
      'and WK-041 record, reached through a different door. A suite that must write it has to say so with ' +
      'withWritableRunDatabase(..., { reason }); if it did, that reason is in the run log above this line.',
  );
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
