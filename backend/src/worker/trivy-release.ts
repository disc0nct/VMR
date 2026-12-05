/**
 * Trivy upstream release watcher.
 *
 * Polls the aquasecurity/trivy GitHub releases API (daily by default) and
 * compares the latest tag with the version mirrored in agent/dist/trivy/
 * (trivy-meta.json, written by scripts/sync-trivy.ps1). When upstream is
 * newer:
 *   - platformSetting `trivy_update_available` = {latest, staged, seenAt}
 *   - audit event `trivy.update_available`
 *   - integration webhook dispatch `trivy.update_available` (existing
 *     webhook fleet — same pipeline as remediation events)
 *
 * Works for air-gapped ops too: if GitHub is unreachable the check is
 * silently skipped until the next tick. A CI alternative lives at
 * scripts/check-trivy-release.ts (exit 1 when upstream is newer).
 *
 * ---------------------------------------------------------------------------
 * P2 Task 23 — this worker DOWNLOADS AND EXECUTES A BINARY, so every child
 * process is treated as untrusted input and every published artifact is
 * treated as a security boundary.
 *
 * What it used to do (all of it wrong, all of it shipped):
 *   1. Every `execFile` callback DISCARDED its `err` argument and resolved
 *      unconditionally. A trivy child that exited nonzero, was OOM-killed or
 *      blew its 900s timeout was indistinguishable from a clean exit.
 *   2. Because the exit was ignored, the code fell through to
 *      `fs.existsSync(<localCache>/db/trivy.db)`. A previous successful run
 *      leaves that file behind, so the existence of the OLD db satisfied the
 *      "fresh download" check. The worker then archived the old db and
 *      recorded `trivy.db_synced` — a success signal for a download that
 *      never happened.
 *   3. `tar -czf` pointed at the PUBLISHED path
 *      (`agent/dist/trivy/trivy-db.tar.gz`). tar truncates its output file
 *      the instant it opens it, so a tar child killed mid-write left a
 *      half-written archive in the mirror, destroyed the previous complete
 *      one, and the success audit was written anyway. Agents download that
 *      archive by sha and scan against a corrupt vulnerability DB.
 *   4. The engine mirror extracted archives straight into the live mirror
 *      and wrote `trivy-meta.json` unconditionally, so a failed DB child or a
 *      truncated tar still advanced the staged version — after which
 *      `updateAvailable` is false forever and nothing ever retries.
 *   5. A download had no size bound at all, and a down dependency cost a full
 *      attempt (three ~50MB fetches plus a 900s child) on every tick, forever.
 *
 * What it does now:
 *   - `runChecked` is the ONE way a child is run. A nonzero exit, a
 *     terminating signal, a spawn error and our own timeout are all
 *     failures, and each carries its own `childCode` so an operator can see
 *     "exit 1" versus "killed" versus "no such file".
 *   - Every artifact is built in a same-volume staging directory, verified
 *     (non-empty, and gzip archives are re-read by the archiver itself), and
 *     only then moved into place with a single rename. A failure at any stage
 *     leaves the previously published bytes exactly as they were.
 *   - A failure emits `trivy.engine_auto_update_failed` with the child code and
 *     stage, plus a negative cache that survives a restart, so a dependency
 *     that is down costs one attempt per backoff window instead of one full
 *     attempt per tick.
 */
import fs from 'node:fs';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { prisma } from '../lib/prisma.js';
import { trivyDir } from '../lib/agent-mirror.js';
import { registerWorker, scheduleWorkerTick } from './worker-registry.js';
import {
  TRIVY_MAX_ASSET_BYTES,
  TRIVY_MAX_MANIFEST_BYTES,
  TRIVY_MAX_BUNDLE_BYTES,
  childFail,
  fail,
} from '../lib/trivy/contracts.js';
import type {
  TrivyAuditEvent,
  TrivyCheckOptions,
  TrivyCheckResult,
  TrivyDbSyncResult,
  TrivyFailure,
  TrivyInstallProgress,
  TrivyInstallStart,
  TrivyInstallStatus,
  TrivyMirrorClaim,
  TrivyMirrorDbResult,
  TrivyMirrorOp,
  TrivyMirrorRefusal,
  TrivyMirrorResult,
  TrivyMirrorWrite,
  TrivySyncEnv,
  TrivySyncStateStore,
} from '../lib/trivy/contracts.js';
import { runChecked } from '../lib/trivy/child-process.js';
import type { TrivyExecFile } from '../lib/trivy/child-process.js';
import {
  trivyNoteFailure,
  trivyNoteSuccess,
  trivyShouldAttempt,
} from '../lib/trivy/backoff.js';
import type { TrivyBackoff } from '../lib/trivy/backoff.js';
import { reportProgress } from '../lib/trivy/progress.js';
import { compareSemver, isPlausibleVersion } from '../lib/trivy/version.js';
import { stagedVersion } from '../lib/trivy/metadata.js';
import {
  artifactSize,
  extractTarball,
  extractZip,
  makeStagingDir,
  publish,
  removeStagingDir,
  writeMetaAtomically,
} from '../lib/trivy/archive.js';
import { downloadAsset, fetchPinned, readBoundedText } from '../lib/trivy/fetch.js';
import { parseChecksumManifest } from '../lib/trivy/checksum.js';
import {
  TRIVY_SIGNATURE_STATES,
  resolveSignatureTrust,
  signatureStatePermitsInstall,
  summarizeSignatureRun,
  trivySignatureGateEnabled,
} from '../lib/trivy/signature.js';
import type { TrivySignatureObservation, TrivySignatureState } from '../lib/trivy/signature.js';
import { verifyReleaseAssetSignature } from '../lib/trivy/signature-fetch.js';

// Compatibility surface: existing callers keep importing the worker path.
export { TRIVY_MAX_ASSET_BYTES, TRIVY_MAX_MANIFEST_BYTES, TRIVY_MAX_BUNDLE_BYTES };
export type {
  TrivyAuditEvent,
  TrivyCheckOptions,
  TrivyCheckResult,
  TrivyDbSyncResult,
  TrivyFailure,
  TrivyInstallProgress,
  TrivyInstallStart,
  TrivyInstallStatus,
  TrivyMirrorClaim,
  TrivyMirrorDbResult,
  TrivyMirrorOp,
  TrivyMirrorRefusal,
  TrivyMirrorResult,
  TrivyMirrorWrite,
  TrivySyncEnv,
  TrivySyncStateStore,
};
export { runChecked };
export { CHILD_MAX_BUFFER } from '../lib/trivy/child-process.js';
export type { ChildOutcome, TrivyExecError, TrivyExecFile, TrivyExecOptions } from '../lib/trivy/child-process.js';
export { trivyNoteFailure, trivyNoteSuccess, trivyShouldAttempt };
export { BACKOFF_BASE_MS, BACKOFF_MAX_MS } from '../lib/trivy/backoff.js';
export type { TrivyBackoff } from '../lib/trivy/backoff.js';
export { compareSemver, stagedVersion };
export { trivyMirrorWritesCollide } from '../lib/trivy/archive.js';
export { extractTarball, extractZip };
export { readBoundedText, TRIVY_ASSET_HOSTS } from '../lib/trivy/fetch.js';
export { parseChecksumManifest } from '../lib/trivy/checksum.js';
export {
  MIN_SIGNATURE_IDENTITY_LENGTH,
  TRIVY_SIGNATURE_STATES,
  certificateIdentityUris,
  decideSignature,
  dssePreAuthEncoding,
  resolveSignatureTrust,
  signatureStatePermitsInstall,
} from '../lib/trivy/signature.js';
export type {
  TrivySignatureObservation,
  TrivySignatureRun,
  TrivySignatureState,
  TrivySignatureTrust,
  TrivySignatureVerdict,
} from '../lib/trivy/signature.js';
export { verifyReleaseAssetSignature } from '../lib/trivy/signature-fetch.js';

const GITHUB_LATEST = 'https://api.github.com/repos/aquasecurity/trivy/releases/latest';
const SETTING_KEY = 'trivy_update_available';
const SETTING_ENGINE_AUTO = 'trivy_auto_update_engine';
const SETTING_DB_AUTO = 'trivy_auto_update_db';
const SETTING_BACKOFF = 'trivy_sync_backoff';
/** `trivy image --download-db-only` — the child's own budget. */
const TRIVY_DB_TIMEOUT_MS = 900 * 1000;
/** Archive creation, and the archive re-read that proves it is complete. */
const ARCHIVE_TIMEOUT_MS = 600 * 1000;
/** The release *check* is cheap and bounded, so it is never negatively cached. */
const RELEASE_CHECK_TIMEOUT_MS = 15 * 1000;

/** Auto-update engine toggle: default ON (agents should track upstream). */
export async function isEngineAutoUpdateEnabled(): Promise<boolean> {
  try {
    const s = await prisma.platformSetting.findUnique({ where: { key: SETTING_ENGINE_AUTO } });
    return s ? s.value !== 'false' : true;
  } catch { return true; }
}

/** Auto-update DB toggle: default ON (fresh vuln defs are the whole point). */
export async function isDbAutoUpdateEnabled(): Promise<boolean> {
  try {
    const s = await prisma.platformSetting.findUnique({ where: { key: SETTING_DB_AUTO } });
    return s ? s.value !== 'false' : true;
  } catch { return true; }
}

// The trivy mirror directory is owned by lib/agent-mirror.ts. It used to be
// derived HERE by a 13-line filesystem probe (four candidate paths, first one
// containing trivy-meta.json wins) that modules/settings/routes.ts carried a
// second verbatim copy of, while modules/agent/routes.ts used a third answer.
// A probe is a silent second derivation: which candidate held a file decided
// where the worker DOWNLOADS and RE-PUBLISHES, so a differently-started server
// could update one directory and serve another. One derivation, joined off the
// one root, resolved per call (a module constant would freeze the test seam).




/** Backoff state that survives a process restart (best effort). */
export function platformStateStore(): TrivySyncStateStore {
  return {
    async load() {
      const row = await prisma.platformSetting.findUnique({ where: { key: SETTING_BACKOFF } });
      const parsed = row ? JSON.parse(String(row.value)) : null;
      return { db: parsed?.db, engine: parsed?.engine };
    },
    async save(state) {
      await prisma.platformSetting.upsert({
        where: { key: SETTING_BACKOFF },
        update: { value: JSON.stringify(state) },
        create: { key: SETTING_BACKOFF, value: JSON.stringify(state) },
      });
    },
  };
}

const memoryState = { db: { negativeUntil: 0, failures: 0 } as TrivyBackoff, engine: { negativeUntil: 0, failures: 0 } as TrivyBackoff };
let durableStateLoaded = false;

async function ensureDurableStateLoaded(store: TrivySyncStateStore): Promise<void> {
  if (durableStateLoaded) return;
  durableStateLoaded = true;
  try {
    const loaded = await store.load();
    for (const k of ['db', 'engine'] as const) {
      const v = loaded[k];
      if (v && typeof v.negativeUntil === 'number' && v.negativeUntil > memoryState[k].negativeUntil) memoryState[k] = { ...v };
    }
  } catch { /* DB down: stay at the in-process default and try again next boot */ }
}

async function persistState(store: TrivySyncStateStore): Promise<void> {
  try { await store.save({ db: memoryState.db, engine: memoryState.engine }); } catch { /* best effort */ }
}

/** Drop the single-flight guards, the negative caches and the ownership claim. Test-only. */
export function __resetTrivySyncState(): void {
  memoryState.db = { negativeUntil: 0, failures: 0 };
  memoryState.engine = { negativeUntil: 0, failures: 0 };
  durableStateLoaded = false;
  dbInFlight = null;
  mirrorInFlight = null;
  // A claim left behind by a test would make the NEXT test's operation decline
  // for a reason that has nothing to do with what it is testing.
  activeClaim = null;
  activeObserver = null;
  refusals.length = 0;
  attemptSeq = 0;
  // The signature tally and log, for the same reason the refusal log is cleared:
  // a count left behind by an earlier test is a count this test cannot explain.
  signatureLog.length = 0;
  for (const s of TRIVY_SIGNATURE_STATES) signatureTally.set(s, 0);
  // The watcher's arm-once latch, so a suite can start the watcher per test.
  // `shuttingDown` is deliberately NOT cleared: production has no way to clear
  // it, and a reset that could would make the drain guarantee untestable.
  started = false;
}

// ---------------------------------------------------------------------------
// Injected environment (defaults are the production wiring)
// ---------------------------------------------------------------------------




function resolveEnv(env?: TrivySyncEnv) {
  const now = env?.now ?? (() => Date.now());
  const store = env?.store ?? platformStateStore();
  const backoff = env?.backoff ?? memoryState;
  return {
    // env.dir is the explicit per-call override and still wins: a test drives
    // the worker at a temp mirror, the default is the one derived mirror dir.
    dir: env?.dir ?? trivyDir(),
    cacheDir: env?.cacheDir ?? path.join(process.env.LOCALAPPDATA || path.join(process.env.USERPROFILE || '.', 'AppData', 'Local'), 'trivy'),
    exec: env?.exec ?? (execFile as unknown as TrivyExecFile),
    fetch: env?.fetch ?? fetch,
    audit: env?.audit ?? defaultAudit,
    // The reporter is resolved ONCE and carried on `e`, so every helper below
    // reports without threading the raw env (and its optional callback) through
    // its own signature.
    report: (p: TrivyInstallProgress) => reportProgress(env, p),
    now,
    store,
    backoff,
    maxAssetBytes: env?.maxAssetBytes ?? TRIVY_MAX_ASSET_BYTES,
    maxManifestBytes: env?.maxManifestBytes ?? TRIVY_MAX_MANIFEST_BYTES,
    maxBundleBytes: env?.maxBundleBytes ?? TRIVY_MAX_BUNDLE_BYTES,
    signatureTrust: env?.signatureTrust ?? resolveSignatureTrust(),
  };
}

/** The real audit sink, resolved lazily to keep the import out of module load. */
async function defaultAudit(e: TrivyAuditEvent): Promise<unknown> {
  try {
    const { appendAudit } = await import('../modules/audit/routes.js');
    return await appendAudit({ action: e.action, targetType: e.targetType, targetId: e.targetId, afterJson: e.afterJson });
  } catch { /* an audit outage must not turn a failed sync into a crash */ }
}

// ---------------------------------------------------------------------------
// Mirror ownership — ONE owner at a time (WK-023)
// ---------------------------------------------------------------------------

/**
 * WHY THIS EXISTS, MEASURED RATHER THAN ASSUMED.
 *
 * Two functions in this file write `trivy-db.tar.gz`, and they reach it by two
 * DIFFERENT paths:
 *
 *   syncTrivyDbIfStale() -> runDbSync()     -> refreshDbSeed() -> the seed
 *   syncTrivyMirror()    -> runMirrorSync() -> refreshDbSeed() -> the seed
 *
 * The engine sync does not merely update the engine: `runMirrorSync` calls
 * `refreshDbSeed` at the end of a successful run, so it writes the SAME
 * `<dir>/.staging-db/` staging root and renames into the SAME
 * `<dir>/trivy-db.tar.gz`. The two single-flight guards that used to exist —
 * `dbInFlight` and `mirrorInFlight` — are per-ENTRYPOINT, so they do not
 * exclude each other, and the tick fires both fire-and-forget on the same tick:
 *
 *   void checkTrivyRelease().catch(...)    // may reach syncTrivyMirror
 *   void syncTrivyDbIfStale().catch(...)   // reaches syncTrivyDbIfStale
 *
 * `makeStagingDir` opens with `fs.rmSync(stage, { recursive: true, force: true })`
 * and then `mkdirSync`. So the second run DELETES the first run's staging tree
 * while the first run's archive child is still writing into it, and the first
 * run's `finally` then deletes the second run's. On NTFS the second `rmSync`
 * fails outright (EPERM, an open handle) and the whole attempt is lost; on
 * POSIX it succeeds and the loser can rename the winner's half-written file
 * into the published path. A scan then runs against that archive.
 *
 * WHY THE LOCK IS COARSE (one owner for the whole mirror, not per-file). It is
 * tempting to allow an engine sync and a db sync to run at once because the
 * engine's ARTIFACT writes are disjoint from the seed's. They are — and that is
 * measured, not assumed, by `trivyMirrorWritesCollide` in `lib/trivy/archive.ts`. The reason a
 * per-path comparison is still unsound is `makeStagingDir`: it does not write
 * one file into the staging root, it REMOVES THE WHOLE ROOT first, so "the
 * paths we both write are different" is not sufficient for "we cannot destroy
 * each other". Excluding coarsely is the honest version of that admission.
 *
 * WHAT THIS DOES NOT COVER. The claim is per PROCESS. The evidence block for
 * `WK-023` also mentions a second backend replica, and a cross-process lock
 * would be needed for that. No deployment this repository ships runs two
 * backends over one `agent/dist` (`docker-compose.yml` declares a single
 * `backend` service and does not mount the mirror at all; `run-windows.ps1`
 * starts one). The claim is therefore stated as what it is — a single-process
 * ownership protocol — rather than being described as a distributed lock.
 */

/** The two operations that write the mirror. */

let activeClaim: TrivyMirrorClaim | null = null;
/**
 * Counts every acquisition ATTEMPT, successful or refused, so a claim id and a
 * refusal id are the same kind of thing: a number an operator can quote from a
 * log line. A refused attempt consumes a number and never becomes a claim.
 */
let attemptSeq = 0;
let activeObserver: ((w: TrivyMirrorWrite) => void) | null = null;
/** Bounded, newest last. A decline that is not recorded is indistinguishable
 *  from an operation that never ran. */
const refusals: TrivyMirrorRefusal[] = [];
const REFUSAL_LOG_MAX = 32;

function acquireMirrorClaim(op: TrivyMirrorOp, now: number, observer?: (w: TrivyMirrorWrite) => void): TrivyMirrorClaim | null {
  attemptSeq += 1;
  if (activeClaim) return null;
  activeClaim = { op, id: attemptSeq, startedAt: now };
  activeObserver = observer ?? null;
  return activeClaim;
}

/** Idempotent, and only ever releases the caller's OWN claim. */
function releaseMirrorClaim(claim: TrivyMirrorClaim): void {
  if (activeClaim !== claim) return;
  activeClaim = null;
  activeObserver = null;
}

/** True only for the claim that currently owns the mirror, matched by identity. */
function holdsMirror(claim: TrivyMirrorClaim | undefined | null): boolean {
  return !!claim && activeClaim === claim;
}

function recordWrite(kind: TrivyMirrorWrite['kind'], p: string): void {
  if (!activeObserver || !activeClaim) return;
  // `path.resolve`, not `realpathSync`: the latter throws on a path that does not
  // exist yet, and every side of the comparison below is joined off the SAME
  // `e.dir`, so the prefix is byte-identical and there is nothing to expand.
  activeObserver({ op: activeClaim.op, kind, path: path.resolve(p) });
}

function noteRefusal(op: TrivyMirrorOp, at: number, holder: TrivyMirrorClaim): TrivyMirrorRefusal {
  const r: TrivyMirrorRefusal = { op, id: attemptSeq, at, holderOp: holder.op, holderId: holder.id, holderSince: holder.startedAt };
  refusals.push(r);
  while (refusals.length > REFUSAL_LOG_MAX) refusals.shift();
  return r;
}

/**
 * The reader that makes a decline OBSERVABLE.
 *
 * `holder` is who owns the mirror right now, so a caller can tell "someone else
 * is working on it" from "nothing is running". `refusals` is the log of
 * operations that were DECLINED, which is the distinction that matters: an
 * operation that was refused and one that was never attempted produce the same
 * filesystem, and only the second fact is recoverable afterwards.
 */
export function trivyMirrorOwnership(): { holder: TrivyMirrorClaim | null; refusals: TrivyMirrorRefusal[] } {
  return { holder: activeClaim ? { ...activeClaim } : null, refusals: refusals.map((r) => ({ ...r })) };
}

/** How a refusal reads to an operator, naming WHO holds it and since when. */
function refusalText(r: TrivyMirrorRefusal): string {
  return `trivy mirror is owned by ${r.holderOp}#${r.holderId} (since ${new Date(r.holderSince).toISOString()}) — ${r.op} declined rather than write over it`;
}



// ---------------------------------------------------------------------------
// Release check
// ---------------------------------------------------------------------------


/** One check. Network errors resolve with error set (never throw). */
export async function checkTrivyRelease(opts: TrivyCheckOptions = {}): Promise<TrivyCheckResult> {
  const mayInstall = opts.install !== false;
  const staged = stagedVersion();
  try {
    // lastChecked stamp (shown on Settings page regardless of outcome)
    try {
      await prisma.platformSetting.upsert({
        where: { key: 'trivy_last_checked' },
        update: { value: new Date().toISOString() },
        create: { key: 'trivy_last_checked', value: new Date().toISOString() },
      });
    } catch {}
    const res = await fetch(GITHUB_LATEST, {
      headers: { 'User-Agent': 'VMR-trivy-watcher/0.1', Accept: 'application/vnd.github+json' },
      signal: AbortSignal.timeout(RELEASE_CHECK_TIMEOUT_MS),
    });
    if (!res.ok) return { latest: null, staged, updateAvailable: false, error: `GitHub API HTTP ${res.status}` };
    const j: any = await res.json();
    const latest = String(j?.tag_name || '').replace(/^v/, '') || null;
    if (!latest) return { latest: null, staged, updateAvailable: false, error: 'no tag_name in release payload' };
    const updateAvailable = staged ? compareSemver(latest, staged) > 0 : false;
    if (updateAvailable) {
      const payload = { latest, staged, seenAt: new Date().toISOString() };
      try {
        const existing = await prisma.platformSetting.findUnique({ where: { key: SETTING_KEY } });
        const prev: any = existing ? JSON.parse(String(existing.value)) : null;
        if (prev?.latest !== latest) {
          await prisma.platformSetting.upsert({
            where: { key: SETTING_KEY },
            update: { value: JSON.stringify(payload) },
            create: { key: SETTING_KEY, value: JSON.stringify(payload) },
          });
          try {
            const { appendAudit } = await import('../modules/audit/routes.js');
            await appendAudit({ action: 'trivy.update_available', targetType: 'platform', targetId: 'trivy', afterJson: payload });
          } catch {}
          try {
            const { dispatch } = await import('../modules/integration/dispatcher.js');
            await dispatch('trivy.update_available', payload);
          } catch {}
        }
      } catch { /* DB down: skip persistence, next tick retries */ }
      // Granular auto-update: if the engine toggle is ON, upgrade the staged
      // mirror to the new version (agents pick it up on next provisioning /
      // via their own update flow). Failures land in the audit chain.
      //
      // GATED ON `mayInstall`. A caller that only asked whether an update exists
      // must not have one installed as a side effect: the console's "Check for
      // Updates" button and its "Download & Install" button are the two halves of
      // that decision, and before this the first one silently did the second one's
      // work while reporting only that a check had run.
      if (mayInstall && await isEngineAutoUpdateEnabled()) {
        try {
          const r = await syncTrivyMirror(latest);
          try {
            const { appendAudit } = await import('../modules/audit/routes.js');
            // A DECLINE is a third outcome, not a failure. Recording it as
            // `engine_auto_update_failed` would put a scheduling decision in
            // the audit chain wearing the costume of a dependency outage, and
            // it is the one outcome the operator most needs to distinguish.
            if (r.skipped) {
              await appendAudit({ action: 'trivy.engine_update_declined', targetType: 'platform', targetId: 'trivy', afterJson: { version: latest, reason: r.skipped, holder: r.holder } });
            } else {
              // The provenance state rides on BOTH audit rows. A refusal that
              // only ever reached a log line is invisible in the one place an
              // operator's console looks a week later, and a success that says
              // nothing about whether a signature was checked reads exactly like
              // one that was.
              await appendAudit(r.ok
                ? { action: 'trivy.engine_auto_updated', targetType: 'platform', targetId: 'trivy', afterJson: { version: latest, db: r.db, signature: r.signature?.outcome, signatureGate: r.signature?.gate } }
                : { action: 'trivy.engine_auto_update_failed', targetType: 'platform', targetId: 'trivy', afterJson: { version: latest, error: r.error, childCode: r.childCode, stage: r.stage, signature: r.signature?.outcome, signatureGate: r.signature?.gate } });
            }
          } catch {}
        } catch {}
      }
    }
    if (!updateAvailable) {
      // RETRACT. This row used to be write-only, which made it a latch rather
      // than a fact: it recorded that an update had once been pending and stayed
      // that way after the operator synced, so the console showed "update
      // available" for a version already staged. Measured 2026-10-04: the row
      // still read {"latest":"0.75.0","staged":"0.74.0"} two days after the
      // mirror reached 0.75.0.
      //
      // Deleting rather than writing a `false` marker: an absent row and a
      // present-but-false row are two spellings of one fact, and only one of
      // them has to stay correct. The read side no longer trusts this row to
      // decide the badge - it recomputes from the live mirror - so this is about
      // the stored state not misleading the next reader, not about the UI.
      try {
        const existing = await prisma.platformSetting.findUnique({ where: { key: SETTING_KEY } });
        if (existing) {
          await prisma.platformSetting.delete({ where: { key: SETTING_KEY } });
          try {
            const { appendAudit } = await import('../modules/audit/routes.js');
            await appendAudit({ action: 'trivy.update_resolved', targetType: 'platform', targetId: 'trivy', afterJson: { latest, staged, seenAt: new Date().toISOString() } });
          } catch {}
        }
      } catch { /* DB down: next tick retries; the read side is unaffected */ }
    }
    return { latest, staged, updateAvailable, mayInstall };
  } catch (e: any) {
    return { latest: null, staged, updateAvailable: false, error: String(e?.message || e).slice(0, 120) };
  }
}

// ---------------------------------------------------------------------------
// DB seed sync
// ---------------------------------------------------------------------------


let dbInFlight: Promise<TrivyDbSyncResult> | null = null;

/**
 * DB auto-sync: re-seed the mirrored trivy-db.tar.gz when older than maxAgeMs.
 *
 * Two guards, and they are not the same guard:
 *
 *   - `dbInFlight` collapses two callers of THIS entrypoint onto one run, so a
 *     tick and the operator's button cost one attempt and both receive the same
 *     real result. Nothing is declined, so nothing needs reporting.
 *   - the ownership claim excludes a DIFFERENT operation. `syncTrivyMirror`
 *     calls this same `refreshDbSeed` at the end of a successful engine run, so
 *     a db sync starting while an engine sync owns the mirror would build a
 *     second `.staging-db` over the first one's live child — and
 *     `makeStagingDir` opens by removing that whole root. See the ownership
 *     block above for the measurement.
 *
 * The second case DECLINES and says so, in three independent places: the
 * returned `skipped`/`declinedBy` (which the Settings page and the CLI render),
 * a `trivy.sync_declined` audit row, and `trivyMirrorOwnership().refusals`. A
 * decline arms NO backoff — it is a scheduling decision, not a dependency
 * outage, and backoff on it could hold the seed stale for hours because of it.
 */
export async function syncTrivyDbIfStale(maxAgeMs: number = 24 * 3600 * 1000, env?: TrivySyncEnv): Promise<TrivyDbSyncResult> {
  // Single-flight. The watcher tick and the operator's "check for updates"
  // button both land here, and two concurrent runs would tar to the same
  // published path concurrently — which is the torn-archive bug all over again.
  if (dbInFlight) return dbInFlight;
  const now = env?.now ?? (() => Date.now());
  // Synchronous, before any await: two callers racing on one tick cannot both
  // pass this point.
  const claim = acquireMirrorClaim('db-seed', now(), env?.onMirrorWrite);
  if (!claim) {
    const r = noteRefusal('db-seed', now(), activeClaim!);
    try { await (env?.audit ?? defaultAudit)({ action: 'trivy.sync_declined', targetType: 'platform', targetId: 'trivy', afterJson: { op: r.op, attempt: r.id, holderOp: r.holderOp, holderId: r.holderId, holderSince: r.holderSince, at: new Date(r.at).toISOString() } }); } catch { /* a decline must not throw */ }
    return { ok: false, skipped: refusalText(r), declinedBy: { op: r.holderOp, id: r.holderId, since: r.holderSince } };
  }
  dbInFlight = runDbSync(maxAgeMs, env, claim).finally(() => {
    releaseMirrorClaim(claim);
    dbInFlight = null;
  });
  return dbInFlight;
}

async function runDbSync(maxAgeMs: number, env: TrivySyncEnv | undefined, claim: TrivyMirrorClaim): Promise<TrivyDbSyncResult> {
  if (!holdsMirror(claim)) {
    return { ok: false, error: 'refusing to sync the trivy db seed without holding the mirror', stage: 'ownership' };
  }
  const e = resolveEnv(env);
  const state = e.backoff.db;
  if (!env?.backoff) await ensureDurableStateLoaded(e.store);
  if (!(await isDbAutoUpdateEnabled())) return { ok: false, skipped: 'trivy_auto_update_db=false' };
  if (!trivyShouldAttempt(state, e.now())) {
    // The dependency is known-down and the window has not elapsed. Return the
    // reason rather than a bare "skipped" — the Settings page renders this
    // string verbatim, so the operator learns WHY nothing happened.
    return { ok: false, skipped: `sync backoff until ${new Date(state.negativeUntil).toISOString()} (last attempt: ${state.lastError || 'failed'})`, retryAfter: state.negativeUntil };
  }
  try {
    const published = path.join(e.dir, 'trivy-db.tar.gz');
    const seedFresh = (() => {
      // `maxAgeMs <= 0` is a REQUEST for a refresh, not a zero-width window. The
      // predicate below has to admit a negative age (see FUTURE_MTIME_TOLERANCE_MS),
      // so with `maxAgeMs` at 0 a file that was written a fraction of a
      // millisecond before the clock was read reports a negative age and came
      // back "fresh (0h old)": a caller that asked for a refresh was told there
      // was nothing to do, no child ran, and the result carried neither `stage`
      // nor `childCode` - so a failed child became invisible and the test that
      // asserts it went red for a reason the machine's load decided rather than
      // the code. Refusing to call a seed fresh unless a positive window was
      // actually asked for removes the race by making the request mean what it
      // says, and it can only ever cause a refresh that did not happen before,
      // never suppress one.
      if (!(maxAgeMs > 0)) return false;
      const size = artifactSize(published);
      if (size === null || size === 0) return false;
      try {
        const age = e.now() - fs.statSync(published).mtimeMs;
        // A file timestamped ahead of the clock is not automatically stale: FS
        // timestamp granularity alone puts a just-written file a fraction of a
        // millisecond ahead. But a timestamp far in the future means a clock
        // step, a restored backup or a copied file, and treating THAT as
        // "current" is how the worker sleeps on a vulnerability database of
        // unknown age while reporting itself healthy.
        return age < maxAgeMs && age > -FUTURE_MTIME_TOLERANCE_MS;
      } catch { return false; }
    })();
    if (seedFresh) {
      trivyNoteSuccess(state);
      return { ok: false, skipped: `db seed fresh (${Math.round(ageHours(published, e.now()))}h old)` };
    }
    const trivyExe = path.join(e.dir, 'trivy-windows-amd64.exe');
    if (artifactSize(trivyExe) === null) {
      // No engine to drive the download. Not a dependency outage, so it must
      // not arm a backoff that would also suppress a later real attempt.
      return fail('engine', 'staged trivy binary missing — cannot refresh db');
    }
    const r = await refreshDbSeed({ ...env, dir: e.dir, cacheDir: e.cacheDir, exec: e.exec, audit: e.audit, now: e.now, maxAssetBytes: e.maxAssetBytes }, claim);
    if (r.ok) {
      // The success audit is emitted here, and ONLY here: every failure path
      // above returns before this line, so a killed, timed-out or truncated
      // child can never produce a `trivy.db_synced` row.
      try {
        await e.audit({ action: 'trivy.db_synced', targetType: 'platform', targetId: 'trivy', afterJson: { seededAt: new Date().toISOString(), bytes: r.publishedBytes } });
      } catch { /* an audit outage must not undo a completed publication */ }
      trivyNoteSuccess(state);
      if (!env?.backoff) await persistState(e.store);
      return { ok: true, publishedBytes: r.publishedBytes };
    }
    trivyNoteFailure(state, e.now(), `${r.stage}: ${r.error}`);
    if (!env?.backoff) await persistState(e.store);
    return { ok: false, error: r.error, childCode: r.childCode, stage: r.stage, retryAfter: state.negativeUntil };
  } catch (err: any) {
    const text = String(err?.message || err).slice(0, 160);
    trivyNoteFailure(state, e.now(), text);
    if (!env?.backoff) await persistState(e.store);
    return { ok: false, error: text, childCode: null, stage: 'unexpected' };
  }
}

function ageHours(p: string, now: number): number {
  try { return (now - fs.statSync(p).mtimeMs) / 3600000; } catch { return 0; }
}

/** How far ahead of the clock a published artifact's mtime may sit and still count. */
const FUTURE_MTIME_TOLERANCE_MS = 60 * 1000;

/**
 * Refresh the mirrored DB seed: run the staged trivy to download the current
 * DB, archive its cache, verify the archive, then publish it in one rename.
 *
 * Every child goes through `runChecked`, and the published path is never opened
 * for writing, so a failure at any step leaves the previous complete archive in
 * place. A trivy child that fails is NOT rescued by the presence of a stale
 * `trivy.db` from an earlier run — that was the old "old cache counts as
 * success" behaviour.
 *
 * This is the SHARED WRITER (WK-023). Both `runDbSync` and `runMirrorSync`
 * reach it, and the engine path reaches it at the END of a successful run, so it
 * is the one function whose two callers can destroy each other's staged bytes.
 * It therefore REFUSES unless the caller is the operation that currently owns
 * the mirror, and the refusal is a value (`stage: 'ownership'`), not a throw: a
 * caller that reaches this function without a claim must be able to learn that
 * it did nothing, because otherwise the "declined" outcome and the "never ran"
 * outcome are the same absence.
 *
 * Exported so that refusal is testable from outside the module. The only
 * legitimate way to obtain a claim is `acquireMirrorClaim`, which is not
 * exported — a caller outside this file therefore cannot construct a valid
 * claim, and the only reachable use of this export is the refusal.
 */
export async function refreshDbSeed(env?: TrivySyncEnv, claim?: TrivyMirrorClaim): Promise<{ ok: true; publishedBytes: number } | TrivyFailure> {
  if (!holdsMirror(claim)) {
    return fail('ownership', 'refusing to publish a trivy db seed without holding the mirror — the current owner is ' + (activeClaim ? `${activeClaim.op}#${activeClaim.id}` : 'none'));
  }
  const e = resolveEnv(env);
  const published = path.join(e.dir, 'trivy-db.tar.gz');
  const trivyExe = path.join(e.dir, 'trivy-windows-amd64.exe');
  const stage = makeStagingDir(e.dir, 'db', recordWrite);
  try {
    const dl = await runChecked(e.exec, trivyExe, ['image', '--download-db-only'], { timeout: TRIVY_DB_TIMEOUT_MS });
    if (!dl.ok) return fail('db-child', `trivy db download failed: ${dl.error}`, dl.childCode);

    const dbSrc = path.join(e.cacheDir, 'db');
    if (artifactSize(path.join(dbSrc, 'trivy.db')) === null) return fail('db-child', 'db download produced no trivy.db', dl.childCode);

    const staged = path.join(stage, 'trivy-db.tar.gz');
    // The archive child CREATES this file inside the mirror tree, so it is a
    // mirror write like any other and is recorded as one. A write log that
    // omitted it would understate the shared surface.
    recordWrite('stage-entry', staged);
    const tarred = await runChecked(e.exec, 'tar', ['-czf', staged, '-C', e.cacheDir, '.'], { timeout: ARCHIVE_TIMEOUT_MS });
    if (!tarred.ok) return fail('archive', `db archive failed: ${tarred.error}`, tarred.childCode);

    const size = artifactSize(staged);
    if (size === null || size === 0) return fail('archive', 'db archive is empty', tarred.childCode);
    // Re-read the archive with the archiver itself. A child killed mid-write
    // leaves a well-formed-looking gzip whose directory is truncated; only tar
    // can say so, and its verdict is a child exit like any other.
    const verified = await runChecked(e.exec, 'tar', ['-tzf', staged], { timeout: ARCHIVE_TIMEOUT_MS, stdio: ['ignore', 'ignore', 'pipe'] });
    if (!verified.ok) return fail('verify', `db archive is not readable: ${verified.error}`, verified.childCode);

    publish(staged, published, recordWrite);
    return { ok: true, publishedBytes: size };
  } catch (err: any) {
    return fail('publish', String(err?.message || err).slice(0, 160));
  } finally {
    removeStagingDir(stage);
  }
}

// ---------------------------------------------------------------------------
// Engine mirror sync
// ---------------------------------------------------------------------------


let installStatus: TrivyInstallStatus = {
  state: 'idle',
  version: null,
  progress: null,
  result: null,
  startedAt: null,
  finishedAt: null,
};

/** The current install status. A snapshot, so a caller cannot mutate the worker's. */
export function getTrivyInstallStatus(): TrivyInstallStatus {
  return { ...installStatus, progress: installStatus.progress ? { ...installStatus.progress } : null };
}



/**
 * Start an EXPLICIT install of `version`, from the console's "Download & Install"
 * button.
 *
 * Deliberately not a thin wrapper over `syncTrivyMirror`, because three things
 * have to be true before a download of half a gigabyte starts:
 *
 *   1. the version is syntactically a version - it is interpolated into a
 *      download URL, so this is a boundary, not a nicety;
 *   2. it is genuinely NEWER than what is staged - otherwise the button can be
 *      used to reinstall, or worse to DOWNGRADE, the engine on a fleet; and
 *   3. no other sync is running - `syncTrivyMirror` returns the in-flight
 *      promise and IGNORES the env it was handed, so attaching a reporter to a
 *      sync somebody else started would leave this caller's progress bar at 0%
 *      forever. That is reported as `busy` rather than pretended away.
 *
 * Returns as soon as the run has STARTED. The result arrives through
 * `getTrivyInstallStatus()`; awaiting the download inside an HTTP request is
 * what a progress bar exists to avoid.
 */
export async function installTrivyEngine(version: unknown): Promise<TrivyInstallStart> {
  if (!isPlausibleVersion(version)) {
    return { started: false, reason: 'invalid-version', message: `"${String(version)}" is not a trivy version (expected digits and dots, e.g. 0.75.0)` };
  }
  const target = version.trim();
  const staged = stagedVersion();
  if (staged && compareSemver(target, staged) <= 0) {
    return {
      started: false,
      reason: 'not-newer',
      message: staged === target
        ? `trivy ${target} is already the staged engine`
        : `refusing to install trivy ${target}: the mirror has ${staged}, which is not older`,
      version: staged,
    };
  }
  if (mirrorInFlight) {
    return {
      started: false,
      reason: 'busy',
      message: 'another trivy mirror sync is already running; wait for it to finish and try again',
    };
  }

  installStatus = {
    state: 'running',
    version: target,
    progress: { phase: 'starting', message: `Starting install of trivy ${target}`, version: target, percent: 0 },
    result: null,
    startedAt: new Date().toISOString(),
    finishedAt: null,
  };

  void syncTrivyMirror(target, {
    onProgress: (p) => {
      // Guard against a late event from a run we already finished reporting.
      if (installStatus.state !== 'running') return;
      installStatus = { ...installStatus, progress: p };
    },
  }).then((r) => {
    installStatus = {
      ...installStatus,
      state: r.skipped ? 'declined' : r.ok ? 'done' : 'failed',
      result: r,
      finishedAt: new Date().toISOString(),
      progress: {
        phase: r.skipped ? 'declined' : r.ok ? 'done' : 'failed',
        message: r.skipped
          ? `Install declined: ${r.skipped}`
          : r.ok ? `Installed trivy ${target}` : `Install failed: ${r.error ?? 'unknown error'}`,
        version: target,
        percent: r.ok ? 100 : null,
      },
    };
  }).catch((e: any) => {
    // syncTrivyMirror resolves rather than throws, so this is a belt-and-braces
    // path; without it a throw here would leave the bar spinning forever.
    installStatus = {
      ...installStatus,
      state: 'failed',
      finishedAt: new Date().toISOString(),
      progress: { phase: 'failed', message: `Install failed: ${String(e?.message || e).slice(0, 160)}`, version: target, percent: null },
    };
  });

  return { started: true, version: target };
}

/** True while a mirror sync holds the module. */
export function trivyMirrorBusy(): boolean {
  return mirrorInFlight !== null;
}

/**
 * Resolves when no mirror sync is in flight, following a chain of them.
 *
 * `syncTrivyMirror` returns the in-flight promise and IGNORES the env it was
 * handed when one is already running - which is correct for production (one
 * mirror, one writer) and a trap for a test: a suite that starts a real sync and
 * then calls it again gets the FIRST run's promise back, so a reporter passed by
 * the second caller never fires and every progress assertion fails for a reason
 * that has nothing to do with progress. This is the seam that lets a caller - a
 * test, or a shutdown path - wait for the writer to actually be free.
 */
export function whenTrivyMirrorIdle(): Promise<void> {
  if (!mirrorInFlight) return Promise.resolve();
  return mirrorInFlight.then(() => undefined, () => undefined).then(() => whenTrivyMirrorIdle());
}



interface MirrorTarget {
  asset: string;
  out: string;
  isExe: boolean;
  /** Member name inside the upstream archive. */
  member: string;
}

let mirrorInFlight: Promise<TrivyMirrorResult> | null = null;

/**
 * Sync the local mirror to a specific upstream version (engine auto-update):
 * downloads the platform binaries, verifies each archive, publishes them, and
 * only then writes trivy-meta.json.
 *
 * A single-flight guard, a negative cache, a byte cap on every download and a
 * staged publication per artifact. Returns `{ok:false, childCode, stage}` on
 * any child failure and leaves the mirror as it was.
 *
 * And the ownership claim (WK-023). `runMirrorSync` ends by calling
 * `refreshDbSeed` — the same function `syncTrivyDbIfStale` calls — so the two
 * operations are not adjacent, they are the SAME WRITER, and a claim held by
 * either of them must be respected by both. `dbInFlight`/`mirrorInFlight` never
 * could: each guards its own entrypoint and they never see each other. A
 * refused engine sync DECLINES (and is audited as
 * `trivy.engine_update_declined`, not as a failure) so that the mirror simply
 * stays on the previous version until the next tick, which is the correct
 * outcome — a stale engine is recoverable and a torn seed is not.
 */
export async function syncTrivyMirror(version: string, env?: TrivySyncEnv): Promise<TrivyMirrorResult> {
  if (mirrorInFlight) return mirrorInFlight;
  const now = env?.now ?? (() => Date.now());
  const claim = acquireMirrorClaim('engine', now(), env?.onMirrorWrite);
  if (!claim) {
    const r = noteRefusal('engine', now(), activeClaim!);
    try { await (env?.audit ?? defaultAudit)({ action: 'trivy.sync_declined', targetType: 'platform', targetId: 'trivy', afterJson: { op: r.op, attempt: r.id, holderOp: r.holderOp, holderId: r.holderId, holderSince: r.holderSince, at: new Date(r.at).toISOString() } }); } catch { /* a decline must not throw */ }
    return { ok: false, skipped: refusalText(r), declinedBy: { op: r.holderOp, id: r.holderId, since: r.holderSince }, holder: { op: r.holderOp, id: r.holderId, startedAt: r.holderSince }, stage: 'busy' };
  }
  mirrorInFlight = runMirrorSync(version, env, claim).finally(() => {
    releaseMirrorClaim(claim);
    mirrorInFlight = null;
  });
  return mirrorInFlight;
}

async function runMirrorSync(version: string, env: TrivySyncEnv | undefined, claim: TrivyMirrorClaim): Promise<TrivyMirrorResult> {
  if (!holdsMirror(claim)) {
    return { ok: false, error: 'refusing to sync the trivy engine mirror without holding it', childCode: null, stage: 'ownership' };
  }
  const e = resolveEnv(env);
  const state = e.backoff.engine;
  if (!env?.backoff) await ensureDurableStateLoaded(e.store);
  if (!trivyShouldAttempt(state, e.now())) {
    const msg = `sync backoff until ${new Date(state.negativeUntil).toISOString()} (last attempt: ${state.lastError || 'failed'})`;
    return { ok: false, error: msg, childCode: null, stage: 'backoff' };
  }
  const targets: MirrorTarget[] = [
    { asset: `trivy_${version}_Windows-64bit.zip`, out: 'trivy-windows-amd64.exe', isExe: true, member: 'trivy.exe' },
    { asset: `trivy_${version}_Linux-64bit.tar.gz`, out: 'trivy-linux-amd64', isExe: false, member: 'trivy' },
    { asset: `trivy_${version}_Linux-ARM64.tar.gz`, out: 'trivy-linux-arm64', isExe: false, member: 'trivy' },
  ];
  const base = `https://github.com/aquasecurity/trivy/releases/download/v${version}`;
  const stage = makeStagingDir(e.dir, 'engine', recordWrite);
  /**
   * This run's provenance decisions, in order. Carried on BOTH the success and
   * the failure return, because a refusal that is only observable in a module
   * counter is a refusal the caller cannot act on: `checkTrivyRelease` turns a
   * failed sync into an audit row, and that row has to say WHICH signature state
   * produced it.
   */
  const signatureAssets: TrivySignatureObservation[] = [];
  const signatureRun = () => summarizeSignatureRun(signatureAssets, e.signatureTrust.enabled);
  try {
    fs.mkdirSync(e.dir, { recursive: true });

    // ------------------------------------------------------------------
    // WK-025, and the limit of what this can be, stated before the code
    // rather than in a comment at the bottom of it.
    //
    // The release publishes its own digest manifest. Verifying each asset
    // against it closes the half of the row that is about the BYTES: a
    // truncated download, a corrupted mirror, a CDN that served the wrong
    // object, and a man-in-the-middle who altered one response and not the
    // other, all become a refusal instead of a published binary this worker
    // then EXECUTES.
    //
    // It is NOT signature verification, and it never claimed to be. The
    // manifest and the assets come from the SAME origin, so an upstream that is
    // compromised — or a GitHub account that is phished — controls both halves
    // and this check is satisfied by the attacker's own digest. Wave 6 added
    // the provenance half as a SEPARATE, OPT-IN check further down this loop
    // (`decideSignature`), and it changed no line of the code above it: the
    // digest manifest is still the unconditional, shipped check, and a
    // deployment that never set `VMR_TRIVY_VERIFY_SIGNATURES=1` still behaves
    // exactly as it did. What follows is the honest partial, and a REFUSAL is
    // its success: an asset with no manifest entry, or a digest that does not
    // match, is never extracted and never published.
    // ------------------------------------------------------------------
    const manifestName = `trivy_${version}_checksums.txt`;
    e.report({ phase: 'manifest', message: `Fetching the release checksum manifest`, version, percent: null });
    const manifestRes = await fetchPinned(e, `${base}/${manifestName}`, manifestName);
    if (!manifestRes.ok) return await noteFailure({ ...manifestRes, version });
    if (!manifestRes.res.ok || !manifestRes.res.body) {
      return await noteFailure({ ...fail('verify', `${manifestName}: HTTP ${manifestRes.res.status} — refusing to install an asset this server cannot verify`), version });
    }
    const read = await readBoundedText(manifestRes.res, manifestName, e.maxManifestBytes);
    if (!read.ok) return await noteFailure({ ...read, version });
    const digests = parseChecksumManifest(read.text);
    if (digests.size === 0) {
      return await noteFailure({ ...fail('verify', `${manifestName}: no sha256 entries parsed — refusing to install unverifiable assets`), version });
    }
    // Upstream trivy renamed the release asset `trivy_<v>_Windows-64bit.zip`
    // to `trivy_<v>_windows-64bit.zip` in newer checksum manifests (measured
    // live, 0.76.2, 2026-11-24): GitHub's download URL serves either case, so
    // the bytes arrived and the EXACT-name digest lookup then refused a
    // verified asset and every newer engine install failed. A manifest binds
    // BYTES to a name; the name's case is not part of that binding. Look up
    // case-insensitively, and keep refusing when there is genuinely no entry.
    const digestByName = new Map<string, string>();
    for (const [name, digest] of digests) digestByName.set(name.toLowerCase(), digest);

    const staged: Array<{ staged: string; out: string }> = [];
    for (const t of targets) {
      const assetTmp = path.join(stage, `${t.out}${t.isExe ? '.zip' : '.tar.gz'}`);
      const dl = await downloadAsset(e, `${base}/${t.asset}`, assetTmp, t.asset);
      if (!dl.ok) return await noteFailure({ ...dl, version });
      e.report({ phase: 'verify', message: `Verifying ${t.out}`, version, asset: t.asset, receivedBytes: null, totalBytes: null, percent: null });

      // The comparison. A MISSING entry is a refusal, not a pass: "we did not
      // look it up" and "it matched" are the two answers a naive
      // `if (expected && actual !== expected)` collapses into one, and that
      // collapse is the absence this check exists to remove.
      const expected = digestByName.get(t.asset.toLowerCase());
      if (!expected) {
        try { fs.rmSync(assetTmp, { force: true }); } catch {}
        return await noteFailure({ ...fail('verify', `${t.asset}: no sha256 in ${manifestName} — refusing to extract an asset this server cannot verify`), version });
      }
      if (dl.sha256.toLowerCase() !== expected) {
        try { fs.rmSync(assetTmp, { force: true }); } catch {}
        return await noteFailure({ ...fail('verify', `${t.asset}: sha256 ${dl.sha256} does not match the release manifest (${expected}) — refusing to extract`), version });
      }

      // ------------------------------------------------------------------
      // WK-025, wave 6: PROVENANCE, behind an opt-in gate.
      //
      // Everything above proves the BYTES arrived intact. It cannot prove WHERE
      // THEY CAME FROM, because the manifest and the assets share an origin. So
      // the release also publishes `<asset>.sigstore.json`, and when the operator
      // has set `VMR_TRIVY_VERIFY_SIGNATURES=1` this checks the signing
      // certificate against a root THEY pinned, the certificate's identity
      // against a string THEY pinned, the DSSE signature, and the statement's
      // subject digest against `dl.sha256` — the digest of the bytes already on
      // disk, so nothing is re-read.
      //
      // It runs AFTER the manifest comparison on purpose: the manifest is the
      // unconditional, shipped check, and a signature gate that could skip it
      // would make the default deployment depend on an operator decision.
      //
      // `signatureStatePermitsInstall` is the ONLY thing standing between a
      // refusal and an extraction. It permits exactly two states, and `disabled`
      // is one of them: with the gate off this is today's shipped behaviour,
      // byte for byte, with no bundle requested. Every other state — including
      // `no-root`, `no-bundle` and `bundle-unparseable` — refuses. There is no
      // path from "we could not verify" to "install it anyway".
      // ------------------------------------------------------------------
      const verdict = await verifyReleaseAssetSignature(e, e.signatureTrust, base, t.asset, dl.sha256, assetTmp);
      const observation: TrivySignatureObservation = { asset: t.asset, state: verdict.state, detail: verdict.detail, identity: verdict.identity };
      recordSignatureOutcome(observation);
      signatureAssets.push(observation);
      if (!signatureStatePermitsInstall(verdict.state)) {
        // The refusal is named, counted, logged AND carried on the result. Four
        // surfaces is not redundancy for its own sake: the counter answers "how
        // often", the log answers "what happened at 03:00", the result answers
        // "why did this sync not install", and the audit row answers "what did
        // the operator's console say a week later".
        console.warn(`[worker:trivy-release] ${t.asset}: signature ${verdict.state} — ${verdict.detail}`);
        try { fs.rmSync(assetTmp, { force: true }); } catch {}
        return await noteFailure({ ...fail('verify', `${t.asset}: signature ${verdict.state} — ${verdict.detail}`), version });
      }

      const extractDir = path.join(stage, `x-${t.out}`);
      e.report({ phase: 'extract', message: `Unpacking ${t.out}`, version, asset: t.asset, percent: null });
      fs.mkdirSync(extractDir, { recursive: true });
      const ex = t.isExe
        ? await extractZip(e.exec, assetTmp, extractDir)
        : await extractTarball(e.exec, assetTmp, extractDir);
      if (!ex.ok) return await noteFailure({ ...childFail('extract', `${t.asset}: unpack failed`, ex), version });

      // The upstream member name is `trivy.exe` / `trivy`, never the mirror's
      // name. The old code expanded the zip straight into the mirror and then
      // went on to run `trivy-windows-amd64.exe` — which was still the PREVIOUS
      // binary, so a "successful" engine update ran and published the old
      // engine while meta.json claimed the new version.
      const member = path.join(extractDir, t.member);
      if (artifactSize(member) === null) return await noteFailure({ ...fail('extract', `${t.asset}: archive did not contain ${t.member}`), version });
      const ready = path.join(stage, `ready-${t.out}`);
      fs.renameSync(member, ready);
      staged.push({ staged: ready, out: t.out });
    }

    // Everything is downloaded, extracted and verified. Publish.
    for (const s of staged) publish(s.staged, path.join(e.dir, s.out), recordWrite);
    writeMetaAtomically(stage, path.join(e.dir, 'trivy-meta.json'), { version, syncedAt: new Date().toISOString() }, recordWrite);

    // The DB seed rides along, but its verdict is its own. A failure here must
    // not be laundered into "engine synced, all good", and must not replace a
    // good published archive with a broken one.
    const trivyExe = path.join(e.dir, 'trivy-windows-amd64.exe');
    let db: TrivyMirrorDbResult = { ok: false, error: 'staged trivy binary missing — db seed not refreshed', stage: 'engine' };
    if (artifactSize(trivyExe) !== null) {
      e.report({ phase: 'db', message: 'Refreshing the vulnerability DB seed', version, percent: null });
      const r = await refreshDbSeed({ ...env, dir: e.dir, cacheDir: e.cacheDir, exec: e.exec, audit: e.audit, now: e.now, maxAssetBytes: e.maxAssetBytes }, claim);
      db = r.ok ? { ok: true } : { ok: false, error: r.error, childCode: r.childCode, stage: r.stage };
    }
    trivyNoteSuccess(state);
    if (!env?.backoff) await persistState(e.store);
    e.report({ phase: 'done', message: `Installed trivy ${version}`, version, percent: 100 });
    return { ok: true, version, db, signature: signatureRun() };
  } catch (err: any) {
    const text = String(err?.message || err).slice(0, 160);
    return await noteFailure({ ok: false, error: text, childCode: null, stage: 'unexpected', version });
  } finally {
    removeStagingDir(stage);
  }

  /**
   * Arm the backoff for EVERY failure, whichever way it left.
   *
   * Returning early from a `catch` block would skip the backoff and put the
   * worker straight back to paying a full attempt (three downloads, a
   * 900s child) on the very next tick — the shape this whole guard exists to
   * remove. Every failure return above therefore goes through here instead.
   */
  async function noteFailure(result: TrivyMirrorResult): Promise<TrivyMirrorResult> {
    trivyNoteFailure(state, e.now(), `${result.stage}: ${result.error}`);
    if (!env?.backoff) await persistState(e.store);
    // A declined sync is NOT a failed one, and the console says so differently:
    // "another operation owns the mirror" is a scheduling answer, not an outage.
    e.report({
      phase: result.skipped ? 'declined' : 'failed',
      message: result.skipped ? `Install declined: ${result.skipped}` : `Install failed: ${result.error ?? 'unknown error'}`,
      version: result.version ?? null,
      percent: null,
    });
    // Every failure leaves with the provenance decision attached, including the
    // ones that happened before any asset was downloaded. A caller reading a
    // failed result can then always answer "was a signature checked?" — and
    // `not-reached` is the honest answer when the run died earlier.
    return { ...result, signature: result.signature ?? signatureRun() };
  }
}



/**
 * The counters, seeded with EVERY state at zero.
 *
 * Seeded, not sparse, on purpose: a tally that only grows when something happens
 * answers "how many refusals" correctly and answers "was the gate ever on, and
 * did anything refuse" wrongly — a `disabled` that never happened and a
 * `disabled` that is not tracked are the same absence. The worker's whole
 * lesson here is that an absence must be reportable.
 */
const signatureTally = new Map<TrivySignatureState, number>(TRIVY_SIGNATURE_STATES.map((s) => [s, 0]));

/** Bounded, newest last, like the mirror-ownership refusal log. */
const signatureLog: TrivySignatureObservation[] = [];
const SIGNATURE_LOG_MAX = 32;

/** The reader an operator (or a test) uses to tell a skip from a pass. */
export function trivySignatureCounts(): { counts: Record<string, number>; log: TrivySignatureObservation[]; gateEnabled: boolean } {
  const counts: Record<string, number> = {};
  for (const state of TRIVY_SIGNATURE_STATES) counts[state] = signatureTally.get(state) ?? 0;
  return { counts, log: signatureLog.map((o) => ({ ...o })), gateEnabled: trivySignatureGateEnabled() };
}

function recordSignatureOutcome(observation: TrivySignatureObservation): void {
  signatureTally.set(observation.state, (signatureTally.get(observation.state) ?? 0) + 1);
  signatureLog.push(observation);
  while (signatureLog.length > SIGNATURE_LOG_MAX) signatureLog.shift();
}



// ---------------------------------------------------------------------------
// Watcher
// ---------------------------------------------------------------------------

let started = false;

/**
 * P2 Task 24. Latched by the registry's stop hook; never cleared. The DB sync
 * spawns a child with a 900s budget, so a watcher that keeps re-arming during
 * the drain window can start a fresh 900s child that `process.exit(0)` then
 * kills — and `runChecked` classifies a killed child as a failure, which the
 * next boot's backoff then treats as a real outage.
 */
let shuttingDown = false;
/** Test-only reader; production has no way to clear the latch. */
export function trivyReleaseShuttingDown(): boolean { return shuttingDown; }

/** Start the daily watcher (idempotent; skipped under vitest). */
export function startTrivyReleaseWatcher(intervalMs: number = 12 * 3600 * 1000): void {
  if (started) return;
  started = true;
  const tick = () => {
    if (shuttingDown) return;
    // The check is cheap and bounded (15s), so it is never negatively cached:
    // it is the thing an operator's "check for updates" button exists to do.
    void checkTrivyRelease().catch(() => {});
    // The DB sync is the expensive one (a child with a 900s budget). Its own
    // backoff collapses repeated attempts against a down dependency.
    //
    // Both are still fired unawaited, deliberately: a tick must not hold a
    // 900s child open, and serialising them would make every tick pay the
    // engine's whole download. The OWNERSHIP CLAIM is what makes that safe —
    // the two of them share `refreshDbSeed`, so whichever starts second is
    // declined instead of racing. The result is therefore no longer discarded:
    // a decline is reported here as well as in the audit chain, so it is still
    // visible on a host whose audit chain has degraded to 503.
    void syncTrivyDbIfStale()
      .then((r) => { if (r.skipped) console.warn(`[worker:trivy-release] ${r.skipped}`); })
      .catch(() => {});
  };
  // P2 Task 24: armed through the worker registry. The handles used to be
  // created here and unref'd, and nothing anywhere could clear them.
  registerWorker({
    name: 'trivy-release',
    stop: () => { shuttingDown = true; },
    timers: scheduleWorkerTick('trivy-release', tick, {
      firstDelayMs: 60_000,
      intervalMs: Math.max(3600_000, intervalMs),
      unref: true,
    }),
  });
}
