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
import { pipeline } from 'node:stream/promises';
import { Readable, Transform, Writable } from 'node:stream';
import { execFile } from 'node:child_process';
import { createHash, timingSafeEqual, verify as cryptoVerify, X509Certificate } from 'node:crypto';
import { prisma } from '../lib/prisma.js';
import { compareVersions } from '../lib/version.js';
import { trivyDir } from '../lib/agent-mirror.js';
import { registerWorker, scheduleWorkerTick } from './worker-registry.js';

const GITHUB_LATEST = 'https://api.github.com/repos/aquasecurity/trivy/releases/latest';
const SETTING_KEY = 'trivy_update_available';
const SETTING_ENGINE_AUTO = 'trivy_auto_update_engine';
const SETTING_DB_AUTO = 'trivy_auto_update_db';
const SETTING_BACKOFF = 'trivy_sync_backoff';

/** Bounded egress: a single release asset larger than this is refused outright. */
export const TRIVY_MAX_ASSET_BYTES = 256 * 1024 * 1024;

/**
 * The checksum manifest, bounded like an asset.
 *
 * WAVE 4, and it is the same defect the asset cap was written for, found one
 * level up: the byte cap was applied to the ASSETS and not to the manifest they
 * are verified against, which was read with a bare `await res.text()`. That is
 * an UNBOUNDED read of attacker-influenceable text from a redirect-pinned but
 * still upstream host - the one input in this verification path with no ceiling
 * at all, and the parser then walked it line by line. A release serving a
 * gigabyte "checksums.txt" costs this process its heap before a single digest is
 * ever compared, and the outcome is a worker that dies rather than a worker that
 * refuses.
 *
 * It is the absence class the row is filed under, pointed the other way: the
 * check that exists (verify every asset) is real, and the thing that makes it
 * un-runnable was invisible because nothing reported the manifest's size.
 *
 * The real manifest for the three assets this worker consumes is a few
 * kilobytes; the whole trivy release's is well under 200 KB. A megabyte is
 * generous by two orders of magnitude and still bounds a hostile origin.
 */
export const TRIVY_MAX_MANIFEST_BYTES = 1024 * 1024;
/**
 * The signature bundle, bounded like the manifest and the assets.
 *
 * Three inputs now enter this worker's verification path, and the wave-4 defect
 * was that a bound applied to two of them was missing from the third. A bundle
 * is read through `readBoundedText` with THIS cap, not with the manifest's, so
 * "the cap exists" is a fact about each read rather than about the module.
 * Real bundles are a few kilobytes; a megabyte is two orders of magnitude of
 * headroom and still bounds a hostile origin.
 */
export const TRIVY_MAX_BUNDLE_BYTES = 1024 * 1024;
/** Per-asset wall clock. Also the DNS/TLS budget, since the signal covers all three. */
const ASSET_TIMEOUT_MS = 900 * 1000;
/** `trivy image --download-db-only` — the child's own budget. */
const TRIVY_DB_TIMEOUT_MS = 900 * 1000;
/** Archive creation, and the archive re-read that proves it is complete. */
const ARCHIVE_TIMEOUT_MS = 600 * 1000;
const EXTRACT_TIMEOUT_MS = 120 * 1000;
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

// Exported because it is a FACT other code needs, not an internal detail: the
// install gate refuses a version that is not newer than this, and the console's
// version compare is only meaningful against it.
export function stagedVersion(): string | null {
  try {
    const meta = JSON.parse(fs.readFileSync(path.join(trivyDir(), 'trivy-meta.json'), 'utf8'));
    return String(meta.version || '') || null;
  } catch { return null; }
}

/** Numeric-segment semver compare ("0.74.0" vs "0.75.1"). -1/0/1. */
/** Trivy engine-tag compare. Delegates to the canonical dialect-aware
 *  compareVersions (P3: the old hand-rolled 3-segment loop dropped
 *  prereleases, build metadata and 4th segments). Trivy tags are semver,
 *  so the 'npm' (semver-lite) dialect applies. Export kept for callers. */
export function compareSemver(a: string, b: string): number {
  return compareVersions(a, b, 'npm');
}

// ---------------------------------------------------------------------------
// Child processes
// ---------------------------------------------------------------------------

/**
 * The slice of `child_process.execFile` this worker depends on, narrowed to the
 * callback contract. Exported so a test can hand in a recording double, and so
 * the signature cannot drift away from the real function unnoticed (the default
 * IS `execFile`).
 */
export type TrivyExecFile = (
  file: string,
  args: readonly string[],
  options: TrivyExecOptions,
  callback: (err: TrivyExecError | null, stdout: string, stderr: string) => void,
) => unknown;

export interface TrivyExecOptions {
  timeout?: number;
  maxBuffer?: number;
  /** 'ignore' the child's stdout: used for verification children whose listing can be large. */
  stdio?: Array<'pipe' | 'ignore'>;
  /** Extra environment for the child (merged over the parent's by the caller). */
  env?: Record<string, string>;
}

export interface TrivyExecError extends Error {
  /** Number for an exit status, string for a spawn-level error (e.g. 'ENOENT'). */
  code?: number | string | null;
  signal?: string | null;
  /** True when node killed the child because our own `timeout` elapsed. */
  killed?: boolean;
}

export interface ChildOutcome {
  ok: boolean;
  /** Exit status, spawn error code, or null when the child produced neither. */
  childCode: number | string | null;
  /** Terminating signal, or null. */
  signal: string | null;
  /** True when the child was killed by the timeout we set. */
  timedOut: boolean;
  /** Short human-readable diagnosis. Absent on success. */
  error?: string;
}

/** Generous stdout budget: these children list or stream, they do not chat. */
export const CHILD_MAX_BUFFER = 16 * 1024 * 1024;

/**
 * The single child-process gate.
 *
 * Node's execFile collapses four distinct outcomes into one non-null `err`, so
 * this classifies the shapes measured against the real child_process:
 *
 *   | outcome    | code              | signal   | killed |
 *   |------------|-------------------|----------|--------|
 *   | exit 0     | (err === null)    | -        | -      |
 *   | exit N     | N (number)        | null     | false  |
 *   | timed out  | null              | 'SIGTERM'| true   |
 *   | killed     | null              | 'SIGKILL'| true   |
 *   | no binary  | 'ENOENT' (string) | -        | -      |
 *   | output cap | 'ERR_CHILD_...'   | -        | -      |
 *
 * EVERY row except the first is a failure. `ok` is true only for a clean
 * exit-0, so there is no path by which a killed, timed-out, unfindable or
 * noisy child is mistaken for a completed one.
 */
export function runChecked(
  exec: TrivyExecFile,
  file: string,
  args: readonly string[],
  options: TrivyExecOptions = {},
): Promise<ChildOutcome> {
  return new Promise<ChildOutcome>((resolve) => {
    let settled = false;
    const done = (o: ChildOutcome) => { if (!settled) { settled = true; resolve(o); } };
    try {
      exec(file, args, { timeout: options.timeout, maxBuffer: CHILD_MAX_BUFFER, stdio: options.stdio, env: options.env }, (err) => {
        if (!err) return done({ ok: true, childCode: 0, signal: null, timedOut: false });
        const e = err as TrivyExecError;
        const childCode = e.code === undefined ? null : e.code;
        const signal = e.signal ?? null;
        // `killed` is how node reports "we terminated it at the timeout". A
        // child that killed ITSELF reports a numeric exit code instead, which
        // is why a signal alone is not sufficient and `killed` is checked.
        const timedOut = e.killed === true;
        const what = timedOut
          ? `timed out after ${options.timeout ?? 0}ms`
          : signal
            ? `killed by ${signal}`
            : `exit ${childCode === null ? 'unknown' : childCode}`;
        done({ ok: false, childCode, signal, timedOut, error: `${path.basename(file)}: ${what}` });
      });
    } catch (e: any) {
      // execFile itself threw (bad argument shape, or an unexecutable file on
      // Windows). Still a failure, never a silently-resolved success.
      done({ ok: false, childCode: null, signal: null, timedOut: false, error: `${path.basename(file)}: spawn threw: ${String(e?.message || e).slice(0, 120)}` });
    }
  });
}

// ---------------------------------------------------------------------------
// Retry cost: one failure must not cost a full attempt on every tick
// ---------------------------------------------------------------------------

/**
 * Backoff state for one sync family (`db` or `engine`). Exported as a plain
 * object plus pure operations so the RULE is unit-testable; this rule was
 * previously absent entirely.
 */
export interface TrivyBackoff {
  /** Epoch ms before which no attempt is made. 0 = unknown, try now. */
  negativeUntil: number;
  /** Consecutive failures, so the window can grow instead of being re-armed. */
  failures: number;
  /** Last failure text, surfaced to the operator instead of a bare "skipped". */
  lastError?: string;
}

export const BACKOFF_BASE_MS = 30 * 60 * 1000;
export const BACKOFF_MAX_MS = 6 * 60 * 60 * 1000;

/** True when an attempt should be made at `now`. */
export function trivyShouldAttempt(state: TrivyBackoff, now: number): boolean {
  return !(now < state.negativeUntil);
}

/** Record a failure and push the next attempt out, doubling up to the cap. */
export function trivyNoteFailure(state: TrivyBackoff, now: number, error?: string, baseMs: number = BACKOFF_BASE_MS, maxMs: number = BACKOFF_MAX_MS): number {
  state.failures += 1;
  const window = Math.min(maxMs, baseMs * 2 ** (state.failures - 1));
  state.negativeUntil = now + window;
  if (error) state.lastError = error;
  return window;
}

/** Clear the verdict after a success, so a recovered dependency is used at once. */
export function trivyNoteSuccess(state: TrivyBackoff): void {
  state.negativeUntil = 0;
  state.failures = 0;
  state.lastError = undefined;
}

/**
 * Durable carrier for the two backoff states, so a restart on a host whose
 * egress is down does not re-dial the full download on every boot.
 */
export interface TrivySyncStateStore {
  load(): Promise<{ db?: TrivyBackoff; engine?: TrivyBackoff }>;
  save(state: { db: TrivyBackoff; engine: TrivyBackoff }): Promise<void>;
}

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

export interface TrivyAuditEvent {
  action: string;
  targetType: string;
  targetId: string;
  afterJson?: any;
}

/**
 * Everything the two sync functions touch outside their own logic. Every field
 * is optional and defaults to the real wiring, so production behaviour is
 * unchanged by the existence of the seam — and a test never has to write into
 * agent/dist to drive the worker.
 */
/**
 * One observable step of a mirror install.
 *
 * `phase` is the contract; the byte fields are best-effort enrichment. A consumer
 * that only knows `phase` still renders something true.
 */
export interface TrivyInstallProgress {
  phase: 'starting' | 'manifest' | 'download' | 'verify' | 'extract' | 'publish' | 'db' | 'done' | 'failed' | 'declined';
  /** Human sentence for the console. Never contains a filesystem path. */
  message: string;
  /** The release version being installed, once known. */
  version?: string | null;
  /** Asset currently in flight, e.g. `trivy_0.76.0_Windows-64bit.zip`. */
  asset?: string | null;
  receivedBytes?: number | null;
  /** null when upstream declared no Content-Length: NOT zero. */
  totalBytes?: number | null;
  /** 0-100 across the whole install, or null when it cannot be computed. */
  percent?: number | null;
}

export interface TrivySyncEnv {
  /** Mirror root. Defaults to the resolved agent/dist/trivy. */
  dir?: string;
  /**
   * Progress, for an operator who is watching. Called with monotonic values and
   * never awaited, so a slow or throwing reporter cannot stall or fail a sync.
   *
   * It is a REPORTING seam, not a control one: nothing in this worker branches on
   * whether a reporter is attached, so installing with no observer and installing
   * with one produce the same mirror. `totalBytes` is null whenever upstream sent
   * no Content-Length, and a consumer must treat that as "indeterminate" rather
   * than as zero - a fake 0% is worse than no bar.
   */
  onProgress?: (p: TrivyInstallProgress) => void;
  /** Trivy's own local cache. Defaults to %LOCALAPPDATA%/trivy. */
  cacheDir?: string;
  exec?: TrivyExecFile;
  fetch?: typeof fetch;
  audit?: (e: TrivyAuditEvent) => Promise<unknown>;
  now?: () => number;
  maxAssetBytes?: number;
  /** Ceiling on the checksum manifest. Defaults to `TRIVY_MAX_MANIFEST_BYTES`. */
  maxManifestBytes?: number;
  /** Ceiling on a signature bundle. Defaults to `TRIVY_MAX_BUNDLE_BYTES`. */
  maxBundleBytes?: number;
  /**
   * The operator's trust configuration. Defaults to `resolveSignatureTrust()`,
   * which is the ONE reader of `VMR_TRIVY_VERIFY_SIGNATURES` and its two
   * companions. A test injects a policy here rather than mutating the process
   * environment of every other suite; `resolveSignatureTrust` itself is still
   * driven from a real environment, because the GATE is the operator's contract
   * and a test of a hand-built object would not be a test of the gate.
   */
  signatureTrust?: TrivySignatureTrust;
  /** Owns the backoff pair; supplying it also disables the durable store. */
  backoff?: { db: TrivyBackoff; engine: TrivyBackoff };
  store?: TrivySyncStateStore;
  /**
   * Test seam: EVERY write this worker makes into the mirror, as an absolute
   * path, attributed to the operation that owned the mirror when it happened.
   * Installed by the ownership claim for the duration of the claim, so the log
   * is the two operations' real shared surface rather than a declared one.
   */
  onMirrorWrite?: (w: TrivyMirrorWrite) => void;
}

export interface TrivyFailure {
  ok: false;
  error: string;
  childCode: number | string | null;
  /** Which step failed: 'db-child' | 'archive' | 'verify' | 'publish' | 'download' | 'extract'. */
  stage: string;
}

function fail(stage: string, error: string, childCode: number | string | null = null): TrivyFailure {
  return { ok: false, error, childCode, stage };
}

/** Fold a child's verdict into a stage-tagged failure. */
function childFail(stage: string, prefix: string, outcome: ChildOutcome): TrivyFailure {
  return fail(stage, `${prefix}: ${outcome.error}`, outcome.childCode);
}

/** Minimum gap between two download progress events, in ms. */
const PROGRESS_EMIT_MS = 150;

/**
 * Report progress without ever being able to break the run it is watching.
 *
 * Two failure modes are handled here rather than at 20 call sites: a reporter
 * that throws, and a reporter that is simply absent. Both must be invisible to
 * the sync. Progress is the one thing in this worker that is allowed to fail
 * silently, because the alternative is a download that dies because a progress
 * bar threw.
 */
function reportProgress(env: TrivySyncEnv | undefined, p: TrivyInstallProgress): void {
  const cb = env?.onProgress;
  if (!cb) return;
  try { cb(p); } catch { /* a reporter must never fail the install */ }
}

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
 * The engine sync does not merely update the engine: line ~770 of this file
 * calls `refreshDbSeed` at the end of a successful run, so it writes the SAME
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
 * measured, not assumed, by `trivyMirrorWritesCollide` below. The reason a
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
export type TrivyMirrorOp = 'engine' | 'db-seed';

export interface TrivyMirrorClaim {
  op: TrivyMirrorOp;
  /** Monotonic within a process, so two claims are never confusable. */
  id: number;
  startedAt: number;
}

export interface TrivyMirrorRefusal {
  op: TrivyMirrorOp;
  id: number;
  at: number;
  holderOp: TrivyMirrorOp;
  holderId: number;
  holderSince: number;
}

/** One write this worker made into the mirror tree, as an absolute path. */
export interface TrivyMirrorWrite {
  op: TrivyMirrorOp;
  kind: 'stage' | 'stage-entry' | 'publish';
  path: string;
}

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

/**
 * The shared-surface detector. Pure: it takes two OBSERVED write logs and
 * returns the paths they both touched.
 *
 * It exists so the shared surface is a measurement rather than a claim in a
 * comment — a hand-maintained list of paths is a restatement of the code and
 * rots the moment a writer is added, which is the same defect this repo has
 * shipped four times. Both directions are asserted by the test: the real pair
 * overlaps, and two mirrors that genuinely share nothing do not, so a
 * non-empty answer is a discrimination and not a blank cheque.
 */
export function trivyMirrorWritesCollide(a: TrivyMirrorWrite[], b: TrivyMirrorWrite[]): string[] {
  const seen = new Set(a.map((w) => w.path));
  const shared: string[] = [];
  for (const w of b) if (seen.has(w.path) && !shared.includes(w.path)) shared.push(w.path);
  return shared;
}

// ---------------------------------------------------------------------------
// Staging + atomic publication
// ---------------------------------------------------------------------------

const STAGING_DIR = '.staging';

/**
 * A fresh, same-volume staging directory. Same volume matters: publication is
 * a single rename, and a rename across filesystems is not atomic (it degrades
 * to copy-then-unlink, which is exactly the torn write we are avoiding).
 */
function makeStagingDir(dir: string, run: string): string {
  const stage = path.join(dir, `${STAGING_DIR}-${run}`);
  fs.rmSync(stage, { recursive: true, force: true });
  fs.mkdirSync(stage, { recursive: true });
  // Recorded AFTER the removal, because the removal is the destructive act:
  // this is the step that destroys a concurrent run's staged bytes, and it is
  // the reason a coarse claim exists rather than a per-path comparison.
  recordWrite('stage', stage);
  return stage;
}

function removeStagingDir(stage: string): void {
  try { fs.rmSync(stage, { recursive: true, force: true }); } catch { /* nothing to clean up */ }
}

/** Non-empty check. A zero-byte artifact is a truncated one. */
function artifactSize(p: string): number | null {
  try { return fs.statSync(p).size; } catch { return null; }
}

/**
 * Move a staged artifact into the mirror.
 *
 * `fs.renameSync` replaces an existing destination file on both NTFS and POSIX,
 * and the replacement is atomic: a concurrent reader sees either the whole old
 * file or the whole new one, never a mixture. If the rename fails (a reader
 * holds the file open on Windows) the previous artifact is still intact and the
 * caller reports the failure instead of claiming a publication.
 */
function publish(staged: string, published: string): void {
  recordWrite('publish', published);
  fs.renameSync(staged, published);
}

// ---------------------------------------------------------------------------
// Release check
// ---------------------------------------------------------------------------

export interface TrivyCheckResult {
  latest: string | null;
  staged: string | null;
  updateAvailable: boolean;
  error?: string;
  /**
   * Whether this check was allowed to INSTALL. False when the caller only asked
   * whether an update exists, and the console renders a different button because
   * of it.
   */
  mayInstall?: boolean;
}

/**
 * Options for one check.
 *
 * `install` exists because a check and an install are different acts and the
 * console now offers them as different buttons. It defaults to TRUE so the
 * background watcher keeps its governed auto-update behaviour unchanged: an
 * operator who left `trivy_auto_update_engine` ON still gets the engine staged
 * on the tick. What changed is the MANUAL path - `POST /settings/trivy/check`
 * passes `install: false`, so the button that says "Check for Updates" can no
 * longer quietly pull ~500 MB and replace the mirror.
 */
export interface TrivyCheckOptions {
  /** false = answer "is there an update?" and touch nothing else. */
  install?: boolean;
}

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

export interface TrivyDbSyncResult {
  ok: boolean;
  /** Why nothing was attempted. Never set together with `error`. */
  skipped?: string;
  /** Set only on a `skipped` that names a refusal by the ownership protocol. */
  declinedBy?: { op: TrivyMirrorOp; id: number; since: number };
  error?: string;
  childCode?: number | string | null;
  stage?: string;
  /** Size in bytes of the archive actually published, on success. */
  publishedBytes?: number;
  /** Epoch ms until which a further attempt is suppressed, when backoff is on. */
  retryAfter?: number;
}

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
  const stage = makeStagingDir(e.dir, 'db');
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

    publish(staged, published);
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

/**
 * What an operator watching an install is told.
 *
 * `state` is the part a UI branches on; the rest is display. `idle` is the
 * resting state and is NOT an error - it is also what a backend that restarted
 * mid-install reports, because a restart kills the download anyway and a
 * resurrected progress bar would be theatre.
 */
export interface TrivyInstallStatus {
  state: 'idle' | 'running' | 'done' | 'failed' | 'declined';
  version: string | null;
  progress: TrivyInstallProgress | null;
  /** Set on done/failed so the console can explain itself after the fact. */
  result?: TrivyMirrorResult | null;
  startedAt: string | null;
  finishedAt: string | null;
}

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

export interface TrivyInstallStart {
  started: boolean;
  /** Why not, when `started` is false. Never a bare false. */
  reason?: 'busy' | 'not-newer' | 'invalid-version' | 'no-update';
  message?: string;
  version?: string | null;
}

/** `v`-prefixed or bare, digits and dots only, no path characters. */
function isPlausibleVersion(v: unknown): v is string {
  return typeof v === 'string' && /^\d+\.\d+\.\d+$/.test(v.trim());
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

export interface TrivyMirrorDbResult {
  ok: boolean;
  error?: string;
  childCode?: number | string | null;
  stage?: string;
}

export interface TrivyMirrorResult {
  ok: boolean;
  /** Why nothing was attempted. Never set together with `error`. */
  skipped?: string;
  /** Set only on a `skipped` that names a refusal by the ownership protocol. */
  declinedBy?: { op: TrivyMirrorOp; id: number; since: number };
  error?: string;
  childCode?: number | string | null;
  stage?: string;
  version?: string;
  /** Who owned the mirror when this operation was declined, for the audit row. */
  holder?: TrivyMirrorClaim;
  /**
   * WK-025: the provenance decision for this run, on the worker's own returned
   * stats. A caller that reads `ok: true` must be able to tell WHICH of the two
   * permitting states it got, because "a signature was checked and matched" and
   * "the operator never asked for one" are different facts and the result that
   * carries neither is the absence this row is filed under.
   */
  signature?: TrivySignatureRun;
  /**
   * The DB seed refresh that rides along with an engine sync. Reported
   * separately because an air-gapped host can legitimately update the engine
   * while being unable to reach the DB mirror — and because conflating the two
   * is how a failed DB download used to be recorded as a successful sync.
   */
  db?: TrivyMirrorDbResult;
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
  const stage = makeStagingDir(e.dir, 'engine');
  /**
   * This run's provenance decisions, in order. Carried on BOTH the success and
   * the failure return, because a refusal that is only observable in a module
   * counter is a refusal the caller cannot act on: `checkTrivyRelease` turns a
   * failed sync into an audit row, and that row has to say WHICH signature state
   * produced it.
   */
  const signatureAssets: TrivySignatureObservation[] = [];
  const signatureRun = (): TrivySignatureRun => {
    const first = signatureAssets.find((o) => !signatureStatePermitsInstall(o.state));
    // No asset reached the check: a distinct state, never silently "disabled".
    if (signatureAssets.length === 0) return { gate: e.signatureTrust.enabled ? 'on' : 'off', outcome: 'not-reached', assets: [] };
    return {
      gate: e.signatureTrust.enabled ? 'on' : 'off',
      outcome: first?.state ?? (signatureAssets.every((o) => o.state === 'verified') ? 'verified' : 'disabled'),
      assets: signatureAssets.map((o) => ({ ...o })),
    };
  };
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
    for (const s of staged) publish(s.staged, path.join(e.dir, s.out));
    writeMetaAtomically(stage, path.join(e.dir, 'trivy-meta.json'), { version, syncedAt: new Date().toISOString() });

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

/** meta.json is what makes the next tick believe the mirror is current, so it
 *  is published the same way as any other artifact: staged, then renamed. */
function writeMetaAtomically(stage: string, published: string, meta: unknown): void {
  const staged = path.join(stage, 'trivy-meta.json');
  recordWrite('stage-entry', staged);
  fs.writeFileSync(staged, JSON.stringify(meta, null, 2));
  publish(staged, published);
}

/**
 * Fetch one release asset to `destTmp`, refusing anything over the byte cap.
 *
 * Three bounds, because one is not enough: the declared `content-length` is
 * rejected before a single byte is written, the stream itself is metered so
 * a lying (or chunked) response is cut off at the cap, and - WK-025 - the
 * redirect chain is walked by hand with every hop pinned to
 * `TRIVY_ASSET_HOSTS`, so a 302 to an arbitrary host cannot carry the bytes this
 * worker later EXECUTES. Previously there was no size bound at all — the
 * response was streamed straight to disk, so a hostile or misconfigured origin
 * could fill the volume.
 *
 * Returns the file's SHA-256, which the caller compares against the release's
 * own checksum file. That comparison is a real integrity check and it is NOT
 * signature verification: both the asset and the checksum file come from the
 * same origin, so an upstream that is compromised controls both. The provenance
 * half is `decideSignature` below, and it is opt-in.
 */
async function downloadAsset(e: ReturnType<typeof resolveEnv>, url: string, destTmp: string, asset: string): Promise<{ ok: true; sha256: string } | TrivyFailure> {
  const followed = await fetchPinned(e, url, asset);
  if (!followed.ok) return followed;
  const res = followed.res;
  if (!res.ok || !res.body) return fail('download', `${asset}: HTTP ${res.status}`);
  const declared = Number(res.headers?.get?.('content-length') ?? NaN);
  if (Number.isFinite(declared) && declared > e.maxAssetBytes) {
    return fail('download', `${asset}: declared ${declared} bytes exceeds the ${e.maxAssetBytes} byte cap`);
  }
  let seen = 0;
  let lastEmit = 0;
  const meter = new Transform({
    transform(chunk: Buffer, _enc, cb) {
      seen += chunk.length;
      if (seen > e.maxAssetBytes) return cb(new Error(`exceeded the ${e.maxAssetBytes} byte cap after ${seen} bytes`));
      // Throttled, not per-chunk: a 170 MB asset arrives as thousands of chunks
      // and the console cannot paint that many frames. ~150 ms is faster than a
      // person can read and far cheaper than a JSON round trip per event.
      const t = e.now();
      if (t - lastEmit >= PROGRESS_EMIT_MS || seen === declared) {
        lastEmit = t;
        e.report({
          phase: 'download',
          message: `Downloading ${asset}`,
          asset,
          receivedBytes: seen,
          totalBytes: Number.isFinite(declared) && declared > 0 ? declared : null,
          percent: null,
        });
      }
      cb(null, chunk);
    },
  });
  // Metered AND digested in the same pass: hashing the file afterwards would
  // mean reading it whole a second time, which is exactly the whole-file read
  // this worker no longer does anywhere else.
  const hash = createHash('sha256');
  const digest = new Transform({
    transform(chunk: Buffer, _enc, cb) { hash.update(chunk); cb(null, chunk); },
  });
  try {
    await pipeline(Readable.fromWeb(res.body as any), meter, digest, fs.createWriteStream(destTmp));
  } catch (err: any) {
    try { fs.rmSync(destTmp, { force: true }); } catch {}
    return fail('download', `${asset}: download failed: ${String(err?.message || err).slice(0, 120)}`);
  }
  const size = artifactSize(destTmp);
  if (size === null || size === 0) return fail('download', `${asset}: empty download`);
  return { ok: true, sha256: hash.digest('hex') };
}

/**
 * Read a response body as text, refusing anything over `cap` bytes.
 *
 * WHY THIS EXISTS RATHER THAN `await res.text()` (WAVE 4, WK-025). The asset
 * path got a byte cap in P2 Task 23 and the manifest path - added later, by the
 * same row - did not, so the verification this worker performs was gated on an
 * UNBOUNDED read of text from a redirect-pinned but still upstream origin. That
 * is a self-DoS on a security control: a release serving a huge "checksums.txt"
 * exhausts this process's heap before a single digest is compared, and the
 * worker dies rather than refusing. A cap that is silently not applied to the
 * one input in the path is the absence class one level down from the row.
 *
 * The declared `content-length` is rejected first (cheap, and it catches a lying
 * origin before the stream is touched), and the stream is metered anyway for a
 * chunked response that declares nothing or declares a lie. A REFUSAL is a
 * value, not a throw, and it carries the same `download` stage the asset cap
 * uses so the operator reads one story.
 */
export async function readBoundedText(
  res: Response,
  name: string,
  cap: number = TRIVY_MAX_MANIFEST_BYTES,
): Promise<{ ok: true; text: string } | TrivyFailure> {
  const declared = Number(res.headers?.get?.('content-length') ?? NaN);
  if (Number.isFinite(declared) && declared > cap) {
    return fail('download', `${name}: declared ${declared} bytes exceeds the ${cap} byte cap`);
  }
  let seen = 0;
  const chunks: Buffer[] = [];
  const meter = new Transform({
    transform(chunk: Buffer, _enc, cb) {
      seen += chunk.length;
      // A manifest this big is not a manifest. Refuse mid-stream so the buffer
      // never approaches the cap, rather than after accumulating all of it.
      if (seen > cap) return cb(new Error(`exceeded the ${cap} byte cap after ${seen} bytes`));
      chunks.push(chunk);
      cb(null, chunk);
    },
  });
  try {
    await pipeline(Readable.fromWeb(res.body as any), meter, new Writable({
      write(_c, _e, cb) { cb(); },
    }));
  } catch (err: any) {
    return fail('download', `${name}: read failed: ${String(err?.message || err).slice(0, 120)}`);
  }
  return { ok: true, text: Buffer.concat(chunks).toString('utf8') };
}

/**
 * WK-025 — the hosts a release-asset request may end on.
 *
 * `github.com` serves a release asset as a 302 to one of the two
 * `*.githubusercontent.com` hosts, so those are named rather than guessed.
 * Everything else is refused, which is the whole point: a redirect is an
 * attacker-chosen URL, and a worker that EXECUTES what it downloaded must not
 * follow one to an arbitrary origin.
 */
export const TRIVY_ASSET_HOSTS = Object.freeze([
  'github.com',
  'objects.githubusercontent.com',
  'release-assets.githubusercontent.com',
]);

/** A redirect chain longer than this is a loop or a chain, not a CDN hop. */
const MAX_REDIRECTS = 5;

type PinnedFetch = { ok: true; res: Response } | TrivyFailure;

/**
 * Follow a release-asset URL with EVERY hop pinned to `TRIVY_ASSET_HOSTS`.
 *
 * `redirect: 'manual'` is load-bearing: with the default `follow`, `fetch`
 * resolves the whole chain itself and the handler never sees the intermediate
 * URLs, so there is nothing left to check.
 */
async function fetchPinned(e: ReturnType<typeof resolveEnv>, url: string, asset: string): Promise<PinnedFetch> {
  let current = url;
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    let host: string;
    try { host = new URL(current).hostname.toLowerCase(); } catch {
      return fail('download', `${asset}: unparseable URL`);
    }
    if (!TRIVY_ASSET_HOSTS.includes(host)) {
      return fail('download', `${asset}: refusing to fetch from off-host ${host} (allowed: ${TRIVY_ASSET_HOSTS.join(', ')})`);
    }
    let res: Response;
    try {
      res = await e.fetch(current, { signal: AbortSignal.timeout(ASSET_TIMEOUT_MS), redirect: 'manual' } as any);
    } catch (err: any) {
      return fail('download', `${asset}: request failed: ${String(err?.message || err).slice(0, 120)}`);
    }
    const status = Number(res.status || 0);
    if (status >= 300 && status < 400) {
      const next = String(res.headers?.get?.('location') || '');
      if (!next) return fail('download', `${asset}: HTTP ${status} with no Location`);
      current = new URL(next, current).toString();
      continue;
    }
    return { ok: true, res };
  }
  return fail('download', `${asset}: more than ${MAX_REDIRECTS} redirects`);
}

/**
 * Parse a `<sha256>  <filename>` checksum manifest.
 *
 * Exported and pure so the PARSER is testable without a network: a manifest is
 * attacker-influenced text, and the failure mode that matters is a line this
 * parser quietly fails to understand and therefore does not enforce. Unknown
 * line shapes are skipped, and a caller that finds no entry for its asset must
 * REFUSE rather than proceed (see `runMirrorSync`).
 */
export function parseChecksumManifest(text: string): Map<string, string> {
  const out = new Map<string, string>();
  for (const raw of String(text || '').split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    // `<64 hex><whitespace><one or two asterisks><name>` is what sha256sum emits.
    const m = line.match(/^([0-9a-fA-F]{64})\s+\*?(.+)$/);
    if (!m) continue;
    out.set(m[2].trim(), m[1].toLowerCase());
  }
  return out;
}

// ---------------------------------------------------------------------------
// Release-asset SIGNATURE verification (WK-025, wave 6)
// ---------------------------------------------------------------------------
//
// The checksum manifest above proves TRANSFER INTEGRITY: the bytes this worker
// received are the bytes the release's manifest names. It cannot prove
// PROVENANCE, because the manifest and the assets come from the SAME origin, so
// an upstream that is compromised — or a GitHub account that is phished — serves
// a manifest that agrees with assets it also controls. Every statement in this
// section's own file up to here says so, and it is still true.
//
// WHAT IS HERE, AND WHAT IT IS NOT. There is NO sigstore or cosign code in this
// repository (measured: `git grep -i 'sigstore|cosign'` over the whole tree hits
// only this ledger and one line of the platform design spec), and neither
// `cosign` nor `@sigstore/verify` is a dependency of `backend`. So the verifier
// below does not shell out to a tool and does not claim to implement sigstore's
// full verification — in particular it does NOT check the Rekor inclusion proof,
// the integrated time, or the transparency log, and a deployment that needs
// those must run cosign offline instead. It does FOUR things, with primitives
// already in `node:crypto`:
//
//   1. the signing certificate chains to a root the OPERATOR pinned,
//   2. the certificate's identity is the one the operator pinned,
//   3. the signature verifies under the certificate's own key, and
//   4. the signed message is a digest of the bytes this worker downloaded.
//
// Together those four are what "this artifact came from this identity" means.
// The fourth is checked TWICE and independently: the bundle's own declared
// digest, and the signature over the bytes. An origin that edits the declared
// digest to match bytes it also controls still cannot produce a signature.
//
// THE BUNDLE SHAPE IS MEASURED, NOT ASSUMED. aquasecurity/trivy documents
// `cosign verify-blob <asset> --bundle <asset>.sigstore.json` for its release
// assets, and a `verify-blob` bundle is a `messageSignature` (hashedrekord)
// bundle, not a DSSE envelope:
//
//   { "verificationMaterial": { "certificate": { "rawBytes": "<base64 DER>" },
//                               "tlogEntries": [ ... ] },
//     "messageSignature": { "messageDigest": { "algorithm": "SHA2_256",
//                                              "digest": "<base64>" },
//                           "signature": "<base64>" } }
//
// A verifier written for the DSSE shape alone would refuse every real upstream
// bundle, so the DSSE form is supported too (it is what the SLSA provenance
// attestations use) and a bundle carrying NEITHER is `bundle-unparseable`.
//
// A SECOND MEASUREMENT, and it is the one that decides the signature call.
// Sigstore's `messageSignature.signature` is an ECDSA signature over the
// PRE-COMPUTED digest. Node's `crypto.verify(algorithm, data, key, sig)` ALWAYS
// applies `algorithm` to `data` — it has no "verify this pre-hashed value" entry
// point — so the candidate calls were measured against a real Go-produced
// hashedrekord signature (Go's `ecdsa.SignASN1` takes the hash bytes, which is
// why only Go can produce one at all):
//
//     verify(null,    DIGEST,   key, sig) ->  false  <- the "obvious" call
//     verify('sha256', DIGEST,   key, sig) ->  false  <- re-hashes, wrong
//     verify('sha256', ARTIFACT, key, sig) ->  true   <- the bytes, hashed once
//
// `verify('sha256', artifactBytes, ...)` is the same operation, because
// sha256(ARTIFACT) IS the pre-computed digest. That is why the verifier is
// handed the ASSET BYTES and not merely the hex digest this worker already has:
// the signature cannot be checked from the hex alone, and a verifier that
// skipped the signature because it could not recompute it would be the absence
// class this row exists for. The bytes are already staged and byte-metered on
// disk; they are read back through the same cap, and nothing is downloaded
// twice.
//
// THE GATE IS OFF BY DEFAULT, and that is a decision, not an oversight. The
// operator decision recorded in docs/decisions/2026-09-29-trivy-asset-signature-verification.md
// is that the CAPABILITY ships now and the TRUST BEHAVIOUR changes only on an
// explicit opt-in: `VMR_TRIVY_VERIFY_SIGNATURES=1`. No deployment that upgrades
// this worker starts refusing releases it used to install, and no deployment
// believes it has provenance it never asked for. The gate being off is a
// REPORTED state (`disabled`), counted and logged — never a silent skip, and
// never a pass dressed as one.
//
// WHY NO REPLACEMENT IS EVER INFERRED FROM AN ABSENCE. Every failure mode below
// is its own state in one closed, frozen vocabulary, and the one state that
// means "nothing was checked" (`disabled`) is NOT the same value as any refusal
// and NOT the same value as `verified`. In particular:
//
//     gate on, no root of trust provisioned  -> 'no-root'      (REFUSAL)
//     gate on, upstream published no bundle -> 'no-bundle'    (REFUSAL)
//     gate on, the bundle did not verify    -> the named reason (REFUSAL)
//
// The tempting alternative — "verification unavailable, therefore accept" — is
// the exact collapse this row is filed under, in the direction that silently
// restores the defect. A gate the operator turned on and then misconfigured
// must stop the update, not wave it through.

/**
 * The closed outcome vocabulary. Frozen because a state that can grow a new
 * member without a decision is a state nothing can be exhaustively tested
 * against, and it is exported as a list so a test can assert that EVERY value
 * the verifier can produce is a member of it.
 *
 * Refusals are refusals. `verified` and `disabled` are the only two states that
 * let an asset be installed, and they are different answers to different
 * questions: one says a signature was checked and matched, the other says no
 * signature was requested. Collapsing them is the defect this row exists for.
 */
export const TRIVY_SIGNATURE_STATES = Object.freeze([
  /** The operator has not opted in. Nothing was fetched, nothing was claimed. */
  'disabled',
  /** Chain, identity, DSSE signature and subject digest all checked and matched. */
  'verified',
  /** The gate is on and no usable trust anchor is provisioned. */
  'no-root',
  /** The gate is on and no (or a too-short) identity is pinned. */
  'no-identity',
  /** The gate is on and the bundle could not be fetched, host-pinned or read. */
  'bundle-unavailable',
  /** The gate is on and the origin answered non-OK for the bundle URL. */
  'no-bundle',
  /**
   * The gate is on and the body is not a sigstore bundle AT ALL: not JSON, not a
   * JSON object, base64 that does not decode, or DER that is not a certificate.
   * The origin is serving something that is not a bundle.
   */
  'bundle-unparseable',
  /**
   * The gate is on and the body IS a sigstore bundle, but a piece this verifier
   * needs is absent: no signing certificate, neither a `messageSignature` nor a
   * `dsseEnvelope`, or an envelope with no signature bytes.
   *
   * A DISTINCT state from `bundle-unparseable` on purpose, and the dividing line
   * is decidable on its own: unparseable means the bytes are not a bundle,
   * incomplete means they are a bundle this verifier cannot finish checking. The
   * second is most often a bundle FORMAT this repository does not implement yet,
   * so reporting it as the first would send an operator upstream to investigate a
   * problem that is in here. This file's own injectivity test failed while an
   * incomplete bundle shared a value with an unparseable one.
   */
  'bundle-incomplete',
  /** The gate is on and the signing certificate does not chain to a pinned root. */
  'untrusted-chain',
  /** The gate is on and node cannot verify a signature under this key type. */
  'unsupported-key',
  /** The gate is on and the signature did not verify under the leaf key. */
  'bad-signature',
  /** The gate is on and the certificate's identity is not the pinned one. */
  'identity-mismatch',
  /** The gate is on and the bundle names a digest algorithm this verifier will not check. */
  'unsupported-digest',
  /**
   * The gate is on and the signed statement is not about the asset being
   * installed. Reachable only through a DSSE bundle — a `messageSignature`
   * bundle names no subject, so it cannot produce this state, and documenting it
   * as if it could would be a claim about a code path that does not exist.
   */
  'subject-name-mismatch',
  /** The gate is on and the signed digest is not the downloaded bytes. */
  'digest-mismatch',
  /**
   * The run ended before any asset reached the signature check (a download, a
   * manifest or a backoff refusal happened first). It is a member of the
   * vocabulary rather than a missing field because "this run made no signature
   * decision" and "this run decided the gate is off" are different facts, and a
   * result that cannot tell them apart is the absence class this row is filed
   * under. It is never a permitting state.
   */
  'not-reached',
] as const);

export type TrivySignatureState = (typeof TRIVY_SIGNATURE_STATES)[number];

/** The two states that let an asset be installed, and the only two. */
const TRIVY_SIGNATURE_PERMITTED: ReadonlySet<TrivySignatureState> = new Set<TrivySignatureState>(['verified', 'disabled']);

/** True when a state permits installation. `disabled` is permitted and is NOT a verification. */
export function signatureStatePermitsInstall(state: TrivySignatureState): boolean {
  return TRIVY_SIGNATURE_PERMITTED.has(state);
}

/** One asset's outcome, as reported and as counted. */
export interface TrivySignatureObservation {
  asset: string;
  state: TrivySignatureState;
  /** Operator-facing sentence. Never the only record: the state is the record. */
  detail: string;
  /** The certificate's SAN that was matched, when one was. */
  identity?: string;
}

/** The whole run's outcome, carried on the worker's returned stats. */
export interface TrivySignatureRun {
  /** Whether the operator had opted in when this run read the gate. */
  gate: 'on' | 'off';
  /**
   * The single answer for the run. `verified`/`disabled` when every asset was
   * permitted; otherwise the FIRST refusal state, which is why it is not simply
   * "the last one seen".
   */
  outcome: TrivySignatureState;
  /** One entry per asset this worker was about to install, in order. */
  assets: TrivySignatureObservation[];
}

/**
 * The operator-provisioned trust configuration, resolved ONCE per run.
 *
 * `problems` is a list rather than a throw, because a gate that is switched on
 * and misconfigured must REFUSE loudly and specifically ("no root", then "no
 * identity") rather than crash the tick or be reported as a vague outage.
 */
export interface TrivySignatureTrust {
  enabled: boolean;
  /** Parsed trust anchors, CA certificates only. */
  roots: X509Certificate[];
  /** The substring the signing certificate's identity must contain. */
  identity: string;
  /** Where the roots came from, for the operator's log line. */
  rootsSource?: string;
  /** What is missing or unreadable. Empty when the gate is off. */
  problems: string[];
}

/** The only spelling that turns the gate on. Anything else — including "0", "false"
 *  and an unset variable — leaves it off, because a gate that can be enabled by
 *  a typo is a gate nobody can reason about. */
const SIGNATURE_GATE_ON = new Set(['1', 'true', 'yes', 'on']);

/** A pin shorter than this proves nothing about WHICH identity signed. */
export const MIN_SIGNATURE_IDENTITY_LENGTH = 8;

/** Split a PEM document into its `BEGIN CERTIFICATE` blocks. */
function pemCertificateBlocks(pem: string): string[] {
  return String(pem || '')
    .split(/-----BEGIN CERTIFICATE-----/)
    .slice(1)
    .map((rest) => `-----BEGIN CERTIFICATE-----${rest.split(/-----END CERTIFICATE-----/)[0]}-----END CERTIFICATE-----\n`);
}

/**
 * The ONE place the signature gate and its trust configuration are read.
 *
 * With the gate off this touches nothing but the gate variable: the roots path
 * is not even stat'ed, so a deployment that has never configured a root of
 * trust behaves exactly as it did before this file gained a verifier, and a
 * missing or unreadable root file cannot turn a default deployment into a
 * failing one.
 */
export function resolveSignatureTrust(source: NodeJS.ProcessEnv = process.env): TrivySignatureTrust {
  const enabled = SIGNATURE_GATE_ON.has(String(source.VMR_TRIVY_VERIFY_SIGNATURES ?? '').trim().toLowerCase());
  if (!enabled) {
    return { enabled: false, roots: [], identity: '', problems: [] };
  }
  const problems: string[] = [];
  const roots: X509Certificate[] = [];
  const rootsPath = String(source.VMR_TRIVY_SIGSTORE_ROOTS ?? '').trim();
  let rootsSource: string | undefined;
  if (!rootsPath) {
    problems.push('VMR_TRIVY_SIGSTORE_ROOTS is not set');
  } else {
    rootsSource = rootsPath;
    let pem = '';
    try {
      pem = fs.readFileSync(rootsPath, 'utf8');
    } catch (err: any) {
      problems.push(`VMR_TRIVY_SIGSTORE_ROOTS (${rootsPath}) is unreadable: ${String(err?.message || err).slice(0, 120)}`);
    }
    for (const block of pemCertificateBlocks(pem)) {
      let cert: X509Certificate;
      try { cert = new X509Certificate(block); } catch { continue; }
      // A non-CA certificate in the file is not a trust anchor. Counting it as
      // one would make the chain check answer "found a matching key" for a
      // certificate that can sign nothing.
      if (cert.ca) roots.push(cert);
    }
    if (roots.length === 0) problems.push(`VMR_TRIVY_SIGSTORE_ROOTS (${rootsPath}) contains no CA certificate`);
  }
  const identity = String(source.VMR_TRIVY_SIGSTORE_IDENTITY ?? '').trim();
  if (!identity) {
    problems.push('VMR_TRIVY_SIGSTORE_IDENTITY is not set');
  } else if (identity.length < MIN_SIGNATURE_IDENTITY_LENGTH) {
    problems.push(`VMR_TRIVY_SIGSTORE_IDENTITY is shorter than ${MIN_SIGNATURE_IDENTITY_LENGTH} characters, so it does not pin an identity`);
  }
  return { enabled: true, roots, identity, rootsSource, problems };
}

export interface TrivySignatureVerdict {
  state: TrivySignatureState;
  detail: string;
  /** The certificate SAN that matched the pin, when one did. */
  identity?: string;
}

/**
 * The DSSE pre-authentication encoding. The signature covers THIS, not the bare
 * payload, so a bundle cannot move bytes between the payload and the type that
 * says what the payload is.
 */
export function dssePreAuthEncoding(payloadType: string, payload: Buffer): Buffer {
  return Buffer.concat([
    Buffer.from(`DSSEv1 ${Buffer.byteLength(payloadType)} ${payloadType} ${payload.length} `, 'utf8'),
    payload,
  ]);
}

/** The identity URIs in a certificate's subjectAltName, in order, de-duplicated. */
export function certificateIdentityUris(cert: X509Certificate): string[] {
  const out: string[] = [];
  for (const entry of String(cert.subjectAltName || '').split(',')) {
    const v = entry.trim();
    if (!v.toUpperCase().startsWith('URI:')) continue;
    const uri = v.slice(4).trim();
    if (uri && !out.includes(uri)) out.push(uri);
  }
  return out;
}

/** The first base64 field of `obj.path`, or null. Sigstore JSON is camelCase. */
function base64Field(obj: any, ...keys: string[]): string | null {
  for (const k of keys) {
    const v = obj?.[k];
    if (typeof v === 'string' && v.length > 0) return v;
  }
  return null;
}

/**
 * THE DECISION. Exported, pure, and the single producer of every state in
 * `TRIVY_SIGNATURE_STATES`.
 *
 * Pure means: no clock, no filesystem, no network, no `process.env`. The caller
 * resolves the trust configuration and fetches the body; this decides. That is
 * what makes each of the twelve refusal states reachable by a test that cannot
 * fail for an unrelated reason, and it is why a regression in the ORDER of the
 * checks (chain before identity, identity before signature) is observable.
 *
 * `body === null` means "the origin answered non-OK for the bundle URL", which is
 * NOT the same as "we could not reach it" and NOT the same as "the body was
 * unreadable". All three are separate states, because collapsing them is how a
 * hostile origin gets to choose which failure it is measured by.
 */
export function decideSignature(input: {
  trust: TrivySignatureTrust;
  /** The bundle body, or null when the origin published no bundle. */
  body: string | null;
  /** The digest of the bytes this worker actually downloaded and hashed. */
  expectedSha256: string;
  /**
   * The downloaded asset's BYTES, and only for a `messageSignature` (hashedrekord)
   * bundle, whose signature covers the artifact rather than a DSSE encoding.
   *
   * The hex digest is not enough, and the reason is a measurement rather than a
   * preference: node's `crypto.verify` always applies its algorithm argument, so
   * `verify(null, <hex digest>)` and `verify('sha256', <hex digest>)` both
   * REJECT a real hashedrekord signature, while `verify('sha256', <bytes>)`
   * accepts it, because sha256(bytes) is the pre-computed digest. A verifier
   * handed only the hex would have to skip the signature check — and skipping it
   * silently is the absence class this row is filed under. The bytes are the
   * staged, byte-metered file; nothing is fetched twice.
   */
  assetBytes?: Buffer;
  /** The asset file name the bundle's statement is expected to be about. */
  expectedAssetName: string;
  /** Set when the fetch/host pin/bound itself refused, so no body exists. */
  fetchFailure?: string;
  /** The origin's status for the bundle URL, when one came back. For the detail. */
  originStatus?: number;
}): TrivySignatureVerdict {
  const { trust, body, expectedSha256 } = input;

  // Checked FIRST and unconditionally, so "the operator did not ask" is answered
  // without looking at anything an origin can influence.
  if (!trust.enabled) {
    return { state: 'disabled', detail: 'VMR_TRIVY_VERIFY_SIGNATURES is not on: the release manifest digest was the only check, and no provenance was claimed' };
  }
  if (input.fetchFailure) {
    return { state: 'bundle-unavailable', detail: `the signature bundle could not be read: ${input.fetchFailure}` };
  }
  // The trust configuration is the operator's, so a mistake in it is named
  // rather than reported as a broken upstream. Roots first: without an anchor
  // there is nothing to check an identity against.
  if (trust.problems.some((p) => p.startsWith('VMR_TRIVY_SIGSTORE_ROOTS'))) {
    return { state: 'no-root', detail: `signature verification is required but no usable root of trust is provisioned: ${trust.problems.filter((p) => p.startsWith('VMR_TRIVY_SIGSTORE_ROOTS')).join('; ')}` };
  }
  if (trust.problems.length > 0 || !trust.identity) {
    return { state: 'no-identity', detail: `signature verification is required but no usable identity is pinned: ${trust.problems.join('; ') || 'VMR_TRIVY_SIGSTORE_IDENTITY is not set'}` };
  }
  if (body === null) {
    // A non-OK answer and an unreadable body are DIFFERENT failures, and an
    // origin that is hostile or merely broken gets to pick the status code, so
    // it must not also get to pick which of the two is recorded.
    return {
      state: 'no-bundle',
      detail: input.originStatus !== undefined
        ? `the release answered HTTP ${input.originStatus} for ${input.expectedAssetName}.sigstore.json, and an absent bundle is not a verified one`
        : `the release published no signature bundle for ${input.expectedAssetName}, and an absent bundle is not a verified one`,
    };
  }

  let bundle: any;
  try {
    bundle = JSON.parse(body);
  } catch (err: any) {
    return { state: 'bundle-unparseable', detail: `the signature bundle is not JSON: ${String(err?.message || err).slice(0, 100)}` };
  }
  if (!bundle || typeof bundle !== 'object' || Array.isArray(bundle)) {
    return { state: 'bundle-unparseable', detail: 'the signature bundle is not a JSON object' };
  }

  // Two real shapes, because a parser that understood only one would refuse
  // every bundle of the other kind and report it as an unparseable one.
  //
  //   messageSignature — hashedrekord, what `cosign verify-blob` consumes and
  //                     therefore what aquasecurity/trivy publishes per asset.
  //   dsseEnvelope     — the in-toto/provenance shape.
  //
  // Both carry the certificate, so the certificate is read before the choice.
  const material = bundle.verificationMaterial ?? bundle.verificationMaterialV02 ?? {};
  // `certificate.rawBytes` is the v0.1/v0.2 field; `x509CertificateChain` is v0.3.
  const chainB64: string[] = Array.isArray(material?.x509CertificateChain?.certificates)
    ? material.x509CertificateChain.certificates.map((c: any) => base64Field(c, 'rawBytes')).filter((v: string | null): v is string => !!v)
    : [];
  const leafB64 = base64Field(material?.certificate, 'rawBytes') ?? chainB64[0] ?? null;
  if (!leafB64) {
    // It parsed and it is bundle-shaped, so it is INCOMPLETE rather than
    // unparseable: the origin sent a bundle, and the bundle has no certificate.
    return { state: 'bundle-incomplete', detail: 'the bundle carries no signing certificate (neither certificate.rawBytes nor x509CertificateChain)' };
  }

  const messageSig = bundle.messageSignature;
  const envelope = bundle.dsseEnvelope;
  const dsseSignatures: any[] = Array.isArray(envelope?.signatures) ? envelope.signatures : [];
  const isMessageShape = !!(messageSig && typeof messageSig === 'object');
  const isDsseShape = !!(envelope && typeof envelope === 'object' && dsseSignatures.length > 0);
  if (!isMessageShape && !isDsseShape) {
    return { state: 'bundle-incomplete', detail: 'the bundle carries neither a messageSignature (hashedrekord) nor a dsseEnvelope, so there is nothing to verify — this is a bundle shape this verifier does not understand' };
  }

  // The digest algorithm is checked BEFORE the signature, and a value this
  // verifier will not check is a refusal rather than a default. Silently
  // assuming SHA-256 for an unrecognised name is precisely the "assume the
  // replacement when the real one is absent" shape.
  const declaredAlgorithm = String(messageSig?.messageDigest?.algorithm ?? '').toUpperCase();
  if (isMessageShape) {
    if (declaredAlgorithm !== 'SHA2_256') {
      return { state: 'unsupported-digest', detail: `the bundle signs a ${declaredAlgorithm || '(unnamed)'} digest; this verifier checks SHA2_256 only and will not assume a different algorithm` };
    }
  }

  let leafDer: Buffer;
  let signature: Buffer;
  let payload: Buffer | null = null;
  let payloadType: string | null = null;
  try {
    leafDer = Buffer.from(leafB64, 'base64');
    signature = Buffer.from(isMessageShape ? base64Field(messageSig, 'signature') ?? '' : base64Field(dsseSignatures[0], 'sig') ?? '', 'base64');
    if (isDsseShape) {
      payload = Buffer.from(base64Field(envelope, 'payload') ?? '', 'base64');
      payloadType = base64Field(envelope, 'payloadType');
    }
  } catch (err: any) {
    return { state: 'bundle-unparseable', detail: `the bundle's base64 fields do not decode: ${String(err?.message || err).slice(0, 100)}` };
  }
  if (signature.length === 0) {
    return { state: 'bundle-incomplete', detail: 'the bundle carries no signature bytes, so nothing was signed that could be checked' };
  }
  if (isDsseShape && (!payloadType || !payload)) {
    return { state: 'bundle-incomplete', detail: 'the DSSE envelope has no payloadType, so its payload could not be re-encoded for verification' };
  }

  let leaf: X509Certificate;
  try {
    leaf = new X509Certificate(leafDer);
  } catch (err: any) {
    return { state: 'bundle-unparseable', detail: `the bundle's signing certificate is not a readable X.509 certificate: ${String(err?.message || err).slice(0, 100)}` };
  }

  // -------------------------------------------------------------------------
  // 1. The chain. `checkIssued` proves the issuer's name is the leaf's issuer;
  //    `verify` proves the leaf's TBS was signed by the issuer's KEY. Both, or
  //    the chain is not a chain.
  // -------------------------------------------------------------------------
  let issuer: string | null = null;
  for (const root of trust.roots) {
    let issued = false;
    try { issued = leaf.checkIssued(root) && leaf.verify(root.publicKey); } catch { issued = false; }
    if (issued) { issuer = root.subject; break; }
  }
  if (issuer === null) {
    const presented = String(leaf.issuer || '').replace(/\n/g, ', ');
    return { state: 'untrusted-chain', detail: `the signing certificate was issued by ${presented}, which is not any root in ${trust.rootsSource || 'the configured trust store'} (${trust.roots.length} root(s) loaded)` };
  }

  // -------------------------------------------------------------------------
  // 2. The identity. Checked against the leaf, BEFORE the signature is trusted,
  //    so an operator reading a refusal learns which identity signed even when
  //    the signature is also wrong.
  // -------------------------------------------------------------------------
  const uris = certificateIdentityUris(leaf);
  const identity = uris.find((u) => u.includes(trust.identity));
  if (!identity) {
    return { state: 'identity-mismatch', detail: `the signing certificate's identity ${uris.length ? uris.join(', ') : '(no URI in subjectAltName)'} does not contain the pinned ${JSON.stringify(trust.identity)}` };
  }

  // -------------------------------------------------------------------------
  // 3. The signature, under the leaf's own key. A THROW is a different failure
  //    from a FALSE: node refusing the key type is a limitation of this
  //    verifier, and reporting it as "the signature did not match" would be a
  //    claim about the artifact that is not true.
  //
  //    For the messageSignature shape the signed message is the ARTIFACT, and
  //    `sha256(artifact)` is the pre-computed digest the signature covers — the
  //    measurement in this file's header is why this is not `verify(null, …)`
  //    over the hex digest.
  // -------------------------------------------------------------------------
  if (isMessageShape && !Buffer.isBuffer(input.assetBytes)) {
    // Refused, not defaulted. A caller that cannot produce the bytes has not
    // checked the signature, and "we could not check it" is not "it matched".
    return { state: 'bundle-unavailable', detail: 'a hashedrekord bundle was served but this verifier was not given the asset bytes its signature covers' };
  }
  const signed = isMessageShape ? (input.assetBytes as Buffer) : dssePreAuthEncoding(String(payloadType), payload as Buffer);
  let signatureOk: boolean;
  try {
    signatureOk = cryptoVerify('sha256', signed, { key: leaf.publicKey, dsaEncoding: 'der' }, signature);
  } catch (err: any) {
    return { state: 'unsupported-key', detail: `this verifier cannot check a signature under ${leaf.publicKey?.asymmetricKeyType || 'an unknown'} key: ${String(err?.message || err).slice(0, 100)}` };
  }
  if (!signatureOk) {
    return { state: 'bad-signature', detail: `the ${isMessageShape ? 'hashedrekord' : 'DSSE'} signature does not verify under the signing certificate, so the identity ${identity} did not sign this content` };
  }

  // -------------------------------------------------------------------------
  // 4. The binding to THESE bytes. Everything above proves who signed; this
  //    proves what they signed is the file on disk.
  // -------------------------------------------------------------------------
  if (isMessageShape) {
    // The declared digest is checked as well as the signature, and the two are
    // independent: an origin that edits `messageDigest.digest` to match bytes it
    // controls fails the signature, and an origin that signs a different digest
    // fails this.
    const declared = Buffer.from(String(messageSig?.messageDigest?.digest ?? ''), 'base64');
    const actual = Buffer.from(String(expectedSha256), 'hex');
    if (declared.length !== actual.length || !timingSafeEqual(declared, actual)) {
      return { state: 'digest-mismatch', detail: `the bundle's declared digest (${declared.toString('hex') || 'empty'}) is not the ${expectedSha256} this worker downloaded and hashed` };
    }
    return { state: 'verified', detail: `signed by ${identity}, issued by ${issuer.replace(/\n/g, ', ')}, over the ${expectedSha256} digest of the downloaded asset`, identity };
  }

  // DSSE only: the messageSignature branch returned above.
  let statement: any;
  try {
    statement = JSON.parse((payload as Buffer).toString('utf8'));
  } catch (err: any) {
    return { state: 'bundle-unparseable', detail: `the signed payload is not an in-toto statement: ${String(err?.message || err).slice(0, 100)}` };
  }
  const subjects: any[] = Array.isArray(statement?.subject) ? statement.subject : [];
  if (subjects.length === 0) {
    return { state: 'bundle-unparseable', detail: 'the signed statement carries no subject' };
  }
  const named = subjects.filter((s) => s?.name === input.expectedAssetName);
  if (named.length === 0) {
    const names = subjects.map((s) => String(s?.name ?? '(unnamed)')).join(', ');
    return { state: 'subject-name-mismatch', detail: `the signed statement is about ${names}, not about ${input.expectedAssetName}` };
  }
  const match = named.find((s) => String(s?.digest?.sha256 ?? '').toLowerCase() === String(expectedSha256).toLowerCase());
  if (!match) {
    return { state: 'digest-mismatch', detail: `the signed statement's sha256 for ${input.expectedAssetName} does not match the ${expectedSha256} bytes this worker downloaded` };
  }

  return { state: 'verified', detail: `signed by ${identity}, issued by ${issuer.replace(/\n/g, ', ')}, over the ${expectedSha256} digest of the downloaded asset`, identity };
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
  return { counts, log: signatureLog.map((o) => ({ ...o })), gateEnabled: SIGNATURE_GATE_ON.has(String(process.env.VMR_TRIVY_VERIFY_SIGNATURES ?? '').trim().toLowerCase()) };
}

function recordSignatureOutcome(observation: TrivySignatureObservation): void {
  signatureTally.set(observation.state, (signatureTally.get(observation.state) ?? 0) + 1);
  signatureLog.push(observation);
  while (signatureLog.length > SIGNATURE_LOG_MAX) signatureLog.shift();
}

/**
 * Fetch and decide for ONE asset. The only asynchronous half.
 *
 * The I/O it does is exactly what the rest of this file already does for the
 * manifest and the assets: `fetchPinned` (every hop on `TRIVY_ASSET_HOSTS`, five
 * hops) and `readBoundedText` (declared length, then a metered stream). A bundle
 * is attacker-influenceable text from an upstream origin like any other, and
 * wave 4's lesson was that a path with no ceiling is the absence class one level
 * down from the row.
 *
 * `assetPath` is the STAGED file — already downloaded, already hashed, already
 * under the byte cap. It is re-read because a hashedrekord signature covers the
 * artifact and node cannot check one from a hex digest (measured; see the header
 * of this section). With the gate off this function performs NO request and
 * reads NO file, which is what makes "off means today's shipped behaviour
 * exactly" a measurement rather than a promise: the test asserts the bundle URL
 * is never requested.
 */
export async function verifyReleaseAssetSignature(
  e: ReturnType<typeof resolveEnv>,
  trust: TrivySignatureTrust,
  base: string,
  asset: string,
  expectedSha256: string,
  assetPath: string,
): Promise<TrivySignatureVerdict> {
  const ask = (extra: Record<string, unknown>): TrivySignatureVerdict =>
    decideSignature({ trust, body: null, expectedSha256, expectedAssetName: asset, ...extra } as Parameters<typeof decideSignature>[0]);
  if (!trust.enabled) return ask({});
  const name = `${asset}.sigstore.json`;
  const got = await fetchPinned(e, `${base}/${name}`, name);
  if (!got.ok) return ask({ fetchFailure: got.error });
  // A body that does not exist and a body that could not be fetched are different
  // failures, and a hostile origin gets to pick the status code — so it must not
  // also get to pick which failure is recorded.
  if (!got.res.ok) return ask({ originStatus: got.res.status });
  if (!got.res.body) return ask({ fetchFailure: `${name} came back with no body` });
  const read = await readBoundedText(got.res, name, e.maxBundleBytes);
  if (!read.ok) return ask({ fetchFailure: read.error });

  // The re-read is bounded by the cap the download already enforced, and it only
  // happens when the gate is on — the only situation in which the bytes are
  // needed. A 50 MB read for a bundle nobody asked to verify would be a cost the
  // operator did not agree to.
  let assetBytes: Buffer;
  try {
    const size = artifactSize(assetPath);
    if (size === null || size === 0) return ask({ fetchFailure: `the staged ${asset} is missing or empty, so its signature cannot be checked` });
    if (size > e.maxAssetBytes) return ask({ fetchFailure: `the staged ${asset} is ${size} bytes, over the ${e.maxAssetBytes} byte cap` });
    assetBytes = fs.readFileSync(assetPath);
  } catch (err: any) {
    return ask({ fetchFailure: `the staged ${asset} could not be re-read for signature verification: ${String(err?.message || err).slice(0, 100)}` });
  }
  return decideSignature({ trust, body: read.text, expectedSha256, expectedAssetName: asset, assetBytes });
}

/**
 * Unpack a downloaded zip into `destDir`.
 *
 * The Windows branch passes both paths through the child's ENVIRONMENT and
 * the script reads them as `$env:` values. The old code appended them as
 * argv entries after `-Command` and read them as `$args[0]`/`$args[1]` — a
 * binding Windows PowerShell 5.1 does not actually perform. Measured live
 * (2026-11-24, trivy 0.76.2 install): `$args[0]` was NULL, Expand-Archive
 * answered "Cannot validate argument on parameter 'LiteralPath'", and every
 * engine install on Windows died at the extract stage while the unit tests
 * stayed green — they had pinned the MOCKED contract, never the real child.
 * The env boundary is the same one the agent uses (`runCmdEnv`): the value
 * never enters the command line, so a mirror path containing a quote is not
 * an injection and not a parse error either.
 */
export async function extractZip(
  exec: TrivyExecFile,
  archive: string,
  destDir: string,
  platform: NodeJS.Platform = process.platform,
): Promise<ChildOutcome> {
  if (platform === 'win32') {
    return runChecked(
      exec,
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-Command', 'Expand-Archive -LiteralPath $env:VMR_TRIVY_ARCHIVE -DestinationPath $env:VMR_TRIVY_DEST -Force'],
      {
        timeout: EXTRACT_TIMEOUT_MS,
        env: { ...process.env, VMR_TRIVY_ARCHIVE: archive, VMR_TRIVY_DEST: destDir },
      },
    );
  }
  return runChecked(exec, 'unzip', ['-o', archive, '-d', destDir], { timeout: EXTRACT_TIMEOUT_MS });
}

/** Tarball branch of the extractor: `tar -xzf`, used for the Linux assets. */
export async function extractTarball(exec: TrivyExecFile, archive: string, destDir: string): Promise<ChildOutcome> {
  return runChecked(exec, 'tar', ['-xzf', archive, '-C', destDir], { timeout: EXTRACT_TIMEOUT_MS });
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
