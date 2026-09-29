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
import { createHash } from 'node:crypto';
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

function stagedVersion(): string | null {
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
      exec(file, args, { timeout: options.timeout, maxBuffer: CHILD_MAX_BUFFER, stdio: options.stdio }, (err) => {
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
 * object plus pure operations for the same reason lib/nats.ts does it: the
 * RULE is what is unit-testable, and this rule was previously absent entirely.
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
export interface TrivySyncEnv {
  /** Mirror root. Defaults to the resolved agent/dist/trivy. */
  dir?: string;
  /** Trivy's own local cache. Defaults to %LOCALAPPDATA%/trivy. */
  cacheDir?: string;
  exec?: TrivyExecFile;
  fetch?: typeof fetch;
  audit?: (e: TrivyAuditEvent) => Promise<unknown>;
  now?: () => number;
  maxAssetBytes?: number;
  /** Ceiling on the checksum manifest. Defaults to `TRIVY_MAX_MANIFEST_BYTES`. */
  maxManifestBytes?: number;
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
    now,
    store,
    backoff,
    maxAssetBytes: env?.maxAssetBytes ?? TRIVY_MAX_ASSET_BYTES,
    maxManifestBytes: env?.maxManifestBytes ?? TRIVY_MAX_MANIFEST_BYTES,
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
}

/** One check. Network errors resolve with error set (never throw). */
export async function checkTrivyRelease(): Promise<TrivyCheckResult> {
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
      if (await isEngineAutoUpdateEnabled()) {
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
              await appendAudit(r.ok
                ? { action: 'trivy.engine_auto_updated', targetType: 'platform', targetId: 'trivy', afterJson: { version: latest, db: r.db } }
                : { action: 'trivy.engine_auto_update_failed', targetType: 'platform', targetId: 'trivy', afterJson: { version: latest, error: r.error, childCode: r.childCode, stage: r.stage } });
            }
          } catch {}
        } catch {}
      }
    }
    return { latest, staged, updateAvailable };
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
    // It is NOT signature verification, and the row stays OPEN for that
    // reason. The manifest and the assets come from the SAME origin, so an
    // upstream that is compromised — or a GitHub account that is phished —
    // controls both halves and this check is satisfied by the attacker's own
    // digest. Closing the row properly needs a digest signed by a key this
    // repository does not currently carry (and shipping that key is a
    // deployment decision, not a code one). What follows is the honest
    // partial, and a REFUSAL is its success: an asset with no manifest entry,
    // or a digest that does not match, is never extracted and never published.
    // ------------------------------------------------------------------
    const manifestName = `trivy_${version}_checksums.txt`;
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

    const staged: Array<{ staged: string; out: string }> = [];
    for (const t of targets) {
      const assetTmp = path.join(stage, `${t.out}${t.isExe ? '.zip' : '.tar.gz'}`);
      const dl = await downloadAsset(e, `${base}/${t.asset}`, assetTmp, t.asset);
      if (!dl.ok) return await noteFailure({ ...dl, version });

      // The comparison. A MISSING entry is a refusal, not a pass: "we did not
      // look it up" and "it matched" are the two answers a naive
      // `if (expected && actual !== expected)` collapses into one, and that
      // collapse is the absence this check exists to remove.
      const expected = digests.get(t.asset);
      if (!expected) {
        try { fs.rmSync(assetTmp, { force: true }); } catch {}
        return await noteFailure({ ...fail('verify', `${t.asset}: no sha256 in ${manifestName} — refusing to extract an asset this server cannot verify`), version });
      }
      if (dl.sha256.toLowerCase() !== expected) {
        try { fs.rmSync(assetTmp, { force: true }); } catch {}
        return await noteFailure({ ...fail('verify', `${t.asset}: sha256 ${dl.sha256} does not match the release manifest (${expected}) — refusing to extract`), version });
      }

      const extractDir = path.join(stage, `x-${t.out}`);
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
      const r = await refreshDbSeed({ ...env, dir: e.dir, cacheDir: e.cacheDir, exec: e.exec, audit: e.audit, now: e.now, maxAssetBytes: e.maxAssetBytes }, claim);
      db = r.ok ? { ok: true } : { ok: false, error: r.error, childCode: r.childCode, stage: r.stage };
    }
    trivyNoteSuccess(state);
    if (!env?.backoff) await persistState(e.store);
    return { ok: true, version, db };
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
    return result;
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
 * same origin, so an upstream that is compromised controls both. The row stays
 * open for exactly that reason; see `runMirrorSync`.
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
  const meter = new Transform({
    transform(chunk: Buffer, _enc, cb) {
      seen += chunk.length;
      if (seen > e.maxAssetBytes) return cb(new Error(`exceeded the ${e.maxAssetBytes} byte cap after ${seen} bytes`));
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

/**
 * Unpack a downloaded zip into `destDir`.
 *
 * The Windows branch passes both paths as DISCRETE argv entries consumed via
 * `$args`, and the archive path goes to `-LiteralPath`. The old code interpolated
 * the paths into the PowerShell command string, so a mirror directory
 * containing a quote broke the extraction and a directory crafted to contain
 * one was a command injection into a child that runs with the server's rights.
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
      ['-NoProfile', '-NonInteractive', '-Command', 'Expand-Archive -LiteralPath $args[0] -DestinationPath $args[1] -Force', archive, destDir],
      { timeout: EXTRACT_TIMEOUT_MS },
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
