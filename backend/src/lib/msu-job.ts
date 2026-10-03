/**
 * Durable MSU fetch jobs (P2 Task 4 / BE-034).
 *
 * THE DEFECT. `POST /api/v1/lifecycle/kb-fetch/:kb` is documented and coded as
 * a 202 submission, but the handler `await`ed `startFetchJob()` — the whole
 * download, the Authenticode verify and the catalog write — and only then
 * answered. Measured against a deliberately held transfer: the request occupied
 * a handler for 20,012 ms for a 3,000 ms download, and the body it finally
 * returned was the TERMINAL snapshot (`status:'error'`, the download's own
 * failure text) with no job identity at all. On top of that, fetch state lived
 * in a process-local `Map` in lib/msu-fetch.ts, so a restart lost it and a
 * second process could not see it: "poll the job" had no job to poll.
 *
 * THE FIX. A file-backed job record beside the MSU catalog is the durable
 * identity, the durable progress, and the durable terminal state. The route
 * writes `queued`, answers immediately, and the transfer runs detached: a
 * client disconnect, a proxy timeout, or a restart of the initiating process no
 * longer loses the work. Concurrency is unchanged — the queue admits from
 * `MAX_CONCURRENT_FETCHES` and `activeFetchCount()` (the downloader's own
 * single counter), so a queued third job waits instead of being answered with a
 * synchronous "fetch pool full" error.
 *
 * WHY A FILE and not a Prisma model. The MSU store is already a file-backed
 * subsystem by design (msu-catalog.json, msu-urls.json — see the parked
 * contradiction T6-R5-07, "catalog/filesystem-only MSU upload"). The job record
 * is per-KB fetch state for that same store, it is read on the hot path of a
 * download that is already doing multi-hundred-megabyte disk I/O, and adding a
 * table would mean a migration in both schemas for a value that has to be
 * consistent with the `.part` files beside it anyway. The store is bounded and
 * every write is atomic (tmp + fsync + rename), the same discipline
 * lib/msu-urls.ts uses.
 *
 * The path comes from `msuStoreRoot()` (lib/msu-store.ts) — the ONE resolver
 * for the store, honored only under NODE_ENV=test — and is resolved PER CALL,
 * never captured in a module constant, so `VMR_TEST_MSU_ROOT` is published
 * before anything here reads it. agent/dist is never named in this file.
 */
import fs from 'node:fs';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { msuStoreRoot, msuDir } from './msu-store.js';
import {
  MAX_CONCURRENT_FETCHES,
  activeFetchCount,
  startFetchJob,
  type FetchJobSnapshot,
  type FetchStatePatch,
} from './msu-fetch.js';
import { isDirectMsuFileUrl } from './msu-egress.js';

/** Filename beside the catalog / learned-URL map. Resolved per call. */
export const MSU_JOB_STORE_FILE = 'msu-fetch-jobs.json';

/** Bounded history: the file is rewritten on every transition. */
export const MSU_JOB_MAX_RECORDS = 200;

export function msuJobStorePath(): string {
  return path.join(msuStoreRoot(), MSU_JOB_STORE_FILE);
}

export type MsuJobStatus = 'queued' | 'downloading' | 'verifying' | 'ready' | 'error';

/**
 * Durable reason codes for a job. This is the job record's machine reason, NOT
 * a second HTTP error taxonomy: lib/errors.ts owns HTTP codes/statuses and this
 * list is not derived from it, so a poller can branch on the failure without
 * parsing a message. The classifier below is the single mapping.
 */
export type MsuJobErrorCode =
  | 'KB_REQUIRED'
  | 'BAD_DOWNLOAD_URL'
  | 'POOL_FULL'
  | 'INTERRUPTED'
  | 'TIMEOUT'
  | 'DISK_RESERVED'
  | 'UPSTREAM_HTTP'
  | 'ALLOWLIST'
  | 'VERIFY_FAILED'
  | 'NO_DOWNLOAD'
  | 'DOWNLOAD_FAILED'
  | 'INTERNAL';

const ERROR_CODE_PATTERNS: ReadonlyArray<readonly [RegExp, MsuJobErrorCode]> = [
  [/download failed: HTTP/i, 'UPSTREAM_HTTP'],
  [/allowlist/i, 'ALLOWLIST'],
  [/verifier unavailable|authenticode verification failed/i, 'VERIFY_FAILED'],
  [/no direct msu download found/i, 'NO_DOWNLOAD'],
  [/disk reservation exceeded/i, 'DISK_RESERVED'],
  [/fetch pool full/i, 'POOL_FULL'],
  [/timed out|timeout|abor/i, 'TIMEOUT'],
];

/** The ONE mapping from a downloader's failure text to a durable reason code. */
export function classifyMsuJobError(message: string | null | undefined): MsuJobErrorCode {
  const text = String(message ?? '');
  for (const [pattern, code] of ERROR_CODE_PATTERNS) {
    if (pattern.test(text)) return code;
  }
  // A thrown/streamed transfer failure that matches none of the above (socket
  // hang up, truncated body, ENOSPC) is a download failure, not a mystery.
  return text ? 'DOWNLOAD_FAILED' : 'INTERNAL';
}

export interface MsuJobRecord {
  jobId: string;
  kb: string;
  status: MsuJobStatus;
  percent: number | null;
  bytes: number;
  totalBytes: number | null;
  errorCode: MsuJobErrorCode | null;
  error: string | null;
  file: string | null;
  sha256: string | null;
  downloadUrl: string | null;
  cveId: string | null;
  tenantId: string | null;
  actorId: string | null;
  /** In-flight `.part`; cleared (and the file removed) on every terminal path. */
  partFile: string | null;
  attempts: number;
  createdAt: string;
  updatedAt: string;
  startedAt: string | null;
  finishedAt: string | null;
}

export interface SubmitMsuFetchJobInput {
  kb: string;
  cveId?: string | null;
  downloadUrl?: string | null;
  tenantId?: string | null;
  actorId?: string | null;
  /** Invoked once on the terminal state, by the JOB — not by the request. */
  onSettled?: (job: MsuJobRecord) => void;
}

/** The job runner: what actually performs the transfer. */
export type MsuJobRunner = (
  job: Pick<MsuJobRecord, 'kb' | 'cveId' | 'downloadUrl'>,
  hooks: { onState: (patch: FetchStatePatch) => void },
) => Promise<FetchJobSnapshot>;

export function isMsuJobActive(job: MsuJobRecord): boolean {
  return job.status === 'queued' || job.status === 'downloading' || job.status === 'verifying';
}

// --- durable store ----------------------------------------------------------

/** Read the store FROM DISK. A module-level cache would let this pass while
 * every job was still lost on restart, which is the defect being fixed. */
export function loadMsuJobStore(): Record<string, MsuJobRecord> {
  try {
    const parsed = JSON.parse(fs.readFileSync(msuJobStorePath(), 'utf8'));
    if (!parsed || typeof parsed !== 'object') return {};
    const out: Record<string, MsuJobRecord> = {};
    for (const [jobId, raw] of Object.entries(parsed)) {
      const j = raw as MsuJobRecord;
      // Tolerate hand-edits/older shapes: keep only well-formed records rather
      // than throwing and losing the whole store.
      if (typeof jobId === 'string' && jobId && j && typeof j.kb === 'string' && typeof j.status === 'string') {
        out[jobId] = { ...blankRecord(j.kb), ...j, jobId };
      }
    }
    return out;
  } catch (e) {
    // BE-068: `{}` here is the same lie as an empty store, and this store is the
    // one the console's MSU download panel reads: an unreadable or truncated
    // `msu-fetch-jobs.json` reported "no KB has ever been downloaded" for a host
    // that may have several in flight. Worse, `saveMsuJobStore` writes whatever
    // it was handed, so a later save would overwrite the corrupt file with the
    // empty view. Report it. (The BE-034 header above is why this reads from
    // disk at all; making the read silent undid half of that.)
    //
    // A store file that is genuinely ABSENT is a different fact - a first boot -
    // and stays quiet, or every clean start would log a failure that is not one.
    const target = msuJobStorePath();
    if (fs.existsSync(target)) {
      console.warn(`[msu-job] job store UNREADABLE at ${target} - reporting zero jobs: ${String((e as any)?.message || e).slice(0, 200)}`);
    }
    return {};
  }
}

function blankRecord(kb: string): MsuJobRecord {
  const now = new Date().toISOString();
  return {
    jobId: '', kb, status: 'queued', percent: null, bytes: 0, totalBytes: null,
    errorCode: null, error: null, file: null, sha256: null, downloadUrl: null,
    cveId: null, tenantId: null, actorId: null, partFile: null, attempts: 0,
    createdAt: now, updatedAt: now, startedAt: null, finishedAt: null,
  };
}

function saveMsuJobStore(store: Record<string, MsuJobRecord>): void {
  const target = msuJobStorePath();
  const tmp = `${target}.tmp-${process.pid}`;
  fs.mkdirSync(path.dirname(target), { recursive: true });
  const fd = fs.openSync(tmp, 'w');
  try {
    fs.writeFileSync(fd, JSON.stringify(store, null, 2) + '\n');
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(tmp, target);
}

/**
 * Drop the oldest TERMINAL records past the cap. A non-terminal record is never
 * dropped: evicting a queued or running job would silently lose work, which is
 * the one thing this store exists to prevent.
 */
function boundStore(store: Record<string, MsuJobRecord>): void {
  const keys = Object.keys(store);
  if (keys.length <= MSU_JOB_MAX_RECORDS) return;
  const terminal = keys
    .filter((k) => !isMsuJobActive(store[k]))
    .sort((a, b) => String(store[a].finishedAt ?? store[a].updatedAt).localeCompare(String(store[b].finishedAt ?? store[b].updatedAt)));
  let excess = keys.length - MSU_JOB_MAX_RECORDS;
  for (const k of terminal) {
    if (excess <= 0) break;
    delete store[k];
    excess -= 1;
  }
}

/** Read-modify-write against the file. Single-threaded, so no locking. */
function mutate<T>(fn: (store: Record<string, MsuJobRecord>) => T): T {
  const store = loadMsuJobStore();
  const out = fn(store);
  boundStore(store);
  saveMsuJobStore(store);
  return out;
}

function patchJob(jobId: string, patch: Partial<MsuJobRecord>): MsuJobRecord | null {
  return mutate((store) => {
    const current = store[jobId];
    if (!current) return null; // forgotten mid-flight: nothing to update
    const next: MsuJobRecord = { ...current, ...patch, updatedAt: new Date().toISOString() };
    store[jobId] = next;
    return next;
  });
}

export function getMsuJob(jobId: string): MsuJobRecord | null {
  if (!jobId) return null;
  return loadMsuJobStore()[jobId] ?? null;
}

/** Newest job for a KB (creation order, ties broken by id). */
export function latestMsuJobForKb(kb: string): MsuJobRecord | null {
  const digits = String(kb ?? '').replace(/^kb/i, '').replace(/\D/g, '');
  if (!digits) return null;
  const all = Object.values(loadMsuJobStore()).filter((j) => j.kb === digits);
  if (!all.length) return null;
  return all.sort((a, b) => (a.createdAt === b.createdAt ? a.jobId.localeCompare(b.jobId) : a.createdAt.localeCompare(b.createdAt))).pop() ?? null;
}

export function activeMsuJobCount(): number {
  return Object.values(loadMsuJobStore()).filter(isMsuJobActive).length;
}

export function forgetMsuJob(jobId: string): boolean {
  return mutate((store) => {
    if (!store[jobId]) return false;
    delete store[jobId];
    return true;
  });
}

// --- temp-file reclamation --------------------------------------------------

/**
 * Delete a job's `.part` file. CONTAINMENT IS THE POINT: the path is only ever
 * unlinked when it resolves inside the MSU store and carries the `.part`
 * suffix, so a hand-edited or hostile store cannot turn terminal cleanup into
 * an arbitrary delete of operator files.
 */
function reclaimPartFile(partFile: string | null | undefined): boolean {
  if (!partFile || !partFile.endsWith('.part')) return false;
  const root = path.resolve(msuDir());
  const target = path.resolve(partFile);
  if (target !== root && !target.startsWith(root + path.sep)) return false;
  try {
    fs.unlinkSync(target);
    return true;
  } catch {
    return false; // already renamed into the store, or gone
  }
}

// --- queue ------------------------------------------------------------------

/** Settle hooks are per-process and per-submission (the route owns its audit
 * closure); they are deliberately NOT persisted — the JSON file holds data
 * only, so a hand-edit can never inject a callable. */
const settleHooks = new Map<string, (job: MsuJobRecord) => void>();

/** Jobs this process has started and not yet settled. */
let pumpActive = 0;

const productionRunner: MsuJobRunner = (job, hooks) =>
  startFetchJob(job.kb, {
    cveId: job.cveId ?? undefined,
    downloadUrl: job.downloadUrl ?? undefined,
    onState: hooks.onState,
  });

let runner: MsuJobRunner = productionRunner;

/**
 * TEST-ONLY seam: point the queue at a fake runner so admission, the progress
 * channel, the terminal settle and the boot reconcile can be exercised with a
 * delayed downloader and no network egress. Guarded by VITEST and refused
 * elsewhere, exactly like msu-egress.__setAllowlistForTests, so production
 * cannot be wired to a runner that downloads nothing.
 */
export function __setMsuJobRunnerForTests(next: MsuJobRunner | null): void {
  if (!process.env.VITEST) throw new Error('__setMsuJobRunnerForTests is vitest-only (refusing to disarm the MSU fetch runner outside tests)');
  runner = next ?? productionRunner;
}

/** Drop in-memory queue state. TESTS ONLY (guarded, like the runner seam). */
export function __resetMsuJobQueueForTests(): void {
  if (!process.env.VITEST) throw new Error('__resetMsuJobQueueForTests is vitest-only');
  pumpActive = 0;
  settleHooks.clear();
}

/** The job statuses. `FetchStatus` also has `idle`, which is NOT a job state. */
const JOB_STATUSES: readonly MsuJobStatus[] = ['queued', 'downloading', 'verifying', 'ready', 'error'];

function applyState(jobId: string, patch: FetchStatePatch): void {
  // The runner reports `FetchStatus`, which carries an `idle` the job record
  // does not have. Narrow it rather than widening the record's vocabulary.
  const status = patch.status && (JOB_STATUSES as readonly string[]).includes(patch.status) ? (patch.status as MsuJobStatus) : undefined;
  patchJob(jobId, {
    ...(status ? { status } : {}),
    ...(typeof patch.bytes === 'number' ? { bytes: patch.bytes } : {}),
    ...(patch.totalBytes !== undefined ? { totalBytes: patch.totalBytes } : {}),
    ...(patch.percent !== undefined ? { percent: patch.percent } : {}),
    ...(patch.partFile !== undefined ? { partFile: patch.partFile } : {}),
  });
}

function settle(jobId: string, snapshot: FetchJobSnapshot, fallbackError?: Error): void {
  // Read the in-flight temp path BEFORE the record is overwritten: the settle
  // patch clears it, and a transfer that died mid-body leaves a .part that
  // nothing else knows about.
  const priorPart = getMsuJob(jobId)?.partFile ?? null;
  const message = snapshot.status === 'error'
    ? String(snapshot.error ?? fallbackError?.message ?? 'MSU fetch failed').slice(0, 500)
    : null;
  const finished = patchJob(jobId, snapshot.status === 'ready'
    ? {
        status: 'ready', percent: 100, bytes: snapshot.bytes, totalBytes: snapshot.totalBytes,
        errorCode: null, error: null, file: snapshot.file ?? null, sha256: snapshot.sha256 ?? null,
        partFile: null, finishedAt: new Date().toISOString(),
      }
    : {
        status: 'error', percent: null, bytes: snapshot.bytes, totalBytes: snapshot.totalBytes,
        errorCode: classifyMsuJobError(message), error: message, file: null, sha256: null,
        partFile: null, finishedAt: new Date().toISOString(),
      });
  pumpActive = Math.max(0, pumpActive - 1);
  if (!finished) return;
  // Every terminal path reclaims the in-flight temp file, so a job that dies
  // mid-body cannot leave a .part that only the boot sweep would ever find.
  reclaimPartFile(priorPart);
  const hook = settleHooks.get(jobId);
  settleHooks.delete(jobId);
  try { hook?.(finished); } catch { /* the owner's own failure must not wedge the queue */ }
}

/**
 * Admit queued jobs while the process has a free download slot. The cap is the
 * downloader's own `MAX_CONCURRENT_FETCHES`, read together with its live
 * `activeFetchCount()`: a direct `startFetchJob` caller (the integration suite,
 * the CLI) takes a slot too, and `max()` keeps a queue admission and a direct
 * call from together exceeding the limit.
 */
function pump(): void {
  for (;;) {
    if (Math.max(pumpActive, activeFetchCount()) >= MAX_CONCURRENT_FETCHES) return;
    const store = loadMsuJobStore();
    const next = Object.values(store)
      .filter((j) => j.status === 'queued')
      .sort((a, b) => a.createdAt.localeCompare(b.createdAt) || a.jobId.localeCompare(b.jobId))[0];
    if (!next) return;
    const started = patchJob(next.jobId, {
      status: 'downloading',
      startedAt: next.startedAt ?? new Date().toISOString(),
      attempts: next.attempts + 1,
    });
    if (!started) continue; // raced with a forget; re-read
    pumpActive += 1;
    const jobId = started.jobId;
    void runner(
      { kb: started.kb, cveId: started.cveId, downloadUrl: started.downloadUrl },
      { onState: (patch) => applyState(jobId, patch) },
    )
      .then((snap) => settle(jobId, snap))
      .catch((e: unknown) => settle(jobId, {
        kb: started.kb, status: 'error', percent: null, bytes: 0, totalBytes: null,
        error: e instanceof Error ? e.message : String(e),
      }, e instanceof Error ? e : undefined))
      .finally(() => pump());
  }
}

/**
 * Accept a fetch as a durable queued job and start it in the background.
 * SYNCHRONOUS on purpose: the accepted snapshot is written and returned before
 * any byte moves, so the caller answers 202 without ever holding a request
 * handler for the length of a transfer.
 */
export function submitMsuFetchJob(input: SubmitMsuFetchJobInput): MsuJobRecord {
  const kb = String(input.kb ?? '').replace(/^kb/i, '').replace(/\D/g, '');
  if (!kb) throw new Error('KB number required');
  const downloadUrl = input.downloadUrl ? String(input.downloadUrl) : null;
  // Same gate the route applies, repeated here so a non-route caller cannot
  // enqueue a download the egress allowlist would refuse mid-transfer.
  if (downloadUrl && !isDirectMsuFileUrl(downloadUrl)) {
    throw new Error('downloadUrl must be a direct https .msu file link on the Microsoft CDN allowlist');
  }
  const record: MsuJobRecord = {
    ...blankRecord(kb),
    jobId: `msufetch-${randomUUID()}`,
    downloadUrl,
    cveId: input.cveId ? String(input.cveId) : null,
    tenantId: input.tenantId ?? null,
    actorId: input.actorId ?? null,
  };
  mutate((store) => { store[record.jobId] = record; });
  if (input.onSettled) settleHooks.set(record.jobId, input.onSettled);
  pump();
  return { ...record };
}

/**
 * Reconcile the store with reality at boot: a transfer that was mid-download
 * when the process died is INTERRUPTED (terminal, its .part reclaimed — the
 * half file is unusable and must not masquerade as a download in progress), and
 * a job that was merely queued is admitted. This is the durable half of the
 * contract: a queued job submitted before a restart still runs after it.
 */
export function reconcileMsuJobs(): { requeued: number; interrupted: number } {
  const store = loadMsuJobStore();
  let requeued = 0;
  let interrupted = 0;
  for (const job of Object.values(store)) {
    if (job.status === 'downloading' || job.status === 'verifying') {
      reclaimPartFile(job.partFile);
      store[job.jobId] = {
        ...job,
        status: 'error',
        percent: null,
        errorCode: 'INTERRUPTED',
        error: 'fetch interrupted by a server restart — submit the fetch again',
        partFile: null,
        finishedAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
      };
      interrupted += 1;
    } else if (job.status === 'queued') {
      requeued += 1;
    }
  }
  if (interrupted) { boundStore(store); saveMsuJobStore(store); }
  if (requeued) pump();
  return { requeued, interrupted };
}

// Same side-effect pattern as lib/msu-fetch.ts's sweepMsuTempFiles(): the boot
// that can lose a transfer is the boot that reconciles the queue.
reconcileMsuJobs();
