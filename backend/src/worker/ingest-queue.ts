// Async inventory ingest queue.
//
// POST /api/v1/agents/:id/inventory used to run the entire ingest inline
// (software upsert + alias-correlation over thousands of packages + trivy
// ingest + resolvers), so real agent scans blocked 80-330s and concurrent
// big POSTs exhausted the Prisma pool (P2024). The route now zod-validates,
// cheap-checks device existence, persists the payload to
// backend/data/ingest-queue/<jobId>.json, journals the job id, and returns
// 202 immediately. This worker drains the backlog with low concurrency
// (pool-safe) and exponential-backoff retries.
//
// Durability: every state transition appends one JSON line to
// backend/data/ingest-queue/journal.jsonl. At worker start replayJournal()
// rebuilds the pending set from on-disk files, so jobs survive a backend
// restart. A job that fails INGEST_MAX_ATTEMPTS times gets a dead-letter
// journal entry and is never retried (no infinite loop).
//
// JOURNAL BEFORE STATE, ALWAYS. Every transition appends its journal line
// BEFORE the record that line describes becomes visible, because the journal is
// what recovery trusts. Publishing state first leaves a window in which the
// record says `dead` while the durable trail has no `dead` event at all, and
// that dead-letter can then never be accounted for. `claimed` follows the same
// rule: the claim is journalled before the record turns `processing`.
//
// OWNERSHIP ACROSS PROCESSES. The queue is a shared directory, so the claim
// that matters is a file lease, not a Set: see worker/ingest-lease.ts for the
// protocol and the supported topologies. Two consequences inside this file, both
// required and neither optional:
//   * A tick requeues a `processing` job only when there is POSITIVE evidence
//     that no live owner exists (no lease file, or a parsed lease past its
//     expiry). A live lease in another process is never requeued — not by the
//     tick's sweep and not by replayJournal(), which otherwise hands the second
//     booting process the first one's in-flight job.
//   * A worker that discovers it lost its lease publishes NOTHING: no terminal
//     journal line, no record write. Otherwise a displaced owner appends a
//     second terminal event for a job another owner already finished, or
//     resurrects a payload file the journal already sealed terminal.
//
// Startup self-scheduling at the bottom mirrors worker/slaChecker.ts
// (env-gated interval on import). Disabled under NODE_ENV=test so suites can
// drive startIngestWorker() directly with injected timing.
import crypto from 'node:crypto';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import pino from 'pino';
import {
  acquireIngestLease,
  ingestLeaseHeartbeatMs,
  ingestLeaseOrphanMs,
  ingestLeasesEnabled,
  inspectIngestLease,
  ownsIngestLease,
  releaseIngestLease,
  renewIngestLease,
  sweepOrphanLeases,
  type IngestLeaseRecord,
} from './ingest-lease.js';

const logger = pino({ level: process.env.LOG_LEVEL || 'info' });

// Max processing attempts per job (initial try + retries), then dead-letter.
export const INGEST_MAX_ATTEMPTS = 3;

function retryBaseMs(): number {
  const raw = parseInt(process.env.VMR_INGEST_RETRY_BASE_MS || '', 10);
  return Number.isFinite(raw) && raw > 0 ? raw : 1000;
}

// Queue root. VMR_INGEST_QUEUE_DIR overrides for tests; the default is the
// persistent backend/data/ingest-queue directory (survives restarts).
// Resolved lazily per call so tests can point it at a scratch dir.
export function ingestQueueDir(): string {
  const override = (process.env.VMR_INGEST_QUEUE_DIR || '').trim();
  if (override) return path.resolve(override);
  return path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../data/ingest-queue');
}

function journalPath(): string {
  return path.join(ingestQueueDir(), 'journal.jsonl');
}

export interface IngestJobRecord {
  jobId: string;
  deviceId: string;
  body: any;
  attempts: number;
  status: 'pending' | 'processing' | 'done' | 'dead';
  nextRunAt: number;
  createdAt: string;
  updatedAt: string;
  lastError: string | null;
}

function ensureDir(): void {
  fs.mkdirSync(ingestQueueDir(), { recursive: true });
}

// P0 fix: the request hot path (enqueueIngestJob, awaited before the 202
// ack) must never block the event loop serializing+writing a ~23MB payload
// synchronously — concurrent fleet check-ins serialized behind it. Async
// variants below; the sync versions stay for the background worker tick and
// the sync test-facing helpers (unchanged signatures).
async function ensureDirAsync(): Promise<void> {
  await fsp.mkdir(ingestQueueDir(), { recursive: true });
}

async function appendJournalAsync(entry: Record<string, any>): Promise<void> {
  await ensureDirAsync();
  const line = JSON.stringify({ at: new Date().toISOString(), ...entry });
  await fsp.appendFile(journalPath(), line + '\n', 'utf8');
}

async function writeJobFileAsync(job: IngestJobRecord): Promise<void> {
  await ensureDirAsync();
  job.updatedAt = new Date().toISOString();
  await fsp.writeFile(jobPath(job.jobId), JSON.stringify(job), 'utf8');
}

function jobPath(jobId: string): string {
  return path.join(ingestQueueDir(), jobId + '.json');
}

function appendJournal(entry: Record<string, any>): void {
  ensureDir();
  const line = JSON.stringify({ at: new Date().toISOString(), ...entry });
  fs.appendFileSync(journalPath(), line + '\n', 'utf8');
}

function readJobFile(jobId: string): IngestJobRecord | null {
  try {
    const raw = fs.readFileSync(jobPath(jobId), 'utf8');
    return JSON.parse(raw) as IngestJobRecord;
  } catch {
    return null;
  }
}

function writeJobFile(job: IngestJobRecord): void {
  ensureDir();
  job.updatedAt = new Date().toISOString();
  fs.writeFileSync(jobPath(job.jobId), JSON.stringify(job), 'utf8');
}

export function newIngestJobId(): string {
  try {
    return 'ing_' + crypto.randomUUID().replace(/-/g, '').slice(0, 16);
  } catch {
    return 'ing_' + crypto.randomBytes(8).toString('hex');
  }
}

// Enqueue one already-validated inventory payload. Fast by design:
// filesystem writes only, no DB work — and fully async so the request path
// never blocks the event loop on a ~23MB payload. Returns the job id.
export async function enqueueIngestJob(deviceId: string, body: any): Promise<string> {
  const jobId = newIngestJobId();
  const now = new Date().toISOString();
  const job: IngestJobRecord = {
    jobId,
    deviceId,
    body,
    attempts: 0,
    status: 'pending',
    nextRunAt: 0,
    createdAt: now,
    updatedAt: now,
    lastError: null,
  };
  await writeJobFileAsync(job);
  await appendJournalAsync({ event: 'enqueued', jobId, deviceId });
  return jobId;
}

export function getIngestJob(jobId: string): IngestJobRecord | null {
  return readJobFile(jobId);
}

// Operational cleanup for a terminal (done/dead) job file. The journal keeps
// the history; this only removes the payload file. TTL GC: dead files older
// than 7d are purged by gcIngestQueue() to prevent disk leak.
export function deleteIngestJob(jobId: string): boolean {
  // The lease goes with the job: a leftover lease for a deleted job would make
  // the orphan sweep wait out the full orphan window before reclaiming the
  // next id that happened to be enqueued afterwards.
  try { fs.unlinkSync(path.join(ingestQueueDir(), jobId + '.lease')); } catch {}
  try {
    fs.unlinkSync(jobPath(jobId));
    return true;
  } catch {
    return false;
  }
}

// GC: purge dead/done payload leftovers + rotate journal >10MB. Runs hourly.
const JOURNAL_MAX_BYTES = 10 * 1024 * 1024;
const DEAD_TTL_MS = 7 * 24 * 3600 * 1000;
export function gcIngestQueue(now: number = Date.now()): { purged: number; rotated: boolean } {
  let purged = 0;
  try {
    const dir = ingestQueueDir();
    const files = fs.readdirSync(dir);
    for (const f of files) {
      if (!f.endsWith('.json')) continue;
      const job = readJobFile(f.slice(0, -'.json'.length));
      if (!job) { try { fs.unlinkSync(path.join(dir, f)); purged++; } catch {} continue; }
      if ((job.status === 'dead' || (job as any).status === 'done') && (job as any).updatedAt) {
        try {
          const t = new Date((job as any).updatedAt).getTime();
          if (Number.isFinite(t) && now - t > DEAD_TTL_MS) { fs.unlinkSync(jobPath(job.jobId)); purged++; }
        } catch {}
      } else if (job.status === 'dead' && !((job as any).updatedAt)) {
        // Legacy dead without timestamp: check file mtime
        try {
          const st = fs.statSync(jobPath(job.jobId));
          if (now - st.mtimeMs > DEAD_TTL_MS) { fs.unlinkSync(jobPath(job.jobId)); purged++; }
        } catch {}
      }
    }
    // Journal rotation
    let rotated = false;
    try {
      const jp = journalPath();
      const st = fs.statSync(jp);
      if (st.size > JOURNAL_MAX_BYTES) {
        fs.renameSync(jp, jp + `.${new Date().toISOString().slice(0,10)}.bak`);
        rotated = true;
      }
    } catch {}
    // Lease files for jobs that no longer exist (or that were abandoned past
    // the orphan window) are pure disk leak otherwise.
    sweepOrphanLeases(dir, now);
    return { purged, rotated };
  } catch { return { purged, rotated: false }; }
}

// Parsed journal entries (oldest first), optionally filtered to one job.
export function readJournalEntries(jobId?: string): any[] {
  const out: any[] = [];
  let raw = '';
  try {
    raw = fs.readFileSync(journalPath(), 'utf8');
  } catch {
    return out;
  }
  for (const line of raw.split('\n')) {
    const t = line.trim();
    if (!t) continue;
    try {
      const e = JSON.parse(t);
      if (jobId && e?.jobId !== jobId) continue;
      out.push(e);
    } catch {
      // Skip a corrupt journal line, never fail the worker on it.
    }
  }
  return out;
}

// One directory enumeration per tick. The stranded-job sweep needs the
// `processing` records too, not just the pending ones, so the tick enumerates
// ONCE: this is the only O(files) operation the worker performs and it runs
// every poll. `listPendingJobs` keeps its old contract on top of it.
export interface QueueScan {
  /** Every readable job record, oldest first. */
  jobs: IngestJobRecord[];
  /** Processable now: pending with the retry backoff already elapsed. */
  pending: IngestJobRecord[];
}

function scanQueue(now: number = Date.now()): QueueScan {
  let files: string[] = [];
  try {
    files = fs.readdirSync(ingestQueueDir());
  } catch {
    return { jobs: [], pending: [] };
  }
  const jobs: IngestJobRecord[] = [];
  for (const f of files) {
    // A lease file is not a job file. Skipping it by suffix is what keeps it
    // out of every job scan, here and in gcIngestQueue.
    if (!f.endsWith('.json')) continue;
    const job = readJobFile(f.slice(0, -'.json'.length));
    if (!job) continue;
    jobs.push(job);
  }
  jobs.sort((a, b) => String(a.createdAt).localeCompare(String(b.createdAt)));
  const pending = jobs.filter((j) => j.status === 'pending' && !(j.nextRunAt && j.nextRunAt > now));
  return { jobs, pending };
}

// Pending jobs oldest-first. On-disk files are the source of truth so a
// restart loses nothing. Eligible = pending with backoff already elapsed.
export function listPendingJobs(now: number = Date.now()): IngestJobRecord[] {
  return scanQueue(now).pending;
}

// --- Cross-process ownership ------------------------------------------------
// Job ids this process holds a lease on RIGHT NOW. Two jobs use it: the tick's
// sweep must never call a job we are already processing stranded (a blocked
// event loop long enough to miss a heartbeat is precisely when that check runs,
// and re-running our own in-flight job is the one double-run a sweep can cause
// from the inside), and replayJournal() must not requeue what we are working on.
const heldIngestLeases = new Map<string, string>();

/** Held, unexpired, not ours: positive evidence that ANOTHER process is working. */
function liveLeaseOwner(jobId: string, now: number): string | null {
  if (heldIngestLeases.has(jobId)) return null;
  if (!ingestLeasesEnabled()) return null;
  const read = inspectIngestLease(jobId, ingestQueueDir(), now);
  if (read.state === 'held' && read.record.expiresAt > now) return read.record.owner;
  // An unreadable lease is NOT evidence of a finished owner: it may be a
  // create or renewal cut short, so treat it as "assume an owner exists".
  if (read.state === 'unreadable' && read.ageMs < ingestLeaseOrphanMs(now)) return 'unknown';
  return null;
}

/** Why a `processing` record is being requeued. Journals the evidence. */
function strandedReason(jobId: string, now: number): string {
  if (!ingestLeasesEnabled()) return 'leases disabled';
  const read = inspectIngestLease(jobId, ingestQueueDir(), now);
  if (read.state === 'free') return 'lease released';
  if (read.state === 'unreadable') return 'lease unreadable past orphan window';
  return 'lease expired';
}

/**
 * Crash recovery, bounded: a `processing` job whose owner is provably gone goes
 * back to `pending` so any worker sharing the directory can pick it up. Proving
 * the owner is gone requires POSITIVE evidence — no lease file at all, or a
 * parsed lease past its expiry. A live lease (or one too fresh to call
 * abandoned) is left strictly alone. Returns how many were requeued.
 */
function requeueStrandedJobs(scan: QueueScan, now: number): number {
  if (!ingestLeasesEnabled()) return 0;
  let requeued = 0;
  for (const job of scan.jobs) {
    if (job.status !== 'processing') continue;
    if (heldIngestLeases.has(job.jobId)) continue;
    if (liveLeaseOwner(job.jobId, now)) continue;
    // Journal first, then publish the state (see the header).
    appendJournal({
      event: 'requeued',
      jobId: job.jobId,
      deviceId: job.deviceId,
      reason: strandedReason(job.jobId, now),
    });
    job.status = 'pending';
    job.lastError = 'ingest worker lease expired during processing';
    writeJobFile(job);
    requeued++;
  }
  return requeued;
}

// Replay durability state at worker start (crash recovery): a job left in
// `processing` by a process that is GONE goes back to `pending`; journal-enqueued
// ids with no terminal done/dead entry but a missing payload file are sealed
// with a dead-letter entry (the file is written before the journal, so this
// only happens on operator deletion). Returns resurrected job count.
//
// A `processing` record with a LIVE lease belongs to another process that is
// still working, and this function must leave it alone. That case is not
// hypothetical: replayJournal() runs at every worker start, so on a shared queue
// the second process to boot would requeue the first process's in-flight job
// and then claim it on its very next poll — the double ingest the lease exists
// to prevent. The tick's sweep requeues the job later, and only if that owner
// stops renewing.
export function replayJournal(now: number = Date.now()): number {
  ensureDir();
  const dir = ingestQueueDir();
  let resurrected = 0;
  let files: string[] = [];
  try {
    files = fs.readdirSync(dir);
  } catch {
    files = [];
  }
  for (const f of files) {
    if (!f.endsWith('.json')) continue;
    const job = readJobFile(f.slice(0, -'.json'.length));
    if (job && job.status === 'processing') {
      if (heldIngestLeases.has(job.jobId)) continue;
      const owner = liveLeaseOwner(job.jobId, now);
      if (owner) continue;
      // Journal first, then publish the state (see the header).
      appendJournal({
        event: 'requeued',
        jobId: job.jobId,
        deviceId: job.deviceId,
        reason: strandedReason(job.jobId, now),
      });
      job.status = 'pending';
      job.lastError = 'worker restart during processing';
      writeJobFile(job);
      resurrected++;
    }
  }
  const entries = readJournalEntries();
  const terminal = new Set<string>();
  const enqueued: string[] = [];
  for (const e of entries) {
    if (!e || typeof e.jobId !== 'string') continue;
    if (e.event === 'done' || e.event === 'dead') terminal.add(e.jobId);
    else if (e.event === 'enqueued') enqueued.push(e.jobId);
  }
  for (const jobId of enqueued) {
    if (terminal.has(jobId)) continue;
    if (readJobFile(jobId)) continue;
    appendJournal({ event: 'dead', jobId, error: 'payload file missing at replay' });
  }
  if (resurrected) logger.info({ resurrected }, 'Ingest queue replayed journal');
  return resurrected;
}

// The processor the tick runs for a claimed job. Production leaves this null and
// takes the inventory pipeline below. It is injectable so the queue's OWNERSHIP
// contract — the part that is genuinely multi-process — is provable without a
// database or the whole application booting; see ingest-multi-process.test.ts.
// It is a seam, not a feature: nothing outside a test sets it.
export type IngestJobProcessor = (job: IngestJobRecord) => Promise<unknown>;
let ingestProcessor: IngestJobProcessor | null = null;

/** Renewal loop for one in-flight job. Returns the timer plus a loss latch. */
function startLeaseHeartbeat(jobId: string, lease: IngestLeaseRecord, dir: string): { lost: () => boolean; stop: () => void } {
  let lost = false;
  const timer = setInterval(() => {
    if (lost) return;
    if (!renewIngestLease(lease, { dir })) {
      lost = true;
      logger.warn({ jobId, owner: lease.owner }, 'Ingest job lease lost to another worker');
    }
  }, ingestLeaseHeartbeatMs());
  try { (timer as any).unref?.(); } catch {}
  return { lost: () => lost, stop: () => clearInterval(timer) };
}

/**
 * Ownership gate for publishing a terminal outcome. A worker that lost its lease
 * must write NOTHING — no journal line, no record — because the job now belongs
 * to another owner. Publishing anyway is how one job ends up with two terminal
 * events (the journal's own terminal scan, and the status endpoint that answers
 * from the last journal line, then report a dead-lettered job that actually
 * completed), and how a record the journal already sealed terminal reappears as
 * `pending` and runs all over again.
 */
function stillOwnsJob(job: IngestJobRecord, lease: IngestLeaseRecord | null, dir: string): boolean {
  if (!lease) return true;
  return ownsIngestLease(lease, dir);
}

async function processOneJob(job: IngestJobRecord, lease: IngestLeaseRecord | null, dir: string): Promise<void> {
  // Journal the claim BEFORE publishing the processing state, for the same
  // reason the terminal transitions journal first.
  await appendJournalAsync({
    event: 'claimed',
    jobId: job.jobId,
    deviceId: job.deviceId,
    owner: lease ? lease.owner : null,
  });
  job.status = 'processing';
  await writeJobFileAsync(job);
  const heartbeat = lease ? startLeaseHeartbeat(job.jobId, lease, dir) : null;
  try {
    // Dynamic import: the inventory route dynamically imports this module for
    // enqueue, so a static import back would be a module cycle.
    const result = ingestProcessor
      ? await ingestProcessor(job)
      : await (await import('../modules/inventory/routes.js')).processInventoryJob(job.deviceId, job.body);
    // Null = unknown device (deleted mid-flight): a failure for retry/dead
    // accounting, never a silent success.
    if (result == null) throw new Error('device not found: ' + String(job.deviceId));
    if (heartbeat?.lost() || !stillOwnsJob(job, lease, dir)) {
      // Another owner took this job while we were ingesting it. Its outcome is
      // the one that counts; ours is dropped rather than published over it.
      logger.warn({ jobId: job.jobId, deviceId: job.deviceId }, 'Ingest job result discarded: lease no longer held');
      return;
    }
    // Journal BEFORE mutating the record. The journal is what replay recovery
    // trusts (see the terminal-event scan in recoverIngestState), so publishing
    // the state first leaves a window where the record says 'dead' and the
    // durable trail has no 'dead' event at all. A crash there loses the
    // dead-letter permanently and the job can never be accounted for.
    await appendJournalAsync({ event: 'done', jobId: job.jobId, deviceId: job.deviceId });
    try {
      await fsp.unlink(jobPath(job.jobId));
    } catch {
      // Already removed, nothing to do.
    }
  } catch (err) {
    if (heartbeat?.lost() || !stillOwnsJob(job, lease, dir)) {
      // A failure the new owner will account for in its own attempt counter.
      // Journalling ours would add a second terminal event for one job.
      logger.warn({ jobId: job.jobId, deviceId: job.deviceId, error: String((err as any)?.message || err).slice(0, 200) }, 'Ingest job failure discarded: lease no longer held');
      return;
    }
    const attempts = (job.attempts || 0) + 1;
    const message = String((err as any)?.message || err).slice(0, 300);
    if (attempts >= INGEST_MAX_ATTEMPTS) {
      job.attempts = attempts;
      job.status = 'dead';
      job.lastError = message;
      // Journal first, then publish the state (see above).
      await appendJournalAsync({ event: 'dead', jobId: job.jobId, deviceId: job.deviceId, attempts, error: message });
      await writeJobFileAsync(job);
      logger.warn({ jobId: job.jobId, deviceId: job.deviceId, attempts, error: message }, 'Ingest job dead-lettered');
    } else {
      const delay = Math.min(30000, retryBaseMs() * 2 ** (attempts - 1));
      job.attempts = attempts;
      job.status = 'pending';
      job.nextRunAt = Date.now() + delay;
      job.lastError = message;
      // Journal first, then publish the state (see above).
      await appendJournalAsync({ event: 'failed', jobId: job.jobId, deviceId: job.deviceId, attempts, nextRunAt: job.nextRunAt, error: message });
      await writeJobFileAsync(job);
      logger.warn({ jobId: job.jobId, deviceId: job.deviceId, attempts, nextRunAt: job.nextRunAt }, 'Ingest job failed, retry scheduled');
    }
  } finally {
    heartbeat?.stop();
  }
}

let ingestTimer: any = null;
// The hourly GC interval is a module field, not a local of startIngestWorker:
// stopIngestWorker() has to be able to clear it, and a local could not be
// reached (the old code left it running for the life of the process).
let gcTimerHandle: any = null;
let ingestActive = 0;
let ingestConcurrency = 1;

// Per-device in-flight claims: two pending jobs for ONE device (an agent
// retrying a ~23MB inventory POST while the first job still processes —
// near-certain with a 2s poll vs multi-second processing) must not run
// processInventoryJob concurrently: the trigger dedup (findFirst open task
// -> create) races to duplicate remediation tasks and stale-resolution sets
// interleave. Claim check+set runs synchronously (no await between), so a
// same-tick batch mate and a later overlapping tick both see the claim.
// Key falls back to jobId when deviceId is empty (never stall a job).
//
// This Set is now ONLY A FAST FILTER for this process. It is what keeps two jobs
// of one device apart inside one worker; it says nothing about any other
// process, and worker/ingest-lease.ts is what holds the line across processes.
// The two compose: filter locally (free, no I/O), then take the file lease.
const ingestInFlightDevices = new Set<string>();
export function tryClaimIngestDevice(deviceId: string): boolean {
  const key = deviceId || '';
  if (!key || ingestInFlightDevices.has(key)) return false;
  ingestInFlightDevices.add(key);
  return true;
}
export function releaseIngestDevice(deviceId: string): void {
  if (deviceId) ingestInFlightDevices.delete(deviceId);
}

export interface IngestTickResult {
  /** Job records found in the shared directory. */
  scanned: number;
  /** Processable now (pending, backoff elapsed). */
  pending: number;
  /** Jobs this tick took a lease on. */
  claimed: number;
  /** Jobs skipped because another worker holds their lease. */
  heldElsewhere: number;
  /** Stranded `processing` jobs this tick requeued (crash recovery). */
  requeued: number;
  /** Local same-device filter rejections. */
  busyDevice: number;
}

const EMPTY_TICK: IngestTickResult = { scanned: 0, pending: 0, claimed: 0, heldElsewhere: 0, requeued: 0, busyDevice: 0 };

// One poll. Exported because a single tick is the unit an operator (or a test)
// drives when a shared queue has to be observed rather than inferred.
//
// `now` is ONE clock for the whole tick — the scan, the stranded-job sweep, the
// backoff recheck and the lease claim. Letting those read different clocks
// would let the sweep decide a lease has expired and then have the claim refuse
// the very job the sweep just freed. Production always passes the real clock.
export async function runIngestTick(opts: { now?: number } = {}): Promise<IngestTickResult> {
  if (ingestActive >= ingestConcurrency) return { ...EMPTY_TICK };
  const dir = ingestQueueDir();
  const now = opts.now ?? Date.now();
  // Crash recovery FIRST, from the same enumeration: a job whose owner died
  // mid-ingest is requeued here, and is claimed on the NEXT poll (the batch was
  // chosen before the sweep ran; re-scanning here would double the only
  // O(files) operation the worker performs).
  const scan = scanQueue(now);
  const result: IngestTickResult = { ...EMPTY_TICK, scanned: scan.jobs.length, pending: scan.pending.length };
  result.requeued = requeueStrandedJobs(scan, now);
  if (!scan.pending.length) return result;
  const batch = scan.pending.slice(0, Math.max(1, ingestConcurrency - ingestActive));
  // Parallel batch up to the pool limit (default 4, env INGEST_CONCURRENCY):
  // jobs are independent devices; serial drain stalled fleet check-ins.
  // Same-device mates wait via the claim above (dedup stays race-free).
  await Promise.all(batch.map(async (job) => {
    // Re-read: a concurrent tick may have taken it first.
    const fresh = readJobFile(job.jobId);
    if (!fresh || fresh.status !== 'pending') return;
    if (fresh.nextRunAt && fresh.nextRunAt > now) return;
    const key = fresh.deviceId || fresh.jobId;
    if (!tryClaimIngestDevice(key)) { result.busyDevice++; return; }
    // Cross-process claim. Authoritative: `pending` on disk only means nobody
    // has PUBLISHED a claim yet, and with a shared directory another process
    // may be a microsecond behind us in publishing its own.
    let lease: IngestLeaseRecord | null = null;
    if (ingestLeasesEnabled()) {
      lease = acquireIngestLease(fresh.jobId, { dir, now });
      if (!lease) {
        // Held elsewhere (or the filesystem refused the claim). Both leave the
        // job exactly as it was: the local device claim is given straight back.
        result.heldElsewhere++;
        releaseIngestDevice(key);
        return;
      }
      heldIngestLeases.set(fresh.jobId, lease.owner);
    }
    result.claimed++;
    ingestActive++;
    try {
      await processOneJob(fresh, lease, dir);
    } finally {
      ingestActive--;
      releaseIngestDevice(key);
      if (lease) {
        heldIngestLeases.delete(fresh.jobId);
        // Release LAST, after the outcome is durable. Releasing first would
        // let the next poller start the same job while this one was still
        // writing its terminal journal line.
        releaseIngestLease(lease, { dir });
      }
    }
  }));
  return result;
}

// Backwards-compatible alias for the interval's callback.
const ingestTick = (): Promise<IngestTickResult> => runIngestTick();

function defaultIngestConcurrency(): number {
  const raw = parseInt(process.env.INGEST_CONCURRENCY || '', 10);
  if (Number.isFinite(raw) && raw >= 1 && raw <= 16) return raw;
  return 4;
}

export function startIngestWorker(opts: { concurrency?: number; pollMs?: number; process?: IngestJobProcessor } = {}): { stop: () => void } {
  ingestConcurrency = Math.max(1, opts.concurrency ?? defaultIngestConcurrency());
  const pollMs = opts.pollMs ?? 2000;
  if (opts.process) ingestProcessor = opts.process;
  if (ingestTimer) return { stop: stopIngestWorker };
  replayJournal();
  // Hourly GC for dead payloads + journal rotation (prevents disk leak)
  try { gcIngestQueue(); } catch {}
  gcTimerHandle = setInterval(() => { try { gcIngestQueue(); } catch {} }, 3600_000);
  try { (gcTimerHandle as any).unref?.(); } catch {}
  ingestTimer = setInterval(() => {
    ingestTick().catch((e) => logger.error(e));
  }, pollMs);
  if (typeof ingestTimer.unref === 'function') ingestTimer.unref();
  logger.info(
    `Ingest worker scheduled every ${pollMs}ms (concurrency ${ingestConcurrency}, ownership ${ingestLeasesEnabled() ? 'cross-process lease' : 'PROCESS-LOCAL ONLY'}) + hourly GC`,
  );
  return { stop: stopIngestWorker };
}

export function stopIngestWorker(): void {
  if (ingestTimer) {
    clearInterval(ingestTimer);
    ingestTimer = null;
  }
  try { clearInterval(gcTimerHandle); } catch {}
  gcTimerHandle = null;
  ingestActive = 0;
  ingestProcessor = null;
}

export function isIngestWorkerRunning(): boolean {
  return !!ingestTimer;
}

// Test helper: resolve when a job reaches a terminal state. Done jobs delete
// their payload file (file gone = done); dead jobs keep status dead.
export async function waitForIngestJob(jobId: string, timeoutMs = 30000, pollStepMs = 50): Promise<'done' | 'dead'> {
  const start = Date.now();
  let observed = false;
  for (;;) {
    const job = readJobFile(jobId);
    if (job) {
      observed = true;
      if (job.status === 'dead') return 'dead';
      if (job.status === 'done') return 'done';
    } else if (observed && !fs.existsSync(jobPath(jobId))) {
      // The record was readable and has since been REMOVED. Completion deletes
      // the payload file (see finalizeIngestJob), so absence *after* observation
      // is a genuine completion signal and must keep working.
      return 'done';
    }
    // Otherwise the record is absent-or-unreadable and was NEVER observed as
    // terminal. readJobFile returns null both for "not written yet" and for a
    // transient partial read (writeJobFileAsync truncates before writing), and
    // collapsing those to 'done' reported a still-pending job as finished. That
    // is what made "dead-letters a poison job after max attempts" fail
    // intermittently with `expected 'done' to be 'dead'`: the first poll landed
    // before the record existed. Only an OBSERVED record's own status, or its
    // observed-then-deleted absence, may decide the outcome. Everything else
    // keeps polling and then throws rather than inventing a result.
    if (Date.now() - start > timeoutMs) {
      throw new Error('timed out waiting for ingest job ' + jobId + (observed ? '' : ' (record never became readable)'));
    }
    await new Promise((r) => setTimeout(r, pollStepMs));
  }
}

// Self-scheduling on import (same env-gated pattern as worker/slaChecker.ts):
// the backend drains the queue by default; set VMR_INGEST_WORKER=off to
// disable (dedicated worker process) or VMR_INGEST_POLL_MS to tune the poll.
// Skipped under NODE_ENV=test so suites drive the worker explicitly.
if (process.env.VMR_INGEST_WORKER !== 'off' && process.env.NODE_ENV !== 'test') {
  const ms = parseInt(process.env.VMR_INGEST_POLL_MS || '', 10) || 2000;
  startIngestWorker({ pollMs: ms });
}
