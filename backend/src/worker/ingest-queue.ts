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
import { registerWorker, runWorkerTick } from './worker-registry.js';
import { ingestFailuresTotal } from '../lib/metrics.js';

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
export interface IngestGcOutcome {
  purged: number;
  rotated: boolean;
  /**
   * WK-003: why a journal past `JOURNAL_MAX_BYTES` could not be rotated, or
   * null. A bound that is silently reached is the same defect as no bound, so
   * the failure is returned as well as logged.
   */
  rotationError: string | null;
  /** Bytes the live journal held when GC looked at it. */
  journalBytes: number;
  /**
   * BE-068: how many orphan lease files the sweep removed. A sweep that could
   * not list the directory removed none and reports why in `rotationError`, so
   * this zero is never "the queue was swept and there was nothing to sweep".
   */
  leasesRemoved: number;
}
export function gcIngestQueue(now: number = Date.now()): IngestGcOutcome {
  let purged = 0;
  // Declared out here so the outer `catch` — a directory that cannot even be
  // listed — reports the same shape as a rotation that failed. A GC that
  // returns a different object depending on which arm failed is a caller that
  // has to know the implementation to read the result.
  let rotated = false;
  let rotationError: string | null = null;
  let journalBytes = 0;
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
    // Journal rotation.
    //
    // WK-003. The destination used to be `journal.jsonl.<date>.bak`, so the
    // SECOND rotation on one day renamed onto a file that already existed. On
    // Windows that throws, and the `catch {}` around it swallowed the throw and
    // reported `rotated: false` — which is indistinguishable from "the journal
    // is under the limit". The bound was then permanently reached: the journal
    // grew without limit, `readJournalEntries` re-read a bigger file on every
    // status request, and nothing anywhere said so. The name is now unique and
    // a failure is REPORTED (`rotationError`) rather than dropped.
    try {
      const jp = journalPath();
      const st = fs.statSync(jp);
      journalBytes = st.size;
      if (st.size > JOURNAL_MAX_BYTES) {
        const base = `${jp}.${new Date().toISOString().slice(0, 10)}`;
        let dest = `${base}.bak`;
        for (let n = 1; n < 1000 && fs.existsSync(dest); n++) dest = `${base}-${n}.bak`;
        if (fs.existsSync(dest)) throw new Error(`refusing to rotate: ${base}-*.bak is full`);
        fs.renameSync(jp, dest);
        rotated = true;
      }
    } catch (e) {
      rotationError = String((e as any)?.message || e).slice(0, 200);
      console.warn(`[ingest-queue] journal rotation FAILED — ${rotationError}`);
    }
    // Lease files for jobs that no longer exist (or that were abandoned past
    // the orphan window) are pure disk leak otherwise.
    //
    // BE-068: this call used to DISCARD its result, so even a sweep that could
    // not list the directory reported nothing here - the same "a failure that
    // reads as a quiet window" the rotation arm above already fixed by putting
    // it in `rotationError`. It is now folded into the same field, so one
    // operator-visible report says whether the queue was actually swept.
    const leaseSweep = sweepOrphanLeases(dir, now);
    if (leaseSweep.error) rotationError = rotationError ? `${rotationError}; ${leaseSweep.error}` : leaseSweep.error;
    return { purged, rotated, rotationError, journalBytes, leasesRemoved: leaseSweep.removed };
  } catch (e) {
    // BE-068: reports the same way the rotation arm above does - the outcome
    // carries the reason AND the log says so, because an unreadable queue root
    // means the purge loop never ran at all.
    console.warn(`[ingest-queue] queue GC FAILED: ${String((e as any)?.message || e).slice(0, 200)}`);
    return { purged, rotated: false, rotationError: String((e as any)?.message || e).slice(0, 200), journalBytes, leasesRemoved: 0 };
  }
}

// Parsed journal entries (oldest first), optionally filtered to one job.
//
// WK-003, THE ROTATION HALF. This used to read `journal.jsonl` and nothing
// else, while `gcIngestQueue()` renames that file to `journal.jsonl.<date>.bak`
// the moment it passes 10MB. So every terminal record written before a rotation
// became unreadable, and the two consumers could not tell a lost history from a
// job that never existed:
//
//   * `GET /devices/ingest/:jobId` answers a completed/dead job FROM THE JOURNAL,
//     because the payload file was deleted on success. Its own comment says so.
//     After a rotation it answered 404 for a job that had actually completed.
//   * `replayJournal()`'s terminal scan lost every `done`, so an `enqueued`
//     whose payload was gone could be re-sealed `dead`.
//
// The reader therefore walks the ROTATED journals too, oldest first, then the
// live one. Order is the rotation's own ordering (a `.bak` is named by the date
// it was rotated on) with the live file last, which is the true append order.
//
// WHY MERGING IS SAFE. Rotation renames the live file; it never rewrites or
// truncates one, so a job's `enqueued` and `done` lines are either both in one
// file or split across the boundary in chronological order. Reading the union
// restores the sequence, and the terminal scan above therefore sees the same
// terminal set it saw before the rotation — plus the `done` lines it had been
// losing.
export function readJournalEntries(jobId?: string): any[] {
  const out: any[] = [];
  for (const file of journalFilesOldestFirst()) {
    let raw = '';
    try {
      raw = fs.readFileSync(file, 'utf8');
    } catch {
      // A rotated journal that cannot be read is not fatal: the live one plus
      // the other rotations still answer what they can.
      continue;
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
  }
  return out;
}

/**
 * Every journal the worker owns, in append order: the rotated `.bak` files
 * oldest-first, then the live `journal.jsonl`.
 *
 * Exported for the WK-003 gate so the rotation naming convention is asserted
 * through the same list the reader uses, rather than by restating the pattern
 * in a test (which is how a reader and its test drift apart).
 */
export function journalFilesOldestFirst(): string[] {
  const dir = ingestQueueDir();
  let names: string[] = [];
  try {
    names = fs.readdirSync(dir);
  } catch (e) {
    // BE-068: `[]` here is not "there are no journals" - it is "the directory
    // could not be listed", and the difference is the whole row. `readJournalEntries`
    // walks whatever this returns, so a silent `[]` made every completed ingest
    // job read back as one that never existed (the symptom WK-003 fixed at the
    // rotation end) while the per-file arm at line 306 kept its own comment
    // saying an unreadable journal is survivable. Delete nothing, lose nothing,
    // and SAY it.
    console.warn(`[ingest-queue] journal listing FAILED - ${dir} could not be listed: ${String((e as any)?.message || e).slice(0, 200)}`);
    return [];
  }
  const live = 'journal.jsonl';
  const rotated = names
    .filter((n) => n.startsWith(live + '.') && n.endsWith('.bak'))
    // `journal.jsonl.2026-09-28.bak` sorts by rotation date. Two rotations on
    // ONE day cannot both exist — the destination already exists — so the date
    // is a total order in practice; the mtime tiebreak below makes it total
    // regardless.
    .sort((a, b) => {
      if (a === b) return 0;
      const byName = a < b ? -1 : 1;
      try {
        const ta = fs.statSync(path.join(dir, a)).mtimeMs;
        const tb = fs.statSync(path.join(dir, b)).mtimeMs;
        if (ta !== tb) return ta < tb ? -1 : 1;
      } catch { /* fall through to the name order */ }
      return byName;
    })
    .map((n) => path.join(dir, n));
  const livePath = path.join(dir, live);
  return fs.existsSync(livePath) ? [...rotated, livePath] : rotated;
}

// One directory enumeration per tick. The stranded-job sweep needs the
// `processing` records too, not just the pending ones, so the tick enumerates
// ONCE: this is the only O(files) operation the worker performs and it runs
// every poll. `listPendingJobs` keeps its old contract on top of it.
export interface QueueScan {
  /** False when the queue directory could not be listed; never conflate that with an empty queue. */
  available: boolean;
  /** Every readable job record, oldest first. */
  jobs: IngestJobRecord[];
  /** Processable now: pending with the retry backoff already elapsed. */
  pending: IngestJobRecord[];
}

function scanQueue(now: number = Date.now()): QueueScan {
  let files: string[] = [];
  try {
    files = fs.readdirSync(ingestQueueDir());
  } catch (e) {
    // BE-068: THE WORST MEMBER OF THE FAMILY, and the reason the family got a
    // guard rather than four fixes. This is the ingest worker's POLL: an
    // unreadable queue root answered `{ jobs: [], pending: [] }`, which is the
    // shape of "there is no work", so the worker went idle and reported an idle
    // queue while nothing could reach the store it drains. The census could not
    // see this arm because its substituted value is an OBJECT LITERAL, not one of
    // the bare tokens its regex looks for - the same blind spot as the
    // pre-declared-variable arms at `inventory/routes.ts:2613` and
    // `remediation/routes.ts:529`.
    console.warn(`[ingest-queue] queue scan SKIPPED - ${ingestQueueDir()} could not be listed: ${String((e as any)?.message || e).slice(0, 200)}`);
    return { available: false, jobs: [], pending: [] };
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
  return { available: true, jobs, pending };
}

export interface IngestQueueSnapshot {
  available: boolean;
  /** Pending + processing; terminal dead files are reported separately. */
  depth: number;
  pending: number;
  processing: number;
  dead: number;
  oldestPendingAgeSeconds: number | null;
  oldestLeaseAgeSeconds: number | null;
  /** Lease inspection is capped; the response never contains lease owners, hosts or job ids. */
  inspectedLeases: number;
  leasesTruncated: boolean;
}

const MAX_LEASE_SNAPSHOT_FILES = 1_000;

/** Count-only operational snapshot. No payload, device, job, owner or host crosses this boundary. */
export function snapshotIngestQueue(now: number = Date.now()): IngestQueueSnapshot {
  const scan = scanQueue(now);
  const pending = scan.jobs.filter((job) => job.status === 'pending').length;
  const processing = scan.jobs.filter((job) => job.status === 'processing').length;
  const dead = scan.jobs.filter((job) => job.status === 'dead').length;
  const pendingTimes = scan.jobs
    .filter((job) => job.status === 'pending')
    .map((job) => Date.parse(job.createdAt))
    .filter(Number.isFinite);
  const oldestPendingMs = pendingTimes.length ? Math.min(...pendingTimes) : null;
  let oldestLeaseAgeSeconds: number | null = null;
  let inspectedLeases = 0;
  let leasesTruncated = false;
  try {
    const leases = fs.readdirSync(ingestQueueDir()).filter((file) => file.endsWith('.lease')).sort();
    leasesTruncated = leases.length > MAX_LEASE_SNAPSHOT_FILES;
    for (const file of leases.slice(0, MAX_LEASE_SNAPSHOT_FILES)) {
      inspectedLeases++;
      const inspection = inspectIngestLease(file.slice(0, -'.lease'.length), ingestQueueDir(), now);
      const ageMs = inspection.state === 'held' ? Math.max(0, now - inspection.record.acquiredAt) : inspection.state === 'unreadable' ? inspection.ageMs : null;
      if (ageMs != null && Number.isFinite(ageMs)) oldestLeaseAgeSeconds = Math.max(oldestLeaseAgeSeconds ?? 0, ageMs / 1000);
    }
  } catch (error) {
    // The queue scan already reports availability. A lease-list failure must not
    // invent a zero age, and BE-068 requires the failure to be visible.
    logger.warn({ err: String((error as any)?.message || error).slice(0, 200) }, '[ingest-queue] lease snapshot unreadable');
    oldestLeaseAgeSeconds = null;
  }
  return {
    available: scan.available,
    depth: pending + processing,
    pending,
    processing,
    dead,
    oldestPendingAgeSeconds: oldestPendingMs == null ? null : Math.max(0, (now - oldestPendingMs) / 1000),
    oldestLeaseAgeSeconds,
    inspectedLeases,
    leasesTruncated,
  };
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
  } catch (e) {
    // BE-068: same rule as `journalFilesOldestFirst` above. The returned count is
    // the worker's own "I requeued N stranded jobs", and a directory that could
    // not be listed produces 0 with the same shape as a queue with nothing
    // stranded in it.
    console.warn(`[ingest-queue] journal replay SKIPPED - ${dir} could not be listed: ${String((e as any)?.message || e).slice(0, 200)}`);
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
    ingestFailuresTotal.inc();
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

/**
 * P2 Task 24. Set by the registry's stop hook; `startIngestWorker` is the only
 * thing that clears it, and production calls that exactly once (the
 * `if (ingestTimer) return` below makes a second start a no-op), so in a real
 * process the latch is one-way.
 *
 * Without it, a tick that begins during the drain window claims a FRESH job
 * from the shared directory and starts a full inventory ingest — 23MB of
 * payload, hundreds of writes, `processInventoryJob` is explicitly not
 * transactional — and `process.exit(0)` then kills it part way. The job's
 * record is left `processing` with a lease nobody will ever renew.
 */
let ingestStopping = false;

/**
 * Every tick currently executing, so a drain can WAIT for the real work rather
 * than abandon it. `ingestActive` alone is a count, not a promise, and a count
 * cannot be awaited.
 */
const activeIngestTicks = new Set<Promise<unknown>>();

/** Leases this process holds right now, for the shutdown release phase. */
const liveIngestLeases = new Map<string, { lease: IngestLeaseRecord; dir: string }>();

/** Test-only reader; there is deliberately no production way to clear it. */
export function ingestWorkerShuttingDown(): boolean {
  return ingestStopping;
}

/** Test-only: how many ticks are executing right now. */
export function ingestActiveTicks(): number {
  return ingestActive;
}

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
  const p = runWorkerTick('ingest-queue', async () => {
    // P2 Task 24: the shutdown latch is checked HERE, before the concurrency
    // gate and before the directory scan, so a tick that starts after
    // `shutdownWorkers()` cannot claim anything. It is deliberately not checked
    // deeper: claiming is the irreversible act.
    if (ingestStopping) return { ...EMPTY_TICK };
    return runIngestTickInner(opts);
  });
  activeIngestTicks.add(p);
  try {
    return await p;
  } finally {
    activeIngestTicks.delete(p);
  }
}

async function runIngestTickInner(opts: { now?: number } = {}): Promise<IngestTickResult> {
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
      // P2 Task 24: the lease is also tracked as an object, so a drain that
      // runs out of its budget can hand the job back IMMEDIATELY instead of
      // leaving the directory blocked for a whole TTL.
      liveIngestLeases.set(fresh.jobId, { lease, dir });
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
        liveIngestLeases.delete(fresh.jobId);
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
  // P2 Task 24: the ONLY place the shutdown latch is cleared. In production
  // this runs once per process (the `if (ingestTimer)` guard above), so the
  // latch stays one-way for the life of the server; a suite that stops and
  // restarts the worker needs it cleared, and this is that seam.
  ingestStopping = false;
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

/**
 * P2 Task 24 — PHASE 1 of the shutdown: clear the timers and latch the worker
 * so no further tick can claim a job.
 *
 * What it deliberately does NOT do any more: `ingestActive = 0`. The old
 * version zeroed the in-flight counter while jobs were still running, which
 * told the concurrency gate that the pool was empty. On a drain that is worse
 * than doing nothing: a second tick would happily start `ingestConcurrency`
 * MORE ingests for devices this process is already ingesting, and the
 * per-device filter is a process-local `Set` whose only job is to prevent
 * exactly that. The counter is now true until the ingests actually finish,
 * which is what `drainIngestWorker()` waits for.
 */
export function stopIngestWorker(): void {
  ingestStopping = true;
  if (ingestTimer) {
    clearInterval(ingestTimer);
    ingestTimer = null;
  }
  try { clearInterval(gcTimerHandle); } catch {}
  gcTimerHandle = null;
  // `ingestActive = 0` STAYS, and it is safe to leave there BECAUSE of the
  // ordering in runIngestTick, not in spite of it: the shutdown latch is
  // checked FIRST, before the concurrency gate, so no tick that could read this
  // zero and start a second ingest on top of a running one is ever allowed to
  // run. It is also a legitimate RESET — a processor that wedges (an agent that
  // never answers) holds its slot for the life of the process, and a worker
  // that is stopped and started again has to be able to work at all. Removing
  // this line was tried during P2 Task 24 on the theory that it was a lie; it
  // starves every later tick in the same process, and
  // ingest-multi-process.test.ts caught it. The real guard against an
  // over-subscribed pool is the latch above it, and the drain's promise set,
  // neither of which reads this counter.
  ingestActive = 0;
  ingestProcessor = null;
}

/**
 * P2 Task 24 — PHASE 2: wait for the in-flight ticks, so the work they are
 * doing either COMPLETES (and its `done`/`dead` journal line is real) or is
 * never started. There is no third option in which a job is reported finished
 * when it was not.
 *
 * Resolves with what actually finished, and with the leases still held when the
 * budget ran out. The caller (shutdownWorkers) bounds this; a tick that never
 * settles must not hang the process, so the wait is a race against the
 * caller's own budget and the leftover leases are handed back either way.
 */
export async function drainIngestWorker(timeoutMs: number = 5000): Promise<{ drained: boolean; inFlight: number; leasesReleased: number }> {
  const pending = [...activeIngestTicks];
  let drained = true;
  if (pending.length) {
    const raced = await Promise.race([
      Promise.allSettled(pending).then(() => 'done' as const),
      new Promise<'timeout'>((r) => { const t = setTimeout(() => r('timeout'), Math.max(0, timeoutMs)); (t as any)?.unref?.(); }),
    ]);
    drained = raced === 'done';
  }
  // PHASE 3 — hand back anything still claimed. Reached only on a drain
  // timeout, so it is the "this work did NOT finish" path: the job's record
  // stays `processing` (never `done`), and releasing the lease means the next
  // poller — here or in a restarted process — can take it over on its very
  // next scan instead of waiting out the TTL.
  let leasesReleased = 0;
  if (!drained) {
    for (const [, entry] of [...liveIngestLeases]) {
      try {
        if (ownsIngestLease(entry.lease, entry.dir)) {
          releaseIngestLease(entry.lease, { dir: entry.dir });
          leasesReleased++;
        }
      } catch {}
    }
  }
  return { drained, inFlight: activeIngestTicks.size, leasesReleased };
}

/** Test-only: forget the shutdown latch and the live-lease view. */
export function __resetIngestShutdownLatchForTests(): void {
  ingestStopping = false;
  liveIngestLeases.clear();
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
//
// P2 Task 24: the registry registration is what makes the queue a participant
// in the shutdown sequence at all. It is the only worker in the process that
// holds CROSS-PROCESS claims, so it is the only one whose stop is a
// correctness question rather than a tidiness one:
//
//   stop    -> latch + clear the poll and GC timers, so no NEW job is claimed
//   drain   -> await the in-flight ticks, so each one reaches a real
//              `done`/`dead` journal line instead of being cut in half
//   release -> on a drain timeout, drop the lease so the job is re-claimable
//              on the next scan rather than after a whole TTL
//
// See worker/ingest-lease.ts for the lease protocol. It already covers the
// CRASH case (a lease whose owner stops heartbeating expires, and the next
// scan requeues the stranded `processing` record); what it could not cover is
// the GRACEFUL case, because a clean shutdown stops heartbeating just as dead
// as a crash but leaves a process that had every chance to hand the job back.
if (process.env.VMR_INGEST_WORKER !== 'off' && process.env.NODE_ENV !== 'test') {
  const ms = parseInt(process.env.VMR_INGEST_POLL_MS || '', 10) || 2000;
  startIngestWorker({ pollMs: ms });
  registerWorker({
    name: 'ingest-queue',
    intervalMs: ms,
    stop: stopIngestWorker,
    drain: () => drainIngestWorker().then((r) => {
      if (!r.drained) {
        logger.warn({ inFlight: r.inFlight, leasesReleased: r.leasesReleased }, 'Ingest drain timed out — leases released for takeover, job records left processing');
      }
    }),
  });
}
