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
// Startup self-scheduling at the bottom mirrors worker/slaChecker.ts
// (env-gated interval on import). Disabled under NODE_ENV=test so suites can
// drive startIngestWorker() directly with injected timing.
import crypto from 'node:crypto';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import pino from 'pino';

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

// Pending jobs oldest-first. On-disk files are the source of truth so a
// restart loses nothing. Eligible = pending with backoff already elapsed.
export function listPendingJobs(now: number = Date.now()): IngestJobRecord[] {
  let files: string[] = [];
  try {
    files = fs.readdirSync(ingestQueueDir());
  } catch {
    return [];
  }
  const out: IngestJobRecord[] = [];
  for (const f of files) {
    if (!f.endsWith('.json')) continue;
    const job = readJobFile(f.slice(0, -'.json'.length));
    if (!job) continue;
    if (job.status !== 'pending') continue;
    if (job.nextRunAt && job.nextRunAt > now) continue;
    out.push(job);
  }
  out.sort((a, b) => String(a.createdAt).localeCompare(String(b.createdAt)));
  return out;
}

// Replay durability state at worker start (crash recovery): a job left in
// `processing` by a killed process goes back to `pending`; journal-enqueued
// ids with no terminal done/dead entry but a missing payload file are sealed
// with a dead-letter entry (the file is written before the journal, so this
// only happens on operator deletion). Returns resurrected job count.
export function replayJournal(): number {
  ensureDir();
  let resurrected = 0;
  let files: string[] = [];
  try {
    files = fs.readdirSync(ingestQueueDir());
  } catch {
    files = [];
  }
  for (const f of files) {
    if (!f.endsWith('.json')) continue;
    const job = readJobFile(f.slice(0, -'.json'.length));
    if (job && job.status === 'processing') {
      job.status = 'pending';
      job.lastError = 'worker restart during processing';
      writeJobFile(job);
      appendJournal({ event: 'requeued', jobId: job.jobId, deviceId: job.deviceId });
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

async function processOneJob(job: IngestJobRecord): Promise<void> {
  job.status = 'processing';
  await writeJobFileAsync(job);
  try {
    // Dynamic import: the inventory route dynamically imports this module for
    // enqueue, so a static import back would be a module cycle.
    const mod: any = await import('../modules/inventory/routes.js');
    const result = await mod.processInventoryJob(job.deviceId, job.body);
    // Null = unknown device (deleted mid-flight): a failure for retry/dead
    // accounting, never a silent success.
    if (result == null) throw new Error('device not found: ' + String(job.deviceId));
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
  }
}

let ingestTimer: any = null;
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
// P3 note: in-process only — two backend processes can both hold claims for
// different jobs of one device. Cross-process safety then rests on the
// downstream idempotency (Finding @@unique(device,vuln) + P2002 fallbacks +
// dispatch CAS), which hold; a distributed lock is the only complete fix
// and is out of scope for the single-process on-prem deployment.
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

async function ingestTick(): Promise<void> {
  if (ingestActive >= ingestConcurrency) return;
  const pending = listPendingJobs();
  if (!pending.length) return;
  const batch = pending.slice(0, Math.max(1, ingestConcurrency - ingestActive));
  // Parallel batch up to the pool limit (default 4, env INGEST_CONCURRENCY):
  // jobs are independent devices; serial drain stalled fleet check-ins.
  // Same-device mates wait via the claim above (dedup stays race-free).
  await Promise.all(batch.map(async (job) => {
    // Re-read: a concurrent tick may have taken it first.
    const fresh = readJobFile(job.jobId);
    if (!fresh || fresh.status !== 'pending') return;
    if (fresh.nextRunAt && fresh.nextRunAt > Date.now()) return;
    if (!tryClaimIngestDevice(fresh.deviceId || fresh.jobId)) return;
    ingestActive++;
    try {
      await processOneJob(fresh);
    } finally {
      ingestActive--;
      releaseIngestDevice(fresh.deviceId || fresh.jobId);
    }
  }));
}

function defaultIngestConcurrency(): number {
  const raw = parseInt(process.env.INGEST_CONCURRENCY || '', 10);
  if (Number.isFinite(raw) && raw >= 1 && raw <= 16) return raw;
  return 4;
}

export function startIngestWorker(opts: { concurrency?: number; pollMs?: number } = {}): { stop: () => void } {
  ingestConcurrency = Math.max(1, opts.concurrency ?? defaultIngestConcurrency());
  const pollMs = opts.pollMs ?? 2000;
  if (ingestTimer) return { stop: stopIngestWorker };
  replayJournal();
  // Hourly GC for dead payloads + journal rotation (prevents disk leak)
  try { gcIngestQueue(); } catch {}
  const gcTimer = setInterval(() => { try { gcIngestQueue(); } catch {} }, 3600_000);
  try { (gcTimer as any).unref?.(); } catch {}
  ingestTimer = setInterval(() => {
    ingestTick().catch((e) => logger.error(e));
  }, pollMs);
  if (typeof ingestTimer.unref === 'function') ingestTimer.unref();
  logger.info(`Ingest worker scheduled every ${pollMs}ms (concurrency ${ingestConcurrency}) + hourly GC`);
  return { stop: stopIngestWorker };
}

export function stopIngestWorker(): void {
  if (ingestTimer) {
    clearInterval(ingestTimer);
    ingestTimer = null;
  }
  ingestActive = 0;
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
