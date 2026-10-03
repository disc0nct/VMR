// Cross-process ownership lease for the async ingest queue.
//
// WHY THIS EXISTS. The ingest queue is a SHARED DIRECTORY
// (backend/data/ingest-queue by default, VMR_INGEST_QUEUE_DIR otherwise). Two
// backend processes pointed at the same directory each run the same poll loop,
// and every file in it is last-writer-wins: there is no compare-and-swap and no
// database transaction in the way. Until this lease existed, the only claim on a
// job was `ingestInFlightDevices` — a process-local `Set` in
// worker/ingest-queue.ts. Two processes therefore both read the same `pending`
// record, each believed it owned the job, and each ran the FULL inventory
// pipeline (software upsert, alias correlation, trivy ingest, resolvers, auto
// remediation triggers) for the same ~23MB payload. The same-device serialisation
// the local `Set` exists to provide is void across a process boundary, which is
// the hazard that produces duplicated remediation tasks and interleaved
// stale-resolution sets. Two supported topologies hit this: a replica pair
// sharing the queue directory, and the documented `VMR_INGEST_WORKER=off`
// dedicated-worker process sitting alongside an API-only process.
//
// THE PRIMITIVE. A lease is a single small file `<dir>/<jobId>.lease` holding
// {owner, pid, host, acquiredAt, expiresAt}. Mutual exclusion comes from an
// exclusive create (`open(..., 'wx')` == CREATE_NEW / O_CREAT|O_EXCL), which is
// atomic on both a local filesystem and a shared SMB/NFS mount. A lease whose
// `expiresAt` has passed may be taken over, and the takeover is exclusive by
// MOVE: exactly one contender can rename a given source file, the losers get
// ENOENT. It is deliberately NOT "write a temp file then rename over the top":
// rename-overwrite succeeds for every contender on POSIX and would hand the same
// job to all of them.
//
// A LIVE OWNER HEARTBEATS. `expiresAt` is not a cap on how long a job may take:
// a 23MB trivy ingest can run for minutes, so the owner renews every
// TTL/4 while it works. Expiry therefore means "this owner stopped renewing",
// i.e. it died, was killed, or the machine went away — which is exactly when
// re-running the job is the right recovery. The consequence of the opposite
// reading would be worse: a fixed timeout would let a second process re-run a
// job that is still being ingested, so a slow-but-healthy host would be ingested
// twice on purpose.
//
// WHAT THE LEASE DOES NOT DO. It cannot un-run side effects a displaced owner
// already performed, and it cannot stop a descheduled process from resuming its
// ingest after its lease was reclaimed. Both are bounded rather than prevented:
// downstream idempotency (Finding @@unique(device,vuln), the dispatch CAS) keeps
// duplicate side effects from corrupting state, and worker/ingest-queue.ts
// RE-CHECKS OWNERSHIP BEFORE PUBLISHING ANY TERMINAL RESULT, so a displaced
// owner can neither journal a second terminal event for a job another owner has
// already finished nor resurrect its payload file.
//
// TOPOLOGY. Leases are ON by default because the cheap failure mode (a single
// process) is unaffected: one writer, no contention, one extra file per in-flight
// job. `VMR_INGEST_LEASE=off` restores the pre-lease process-local claim and is
// only safe when exactly ONE process can see the queue directory.
//
// No dependency on worker/ingest-queue.ts: that module imports this one, and
// the queue directory is passed in per call.
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export interface IngestLeaseRecord {
  jobId: string;
  /** Unique per acquisition: host:pid:random. Identity for takeover detection. */
  owner: string;
  pid: number;
  host: string;
  acquiredAt: number;
  /** Heartbeat deadline. Past it, another process may take the job over. */
  expiresAt: number;
}

export interface IngestLeaseDirOpts {
  /** The SHARED queue directory. Lease files live beside the job files. */
  dir: string;
}

export interface IngestLeaseAcquireOpts extends IngestLeaseDirOpts {
  ttlMs?: number;
  now?: number;
  owner?: string;
}

export interface IngestLeaseRenewOpts extends IngestLeaseDirOpts {
  ttlMs?: number;
  now?: number;
}

/** Default heartbeat deadline. Generous: it must outlive one ingest, not one poll. */
const DEFAULT_TTL_MS = 120_000;

/**
 * A lease file that cannot be parsed is NOT evidence that its owner finished —
 * it may be a create/renewal that was cut short. So it is only removed once it
 * is provably abandoned, and only then may its job be requeued. This is the
 * multiplier applied to the TTL to decide "provably abandoned".
 */
const ORPHAN_TTL_FACTOR = 3;

export function ingestLeaseTtlMs(): number {
  const raw = parseInt(process.env.VMR_INGEST_LEASE_TTL_MS || '', 10);
  return Number.isFinite(raw) && raw > 0 ? raw : DEFAULT_TTL_MS;
}

export function ingestLeaseHeartbeatMs(): number {
  const raw = parseInt(process.env.VMR_INGEST_LEASE_HEARTBEAT_MS || '', 10);
  if (Number.isFinite(raw) && raw > 0) return raw;
  return Math.max(200, Math.floor(ingestLeaseTtlMs() / 4));
}

/** Milliseconds after which an unreadable/abandoned lease file is removable. */
export function ingestLeaseOrphanMs(now: number = Date.now()): number {
  return ingestLeaseTtlMs() * ORPHAN_TTL_FACTOR;
}

/** Cross-process ownership off (single-process topology only). */
export function ingestLeasesEnabled(): boolean {
  return (process.env.VMR_INGEST_LEASE || '').trim().toLowerCase() !== 'off';
}

export function newIngestOwnerToken(): string {
  let rand: string;
  try {
    rand = crypto.randomBytes(8).toString('hex');
  } catch {
    rand = crypto.randomUUID().replace(/-/g, '').slice(0, 16);
  }
  return `${os.hostname()}:${process.pid}:${rand}`;
}

export function ingestLeasePath(jobId: string, dir: string): string {
  return path.join(dir, jobId + '.lease');
}

function serialize(rec: IngestLeaseRecord): string {
  return JSON.stringify(rec) + '\n';
}

/**
 * A lease record, or null. Null covers both "no file" and "file present but not
 * a lease" — callers that must tell those apart use inspectIngestLease.
 */
export function readIngestLease(jobId: string, dir: string): IngestLeaseRecord | null {
  const read = inspectIngestLease(jobId, dir);
  return read.state === 'held' ? read.record : null;
}

export type IngestLeaseInspection =
  | { state: 'free' }
  | { state: 'held'; record: IngestLeaseRecord }
  | { state: 'unreadable'; ageMs: number };

/**
 * Three-way read, because a null read must never be collapsed into "nobody
 * owns this job" (worker/ingest-queue.ts makes reclaim decisions on it).
 */
export function inspectIngestLease(jobId: string, dir: string, now: number = Date.now()): IngestLeaseInspection {
  const file = ingestLeasePath(jobId, dir);
  let raw: string;
  let mtimeMs: number;
  try {
    raw = fs.readFileSync(file, 'utf8');
    mtimeMs = fs.statSync(file).mtimeMs;
  } catch (e: any) {
    if (e?.code === 'ENOENT') return { state: 'free' };
    // Present but unreadable (a torn write, a permission blip, an indexer
    // holding it on Windows): report it as unreadable with an age so the caller
    // can require positive evidence of abandonment.
    let age = Number.POSITIVE_INFINITY;
    try { age = Math.max(0, now - fs.statSync(file).mtimeMs); } catch {}
    return { state: 'unreadable', ageMs: age };
  }
  try {
    const rec = JSON.parse(raw) as IngestLeaseRecord;
    if (!rec || typeof rec.owner !== 'string' || !rec.owner) throw new Error('no owner');
    if (!Number.isFinite(rec.expiresAt)) throw new Error('no expiry');
    return { state: 'held', record: rec };
  } catch {
    return { state: 'unreadable', ageMs: Math.max(0, now - mtimeMs) };
  }
}

/** Exclusive create. False means "someone else got there" (or the fs said no). */
function createExclusive(file: string, line: string): boolean {
  let fd: number;
  try {
    fd = fs.openSync(file, 'wx');
  } catch {
    return false;
  }
  try {
    fs.writeSync(fd, line, null, 'utf8');
  } catch {
    // A created-but-empty file still holds the claim: fail closed and let the
    // orphan sweep deal with it rather than releasing a claim we own.
    return true;
  } finally {
    try { fs.fsyncSync(fd); } catch {}
    try { fs.closeSync(fd); } catch {}
  }
  return true;
}

/** Replace a file's contents without a torn intermediate state. */
function replaceFile(file: string, line: string): void {
  const tmp = `${file}.tmp-${crypto.randomBytes(6).toString('hex')}`;
  try {
    fs.writeFileSync(tmp, line, 'utf8');
  } catch {
    try { fs.unlinkSync(tmp); } catch {}
    return;
  }
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      fs.renameSync(tmp, file);
      return;
    } catch (e: any) {
      // Windows can refuse a replace while an indexer holds the target.
      if (e?.code !== 'EPERM' && e?.code !== 'EACCES' && e?.code !== 'EBUSY') break;
    }
  }
  // Fall back to an in-place write. A torn read is survivable: an unparseable
  // lease is never treated as proof of an expired owner.
  try { fs.writeFileSync(file, line, 'utf8'); } catch {}
  try { fs.unlinkSync(tmp); } catch {}
}

/**
 * Take an abandoned lease over. Exclusive by construction: the incumbent file is
 * MOVED aside first, and a second contender's rename of the same source finds
 * nothing. The winner then re-creates the canonical name; if that loses a race
 * with a third party it simply does not own the job.
 */
function stealAbandonedLease(file: string, line: string): boolean {
  const aside = `${file}.stale-${crypto.randomBytes(6).toString('hex')}`;
  try {
    fs.renameSync(file, aside);
  } catch {
    return false;
  }
  try { fs.unlinkSync(aside); } catch {}
  return createExclusive(file, line);
}

/**
 * Claim one job for this process, or null when someone else holds it.
 *
 * Null is returned for every "not yours" outcome, including a filesystem that
 * refuses the claim (unwritable directory, full disk, an indexer holding the
 * file on Windows). Failing closed is deliberate: stalling a job loudly beats
 * handing the same job to two processes, and the next poll retries.
 */
export function acquireIngestLease(jobId: string, opts: IngestLeaseAcquireOpts): IngestLeaseRecord | null {
  const { dir } = opts;
  const now = opts.now ?? Date.now();
  const ttlMs = opts.ttlMs ?? ingestLeaseTtlMs();
  const record: IngestLeaseRecord = {
    jobId,
    owner: opts.owner ?? newIngestOwnerToken(),
    pid: process.pid,
    host: os.hostname(),
    acquiredAt: now,
    expiresAt: now + ttlMs,
  };
  const line = serialize(record);
  const file = ingestLeasePath(jobId, dir);
  try {
    fs.mkdirSync(dir, { recursive: true });
  } catch {
    return null;
  }
  if (createExclusive(file, line)) return record;
  // Contended. Ours only if the incumbent is provably finished.
  const read = inspectIngestLease(jobId, dir, now);
  if (read.state === 'held') {
    if (read.record.expiresAt > now) return null;
    return stealAbandonedLease(file, line) ? record : null;
  }
  if (read.state === 'free') {
    // It was released between our create and our read: try once more, then give up.
    return createExclusive(file, line) ? record : null;
  }
  // Unreadable. An unreadable lease is not evidence of an expired owner, so it
  // is only stolen once it is provably abandoned.
  if (read.ageMs < ingestLeaseOrphanMs(now)) return null;
  return stealAbandonedLease(file, line) ? record : null;
}

/** True while this process is still the owner of the job. */
export function ownsIngestLease(lease: IngestLeaseRecord, dir: string, now: number = Date.now()): boolean {
  const read = inspectIngestLease(lease.jobId, dir, now);
  return read.state === 'held' && read.record.owner === lease.owner;
}

/**
 * Extend the lease. False means the lease was taken over (or vanished) and the
 * caller MUST stop treating itself as the owner — that is what stops a stale
 * owner from publishing a result over the new owner's.
 */
export function renewIngestLease(lease: IngestLeaseRecord, opts: IngestLeaseRenewOpts): boolean {
  const now = opts.now ?? Date.now();
  const file = ingestLeasePath(lease.jobId, opts.dir);
  const read = inspectIngestLease(lease.jobId, opts.dir, now);
  if (read.state !== 'held' || read.record.owner !== lease.owner) return false;
  const next: IngestLeaseRecord = { ...read.record, expiresAt: now + (opts.ttlMs ?? ingestLeaseTtlMs()) };
  replaceFile(file, serialize(next));
  // A takeover that raced the read above would have left a record we did not
  // write; re-reading turns that into a reported loss instead of two owners.
  const after = inspectIngestLease(lease.jobId, opts.dir, now);
  return after.state === 'held' && after.record.owner === lease.owner;
}

/**
 * Drop the lease. Never deletes a lease this process no longer owns: that would
 * hand a third process a job whose owner is still working.
 */
export function releaseIngestLease(lease: IngestLeaseRecord, opts: IngestLeaseDirOpts): void {
  const file = ingestLeasePath(lease.jobId, opts.dir);
  const read = inspectIngestLease(lease.jobId, opts.dir);
  if (read.state === 'held' && read.record.owner !== lease.owner) return;
  try { fs.unlinkSync(file); } catch {}
}

/**
 * Remove lease files that can no longer belong to a live owner: abandoned past
 * the orphan window, or still present for a job that is gone. Returns the number
 * removed. A live lease is never touched.
 *
 * BE-068: the count is no longer a bare number, because `return 0` for a
 * directory that could not be LISTED is indistinguishable from a sweep that
 * found nothing - and a sweep that could not run has removed nothing while
 * still saying zero. That is the same shape as WK-003's journal rotation (whose
 * failure is reported in `rotationError`), one layer down: the report this
 * returns is the only place the difference can be seen, and the one caller was
 * discarding it anyway. `error` is non-null exactly when the listing threw.
 */
export interface OrphanLeaseSweepResult {
  removed: number;
  error: string | null;
}

export function sweepOrphanLeases(dir: string, now: number = Date.now()): OrphanLeaseSweepResult {
  let files: string[];
  try {
    files = fs.readdirSync(dir);
  } catch (e) {
    // An unreadable directory is NOT an empty directory. Delete nothing, and say
    // so: `ingestQueueDir()` resolves per call, so this is reachable with the
    // path pointed at something that is not a directory.
    const detail = String((e as any)?.message || e).slice(0, 200);
    console.warn(`[ingest-lease] orphan lease sweep SKIPPED - ${dir} could not be listed: ${detail}`);
    return { removed: 0, error: `orphan lease sweep skipped (${dir} unreadable): ${detail}` };
  }
  const orphanMs = ingestLeaseOrphanMs(now);
  let removed = 0;
  for (const f of files) {
    if (!f.endsWith('.lease')) continue;
    const jobId = f.slice(0, -'.lease'.length);
    const file = path.join(dir, f);
    const read = inspectIngestLease(jobId, dir, now);
    if (read.state === 'free') continue;
    const gone = !fs.existsSync(path.join(dir, jobId + '.json'));
    const abandoned =
      read.state === 'unreadable'
        ? read.ageMs >= orphanMs
        : now - read.record.expiresAt >= orphanMs;
    if (!gone && !abandoned) continue;
    try {
      fs.unlinkSync(file);
      removed++;
    } catch {}
  }
  return { removed, error: null };
}
