/**
 * F-10 scheduled checkpoint service.
 *
 * Plans contiguous UTC windows, summarizes each window's audit rows, composes
 * the canonical statement, signs it with the dedicated checkpoint key, and
 * persists it. The full-chain `/audit/verify` remains the authoritative
 * content verdict; these checkpoints are the scale-preserving prefix attestation
 * whose sealed-prefix content limitation is published by the verifier.
 *
 * The keyring is NEVER created here. Production/service code must load a
 * provisioned `audit-checkpoint.ed25519.json`; a missing ring is a decline, not
 * a silent new key. Use `backend/scripts/create-audit-checkpoint-keyring.ts`
 * once during deployment.
 */
import pino from 'pino';
import { prisma, isDbAvailable } from '../lib/prisma.js';
import {
  auditCheckpointCanonicalText,
  composeCheckpointStatement,
  planCheckpointWindows,
  AUDIT_CHECKPOINT_DEFAULT_GRACE_MS,
} from '../lib/audit-checkpoint.js';
import { activeAuditCheckpointKeyRecord, auditCheckpointTrustDir, loadAuditCheckpointKeyring, signAuditCheckpointBytes } from '../lib/pki.js';
import {
  auditCheckpointReader,
  latestAuditCheckpoint,
  persistAuditCheckpoint,
} from '../lib/audit-checkpoint-store.js';
import { registerWorker, scheduleWorkerTick } from './worker-registry.js';

const logger = pino({ level: process.env.LOG_LEVEL || 'info' });

export type AuditCheckpointDecline =
  | 'database-unavailable'
  | 'keyring-unavailable'
  | 'keyring-mismatch'
  | 'already-running'
  | 'shutting-down'
  | 'no-audit-events';

export interface AuditCheckpointRunOutcome {
  ran: boolean;
  declined: AuditCheckpointDecline | null;
  created: number;
  planned: number;
  lastSeq: number | null;
}

let inFlight = false;
let shuttingDown = false;

/** Test-only reader for the in-flight latch. */
export function auditCheckpointInFlight(): boolean { return inFlight; }
/** Test-only latch reset after a deliberately parked pass. */
export function resetAuditCheckpointForTests(): void { inFlight = false; shuttingDown = false; }

function decline(why: AuditCheckpointDecline): AuditCheckpointRunOutcome {
  return { ran: false, declined: why, created: 0, planned: 0, lastSeq: null };
}

export interface AuditCheckpointRunOptions {
  graceMs?: number;
  maxPerPass?: number;
}

/**
 * Run one bounded checkpoint pass. `now` is injectable for deterministic tests.
 * A missing keyring or database declines; a malformed statement/signature/key
 * throws and is reported by the caller rather than retried into a loop.
 */
export async function runAuditCheckpointPass(
  now: Date = new Date(),
  options: AuditCheckpointRunOptions = {},
): Promise<AuditCheckpointRunOutcome> {
  if (shuttingDown) return decline('shutting-down');
  if (inFlight) return decline('already-running');
  inFlight = true;
  try {
    return await runPass(now, options);
  } finally {
    inFlight = false;
  }
}

async function runPass(now: Date, options: AuditCheckpointRunOptions): Promise<AuditCheckpointRunOutcome> {
  if (!(await isDbAvailable())) return decline('database-unavailable');

  let key: ReturnType<typeof activeAuditCheckpointKeyRecord>;
  try {
    key = activeAuditCheckpointKeyRecord();
  } catch {
    return decline('keyring-unavailable');
  }

  const latest = await latestAuditCheckpoint();
  if (latest) {
    // A ring that no longer holds the key which signed the newest checkpoint
    // means history this service cannot verify (a lost or replaced ring). Extending
    // it would produce a chain whose early rows fail signature lookup, so decline
    // instead of making the damage look like ordinary growth.
    try {
      const ring = loadAuditCheckpointKeyring(auditCheckpointTrustDir());
      if (!ring.keys.some((candidate) => candidate.keyId === latest.keyId)) {
        logger.error(
          { checkpointSeq: latest.seq, keyId: latest.keyId },
          'Audit checkpoint keyring does not contain the key that signed the newest checkpoint — refusing to extend an unverifiable history',
        );
        return decline('keyring-mismatch');
      }
    } catch {
      return decline('keyring-unavailable');
    }
  }
  let start: string | undefined;
  if (!latest) {
    const first = await prisma.auditEvent.findFirst({
      orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
      select: { createdAt: true },
    });
    if (!first) return decline('no-audit-events');
    start = first.createdAt.toISOString();
  }

  const graceMs = Math.max(0, Math.trunc(
    options.graceMs
      ?? (Number.isFinite(Number(process.env.AUDIT_CHECKPOINT_GRACE_MS))
        ? Number(process.env.AUDIT_CHECKPOINT_GRACE_MS)
        : AUDIT_CHECKPOINT_DEFAULT_GRACE_MS),
  ));
  const maxPerPass = Math.max(1, Math.min(96, Math.trunc(
    options.maxPerPass
      ?? (Number.isFinite(Number(process.env.AUDIT_CHECKPOINT_MAX_PER_PASS))
        ? Number(process.env.AUDIT_CHECKPOINT_MAX_PER_PASS)
        : 24),
  )));

  const plans = planCheckpointWindows({
    previous: latest,
    start,
    now: now.toISOString(),
    graceMs,
  });
  const bounded = Math.min(maxPerPass, plans.length);
  const reader = auditCheckpointReader();
  let created = 0;
  let lastSeq = latest?.seq ?? null;

  // Each call to planCheckpointWindows returns windows from the CURRENT
  // previous checkpoint. Its carry-forward fields are not advanced inside the
  // loop, so process ONE window per call and re-read the newest checkpoint
  // before planning the next. This is what keeps seq 2's prevHead equal to
  // seq 1's head instead of forking back to the pre-pass head.
  for (let i = 0; i < bounded; i++) {
    const current = await latestAuditCheckpoint();
    const next = planCheckpointWindows({
      previous: current,
      start: current ? undefined : start,
      now: now.toISOString(),
      graceMs,
    })[0];
    if (!next) break;
    const segment = await reader.readSegment({
      afterSeq: next.afterSeq,
      windowStart: next.windowStart,
      windowEnd: next.windowEnd,
    });
    const statement = composeCheckpointStatement({
      seq: next.seq,
      previous: { head: next.prevHead, totalEvents: next.totalEvents },
      windowStart: next.windowStart,
      windowEnd: next.windowEnd,
      segment,
      createdAt: now.toISOString(),
      keyId: key.keyId,
      keyFingerprint: key.keyFingerprint,
    });
    const statementJson = auditCheckpointCanonicalText(statement);
    const signed = signAuditCheckpointBytes(Buffer.from(statementJson, 'utf8'));
    await persistAuditCheckpoint({
      ...statement,
      statementJson,
      signature: signed.signature,
    });
    created += 1;
    lastSeq = statement.seq;
  }

  if (created > 0) {
    logger.info({ created, lastSeq }, 'Audit checkpoints written');
  }
  return { ran: true, declined: null, created, planned: plans.length, lastSeq };
}

const intervalMs = (() => {
  const raw = Number(process.env.AUDIT_CHECKPOINT_INTERVAL_MS);
  return Number.isFinite(raw) && raw > 0 ? raw : 15 * 60 * 1000;
})();

if (process.env.NODE_ENV !== 'test' && process.env.AUDIT_CHECKPOINT_INTERVAL_MS !== 'off') {
  registerWorker({
    name: 'audit-checkpoint',
    stop: () => { shuttingDown = true; },
    timers: scheduleWorkerTick('audit-checkpoint', () => runAuditCheckpointPass().then((r) => {
      if (!r.ran) logger.debug({ declined: r.declined }, 'Audit checkpoint pass did not run');
    }), { firstDelayMs: 60 * 1000, intervalMs }),
  });
  logger.info(`Audit checkpoints scheduled every ${intervalMs}ms`);
}
