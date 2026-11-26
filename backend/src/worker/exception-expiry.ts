/**
 * Expire time-bounded operator decisions (F-04).
 *
 * `Finding.dismissedUntil` existed in both Prisma schemas and NOTHING read or
 * wrote it: a `risk_accepted` decision was permanent by construction, so a risk
 * a team accepted for 90 days never came back for review. Triage now persists
 * the date (`modules/vuln/routes.ts parseDismissedUntil`); this worker is the
 * other half of that contract - it reopens the finding when the window closes,
 * with an audit row that says why, so "it resurfaced" is never a mystery.
 *
 * Deliberately NOT a silent bulk update: each row gets its own compare-and-set
 * (status + an expiry still in the past), so an operator who reopens or
 * re-dismisses the finding between the read and the write wins, and a row is
 * never expired twice. The loop is bounded per pass; a backlog is reported as
 * `truncated` instead of holding the SQLite write lock for the whole table.
 */
import { prisma, isDbAvailable } from '../lib/prisma.js';
import { hasConfiguredDatabase, withDurableWrite } from '../lib/db.js';
import { registerWorker, scheduleWorkerTick } from './worker-registry.js';
import pino from 'pino';

const logger = pino({ level: process.env.LOG_LEVEL || 'info' });

/** How many expired findings one pass reopens. */
export const MAX_EXPIRE_PER_PASS = 500;

const EXPIRY_STATUSES = ['dismissed', 'risk_accepted'] as const;

export interface ExceptionExpiryOutcome {
  ran: boolean;
  declined: 'database-unavailable' | 'shutting-down' | 'already-running' | null;
  expired: number;
  scanned: number;
  truncated: boolean;
}
const declined = (why: ExceptionExpiryOutcome['declined']): ExceptionExpiryOutcome => ({
  ran: false, declined: why, expired: 0, scanned: 0, truncated: false,
});

let shuttingDown = false;
/** Process-local ownership of one pass: two overlapping passes would reopen
 *  and audit the same rows twice. Set synchronously, cleared in a finally. */
let expiryInFlight = false;
/** Test-only reader for the in-flight latch. */
export function exceptionExpiryInFlight(): boolean { return expiryInFlight; }
/** Test-only: clear the latch after a deliberately parked pass. */
export function resetExceptionExpiryForTests(): void { expiryInFlight = false; }
/** Test-only reader; production has no way to clear the latch. */
export function exceptionExpiryShuttingDown(): boolean { return shuttingDown; }

/**
 * Reopen every finding whose dismissal/acceptance window has closed.
 *
 * `now` is injectable so a test can move the clock without sleeping.
 */
export async function expireDismissals(now: Date = new Date()): Promise<ExceptionExpiryOutcome> {
  if (shuttingDown) return declined('shutting-down');
  if (expiryInFlight) return declined('already-running');
  expiryInFlight = true;
  try {
    return await runExpiry(now);
  } finally {
    expiryInFlight = false;
  }
}

async function runExpiry(now: Date): Promise<ExceptionExpiryOutcome> {
  if (shuttingDown) return declined('shutting-down');
  // The in-memory demo store has no expiry field; nothing to do, and saying
  // "ran" with 0 would claim a sweep that cannot exist there.
  if (!hasConfiguredDatabase()) return declined('database-unavailable');
  if (!(await isDbAvailable())) {
    logger.warn('Exception expiry skipped — configured database did not answer');
    return declined('database-unavailable');
  }

  let rows: any[] = [];
  try {
    rows = await prisma.finding.findMany({
      where: {
        OR: [
          { status: { in: [...EXPIRY_STATUSES] }, dismissedUntil: { not: null, lte: now } },
          // F-05: a mitigation claim has its own clock. When it closes, the
          // finding returns to `open` and the control evidence is cleared, so
          // the mitigation cannot keep suppressing scrutiny after it lapsed.
          { status: 'mitigated', mitigationExpiresAt: { not: null, lte: now } },
        ],
      },
      select: { id: true, status: true, dismissedUntil: true, dismissedReason: true, mitigationExpiresAt: true, deviceId: true, tenantId: true },
      take: MAX_EXPIRE_PER_PASS,
      orderBy: { id: 'asc' },
    });
  } catch (e) {
    logger.error({ err: String((e as any)?.message || e).slice(0, 200) }, 'Exception expiry read failed — reporting a failure, not an empty backlog');
    return declined('database-unavailable');
  }

  let expired = 0;
  for (const row of rows) {
    try {
      const isMitigation = String(row.status) === 'mitigated';
      const beforeJson = isMitigation
        ? { status: 'mitigated', mitigationExpiresAt: row.mitigationExpiresAt }
        : { status: String(row.status), dismissedUntil: row.dismissedUntil, dismissedReason: row.dismissedReason ?? null };
      const afterJson = { status: 'open', reason: isMitigation ? 'mitigation_window_closed' : 'dismissal_window_closed', deviceId: row.deviceId };
      // The reopen and its audit are ONE transaction. Before this, a crash or
      // failed append between the two left the row `open` (no longer selected by
      // the expiry query) with no permanent record that the window closed.
      const result = await withDurableWrite<any>(async (tx: any) => {
        const r = await tx.finding.updateMany({
          where: isMitigation
            ? { id: row.id, status: 'mitigated', mitigationExpiresAt: { not: null, lte: now } }
            : { id: row.id, status: { in: [...EXPIRY_STATUSES] }, dismissedUntil: { not: null, lte: now } },
          data: (isMitigation
            ? { status: 'open', mitigationJson: null, mitigationExpiresAt: null, lastSeen: new Date() }
            : { status: 'open', dismissedUntil: null, dismissedReason: null, lastSeen: new Date() }) as any,
        });
        return Number(r?.count || 0) === 1 ? { id: String(row.id) } : null;
      }, (_tx: any, value: any) => value ? {
        action: isMitigation ? 'finding.mitigation_expired' : 'finding.exception_expired',
        targetType: 'finding',
        targetId: String(row.id),
        actorId: null,
        tenantId: row.tenantId,
        beforeJson,
        afterJson,
      } : null, async () => null, { op: 'exception-expiry' });
      if (result) expired += 1;
    } catch (e) {
      logger.warn({ findingId: row.id, err: String((e as any)?.message || e).slice(0, 160) }, 'Exception expiry could not reopen one finding — continuing');
    }
  }

  // `take` was reached, so there may be more: report the bound rather than
  // implying the backlog is clear.
  const truncated = rows.length >= MAX_EXPIRE_PER_PASS;
  if (expired || truncated) {
    logger.info({ expired, scanned: rows.length, truncated }, 'Expired dismissal windows reopened');
  }
  return { ran: true, declined: null, expired, scanned: rows.length, truncated };
}

if (process.env.NODE_ENV !== 'test' && process.env.EXCEPTION_EXPIRY_INTERVAL_MS !== 'off') {
  const raw = process.env.EXCEPTION_EXPIRY_INTERVAL_MS;
  const ms = raw !== undefined ? parseInt(raw, 10) : 15 * 60 * 1000;
  const every = Number.isFinite(ms) && ms > 0 ? ms : 15 * 60 * 1000;
  registerWorker({
    name: 'exception-expiry',
    stop: () => { shuttingDown = true; },
    timers: scheduleWorkerTick('exceptionExpiry', () => expireDismissals().then((r) => {
      if (!r.ran) logger.debug({ declined: r.declined }, 'Exception expiry did not run');
    }), { firstDelayMs: 2 * 60 * 1000, intervalMs: every }),
  });
  logger.info(`Exception expiry scheduled every ${every}ms`);
}
