import { prisma, isDbAvailable } from '../lib/prisma.js';
import { hasConfiguredDatabase } from '../lib/db.js';
import { exceptionActiveState } from '../lib/eol-exception.js';
import { FINDING_SETTLED } from '../lib/statuses.js';
import { registerWorker, scheduleWorkerTick } from './worker-registry.js';
import pino from 'pino';
const logger = pino({ level: process.env.LOG_LEVEL || 'info' });

export interface OverdueFinding {
  id: string;
  deviceId: string;
  cveId: string;
  slaDue: Date;
  riskScore: number;
}

/**
 * Checks for overdue findings (slaDue < now and not verified/dismissed).
 * Emits audit event and triggers webhook dispatcher (if available).
 * Works with both Prisma DB and in-memory fallback.
 *
 * EOL exceptions: findings whose device has an active (unexpired, quorum-met)
 * EolException are suppressed here — audited as sla.suppressed_eol_exception,
 * no dispatcher call. Expiry re-escalates naturally: the detector finding stays
 * open, so once the exception expires the finding is overdue again.
 */
export async function checkOverdue(): Promise<{ overdue: OverdueFinding[]; count: number }> {
  const now = new Date();
  let overdue: OverdueFinding[] = [];

  // P2 Task 24. No new sweep claims after shutdown begins, so the count this
  // returns is either a real sweep of the database or nothing at all.
  if (shuttingDown) return { overdue: [], count: 0 };

  // P2 Task 24. The in-memory arm is reachable ONLY when no database is
  // configured at all (genuine demo mode), never when a configured one cannot
  // be reached.
  //
  // It used to be `isDbAvailable() ? prisma : memory`, and those are two very
  // different situations. `isDbAvailable()` returns false both when
  // DATABASE_URL is unset (a real demo with rows in the memory store) and when
  // `SELECT 1` threw — a torn client, a locked SQLite file, a database being
  // migrated, and, during shutdown, a client that has just been disconnected.
  // Measured with the overdue fixture present and the client refusing to
  // answer: the healthy run reported count 1, the dead-client run reported
  // `{overdue: [], count: 0}` from an EMPTY memory store. That is a
  // fabricated outcome — the fleet's overdue backlog reported as clear because
  // the sweeper could not read the database — and it is the same
  // memory-arm-on-a-failing-primary shape `lib/db.ts withDbWrite` was hardened
  // against. The rule here is that rule, verbatim: a configured primary that
  // throws is an outage, not an empty database.
  if (!hasConfiguredDatabase()) {
    const mod: any = await import('../modules/vuln/routes.js');
    const findings: any[] = mod.findings;
    overdue = findings
      .filter((f) => f.slaDue && new Date(f.slaDue) < now && !FINDING_SETTLED.includes(f.status))
      .map((f) => ({ id: f.id, deviceId: f.deviceId, cveId: f.vulnerability.cveId, slaDue: f.slaDue!, riskScore: f.riskScore }));
    // Falls through to the shared audit + dispatch tail below, exactly as the
    // old `else` arm did: a demo run still announces the findings it found.
    // The EOL-exception lookup is the one step that needs a database, and it
    // is guarded on the same condition.
  } else if (!(await isDbAvailable())) {
    // Do not fabricate. Returning a count here is the defect; refusing to
    // report the sweep at all is the fix, and it is distinguishable from a
    // clean sweep by the caller.
    logger.warn('SLA check skipped — configured database did not answer; refusing to report an empty backlog from memory');
    return { overdue: [], count: 0, unavailable: true } as any;
  }
  const dbOk = hasConfiguredDatabase() && (await isDbAvailable());
  if (dbOk) {
    // Paginated (batch 500): an unbounded findMany OOMs on large fleets and
    // holds the SQLite lock for the whole table scan. Rows are mapped to
    // light OverdueFinding structs PER PAGE (never accumulate full rows with
    // vulnerability includes). Keyset walk (id-asc, `id > lastId`) instead of
    // skip/take: concurrent inserts shift offsets and rows would be skipped
    // or revisited; keyset has no offsets to shift. Order is id-asc rather
    // than slaDue-asc (notification order is cosmetic; coverage is what
    // matters and the walk covers everything).
    const rows: OverdueFinding[] = [];
    let lastId = '';
    for (;;) {
      const page: any[] = await prisma.finding.findMany({
        where: {
          slaDue: { lt: now },
          status: { notIn: [...FINDING_SETTLED] },
          ...(lastId ? { id: { gt: lastId } } : {}),
        },
        include: { vulnerability: true },
        take: 500,
        orderBy: { id: 'asc' },
      });
      if (!page.length) break;
      for (const r of page) {
        rows.push({ id: r.id, deviceId: r.deviceId, cveId: r.vulnerability.cveId, slaDue: r.slaDue!, riskScore: r.riskScore });
        lastId = r.id;
      }
      if (page.length < 500) break;
    }
    overdue = rows;
  }

  // EOL exception handling for overdue candidates: an active (unexpired,
  // quorum-met) exception for the device relieves SLA pressure — suppressed
  // findings are audited as sla.suppressed_eol_exception (debug-level, no
  // dispatcher call). An expired exception is encountered as re-escalation:
  // audited as lifecycle.exception_expired, then the finding is simply overdue
  // again (detector stays open — no extra machinery needed).
  // Activation uses the shared exceptionActiveState predicate (lib/eol-exception),
  // evaluated per-exception and fail-closed: a malformed/unreadable row counts as
  // NOT active (suppression off, SLA pressure on) and never aborts the whole pass.
  try {
    if (dbOk && overdue.length) {
      const deviceIds = [...new Set(overdue.map((o) => o.deviceId))];
      const exceptions = await prisma.eolException.findMany({ where: { deviceId: { in: deviceIds } } });
      const byDevice = new Map(exceptions.map((e) => [e.deviceId, e]));
      const stillOverdue: OverdueFinding[] = [];
      const expiredSeen = new Set<string>();
      for (const o of overdue) {
        const exc = byDevice.get(o.deviceId);
        if (!exc) {
          stillOverdue.push(o);
          continue;
        }
        let active = false;
        let expired = false;
        try {
          const state = exceptionActiveState(exc, now.getTime());
          active = state.active;
          expired = state.expired;
        } catch {
          active = false;
          expired = false;
        }
        if (active) {
          logger.debug({ findingId: o.id, deviceId: o.deviceId, exceptionId: exc.id }, 'SLA suppressed by EOL exception');
          try {
            const auditMod: any = await import('../modules/audit/routes.js');
            if (auditMod.appendAudit) {
              await auditMod.appendAudit({ action: 'sla.suppressed_eol_exception', targetType: 'finding', targetId: o.id, beforeJson: { slaDue: o.slaDue }, afterJson: { suppressed: true, exceptionId: exc.id, cve: o.cveId } });
            }
          } catch {}
          continue;
        }
        if (expired && !expiredSeen.has(exc.id)) {
          expiredSeen.add(exc.id);
          logger.debug({ exceptionId: exc.id, deviceId: exc.deviceId }, 'EOL exception expired — finding re-escalated');
          try {
            const auditMod: any = await import('../modules/audit/routes.js');
            if (auditMod.appendAudit) {
              await auditMod.appendAudit({ action: 'lifecycle.exception_expired', targetType: 'eol_exception', targetId: exc.id, afterJson: { deviceId: exc.deviceId, expiresAt: exc.expiresAt } });
            }
          } catch {}
        }
        stillOverdue.push(o);
      }
      overdue = stillOverdue;
    }
  } catch {}

  if (overdue.length) {
    logger.warn({ overdue: overdue.length, sample: overdue.slice(0, 2) }, 'SLA overdue findings detected');
    // Emit audit + webhook via dynamic import to avoid cycle.
    // P3: audit the full count, not just the first 10 rows — the remainder
    // previously dispatched to the webhook with no audit trail at all.
    try {
      const auditMod: any = await import('../modules/audit/routes.js');
      if (auditMod.appendAudit) {
        await auditMod.appendAudit({
          action: 'sla.overdue',
          targetType: 'system',
          targetId: 'sla-sweep',
          afterJson: {
            count: overdue.length,
            sample: overdue.slice(0, 10).map((o: any) => ({ findingId: o.id, deviceId: o.deviceId, cve: o.cveId, slaDue: o.slaDue })),
          },
        });
        for (const o of overdue.slice(0, 10)) {
          await auditMod.appendAudit({ action: 'sla.overdue', targetType: 'finding', targetId: o.id, beforeJson: { slaDue: o.slaDue }, afterJson: { overdue: true, cve: o.cveId } });
        }
      }
    } catch {}
    try {
      const disp: any = await import('../modules/integration/dispatcher.js');
      if (disp.dispatch) await disp.dispatch('sla.overdue', { overdue, count: overdue.length });
    } catch {}
  }

  return { overdue, count: overdue.length };
}

// If run as worker cron, interval from env (default: every 1h in prod).
// Previously only self-scheduled when SLA_CHECK_INTERVAL_MS was set, so a
// default production boot never ticked the SLA overdue path. Skipped under
// NODE_ENV=test like every other worker cron.
//
// P2 Task 24: armed through the worker registry and latched by its stop hook.
// This is the worker whose output is a COUNT ("N findings are overdue"), and
// an SLA breach that is silently not reported is indistinguishable from a
// breach that is not happening.
let shuttingDown = false;
/** Test-only reader; production has no way to clear the latch. */
export function slaCheckerShuttingDown(): boolean { return shuttingDown; }

if (process.env.NODE_ENV !== 'test' && process.env.SLA_CHECK_INTERVAL_MS !== 'off') {
  const raw = process.env.SLA_CHECK_INTERVAL_MS;
  const ms = raw !== undefined ? parseInt(raw, 10) : 3600000;
  const every = Number.isFinite(ms) && ms > 0 ? ms : 3600000;
  registerWorker({
    name: 'slaChecker',
    stop: () => { shuttingDown = true; },
    timers: scheduleWorkerTick('slaChecker', () => checkOverdue(), { firstDelayMs: 60 * 1000, intervalMs: every }),
  });
  logger.info(`SLA checker scheduled every ${every}ms`);
}
