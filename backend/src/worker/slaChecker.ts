import { prisma, isDbAvailable } from '../lib/prisma.js';
import { exceptionActiveState } from '../lib/eol-exception.js';
import { FINDING_SETTLED } from '../lib/statuses.js';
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

  const dbOk = await isDbAvailable();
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
  } else {
    const mod: any = await import('../modules/vuln/routes.js');
    const findings: any[] = mod.findings;
    overdue = findings
      .filter((f) => f.slaDue && new Date(f.slaDue) < now && !FINDING_SETTLED.includes(f.status))
      .map((f) => ({ id: f.id, deviceId: f.deviceId, cveId: f.vulnerability.cveId, slaDue: new Date(f.slaDue), riskScore: f.riskScore }));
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
if (process.env.NODE_ENV !== 'test' && process.env.SLA_CHECK_INTERVAL_MS !== 'off') {
  const raw = process.env.SLA_CHECK_INTERVAL_MS;
  const ms = raw !== undefined ? parseInt(raw, 10) : 3600000;
  const every = Number.isFinite(ms) && ms > 0 ? ms : 3600000;
  setTimeout(() => checkOverdue().catch((e) => logger.error(e)), 60 * 1000);
  setInterval(() => checkOverdue().catch((e) => logger.error(e)), every);
  logger.info(`SLA checker scheduled every ${every}ms`);
}
