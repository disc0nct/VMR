import { prisma, isDbAvailable } from '../lib/prisma.js';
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
 */
export async function checkOverdue(): Promise<{ overdue: OverdueFinding[]; count: number }> {
  const now = new Date();
  let overdue: OverdueFinding[] = [];

  const dbOk = await isDbAvailable();
  if (dbOk) {
    const rows = await prisma.finding.findMany({
      where: {
        slaDue: { lt: now },
        status: { notIn: ['verified_fixed', 'verified', 'dismissed', 'rolled_back'] },
      },
      include: { vulnerability: true },
    });
    overdue = rows.map((r) => ({ id: r.id, deviceId: r.deviceId, cveId: r.vulnerability.cveId, slaDue: r.slaDue!, riskScore: r.riskScore }));
  } else {
    const mod: any = await import('../modules/vuln/routes.js');
    const findings: any[] = mod.findings;
    overdue = findings
      .filter((f) => f.slaDue && new Date(f.slaDue) < now && !['verified_fixed', 'verified', 'dismissed', 'rolled_back'].includes(f.status))
      .map((f) => ({ id: f.id, deviceId: f.deviceId, cveId: f.vulnerability.cveId, slaDue: new Date(f.slaDue), riskScore: f.riskScore }));
  }

  if (overdue.length) {
    logger.warn({ overdue: overdue.length, sample: overdue.slice(0, 2) }, 'SLA overdue findings detected');
    // Emit audit + webhook via dynamic import to avoid cycle
    try {
      const auditMod: any = await import('../modules/audit/routes.js');
      if (auditMod.appendAudit) {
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

// If run as worker cron, interval from env
if (process.env.SLA_CHECK_INTERVAL_MS) {
  const ms = parseInt(process.env.SLA_CHECK_INTERVAL_MS, 10) || 3600000;
  setInterval(() => checkOverdue().catch((e) => logger.error(e)), ms);
  logger.info(`SLA checker scheduled every ${ms}ms`);
}
