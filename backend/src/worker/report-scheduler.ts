/**
 * F-16 scheduled report worker.
 *
 * Every tick considers enabled schedules whose next UTC occurrence is due. A
 * schedule is advanced (`lastRunAt`) whether the delivery succeeds or fails, so
 * a dead relay is not hammered every five minutes; the failure is recorded and
 * audited. Without an SMTP relay the pass declines instead of marking rows
 * "sent" - a schedule is only ever advanced by an attempt that really ran.
 */
import pino from 'pino';
import { prisma, isDbAvailable } from '../lib/prisma.js';
import { withDurableWrite } from '../lib/db.js';
import { readIntegrationConfig } from '../lib/integration-credentials.js';
import { smtpConfigFrom, sendSmtpMail } from '../lib/smtp.js';
import { parseReportPeriod, periodWindow } from '../modules/report/period-contract.js';
import { parseRecipients, renderScheduledReport, reportScheduleDue } from '../modules/report/schedule.js';
import { registerWorker, scheduleWorkerTick } from './worker-registry.js';

const logger = pino({ level: process.env.LOG_LEVEL || 'info' });

export interface ReportSchedulerOutcome {
  ran: boolean;
  declined: 'database-unavailable' | 'smtp-unavailable' | 'already-running' | 'shutting-down' | null;
  sent: number;
  failed: number;
}

let inFlight = false;
let shuttingDown = false;

/** Test-only latch reset after a deliberately parked pass. */
export function resetReportSchedulerForTests(): void {
  inFlight = false;
  shuttingDown = false;
}

function decline(why: ReportSchedulerOutcome['declined']): ReportSchedulerOutcome {
  return { ran: false, declined: why, sent: 0, failed: 0 };
}

/** One bounded pass; exported for tests and the manual route. */
export async function runReportSchedulerPass(now: Date = new Date()): Promise<ReportSchedulerOutcome> {
  if (shuttingDown) return decline('shutting-down');
  if (inFlight) return decline('already-running');
  inFlight = true;
  try {
    if (!(await isDbAvailable())) return decline('database-unavailable');
    const smtp = smtpConfigFrom(await readIntegrationConfig('smtp'));
    if (!smtp) return decline('smtp-unavailable');

    const rows = await prisma.reportSchedule.findMany({ where: { enabled: true }, orderBy: { updatedAt: 'asc' }, take: 50 });
    const due = rows.filter((row) => reportScheduleDue({
      cadence: row.cadence,
      hourUtc: row.hourUtc,
      weekday: row.weekday,
      lastRunAt: row.lastRunAt,
      createdAt: row.createdAt,
    }, now)).slice(0, 20);

    let sent = 0;
    let failed = 0;
    for (const schedule of due) {
      let status = 'failed';
      let errorText: string | null = null;
      try {
        const parsed = parseReportPeriod(schedule.period);
        if (!parsed.ok) throw new Error(`invalid stored period: ${parsed.error}`);
        const window = periodWindow(parsed.period);
        const reportSummary: any = await import('../modules/report/summary.js');
        const { metrics } = await reportSummary.computeSummaryData(window, undefined, {
          kind: 'tenant',
          tenantId: schedule.tenantId,
          reason: 'scheduled report',
        });
        const tenant = await prisma.tenant.findUnique({ where: { id: schedule.tenantId }, select: { name: true } });
        const rendered = renderScheduledReport({
          tenantName: tenant?.name || schedule.tenantId,
          window,
          generatedAt: new Date().toISOString(),
          metrics,
        });
        const delivery = await sendSmtpMail(smtp, {
          to: parseRecipients(schedule.recipients),
          subject: rendered.subject,
          text: rendered.text,
          html: rendered.html,
        });
        if (delivery.ok) {
          status = 'delivered';
          sent += 1;
        } else {
          errorText = `${delivery.code}${delivery.detail ? `: ${delivery.detail}` : ''}`;
          failed += 1;
        }
      } catch (error: any) {
        errorText = String(error?.message || error).slice(0, 200);
        failed += 1;
      }

      await withDurableWrite(
        (tx) => tx.reportSchedule.update({
          where: { id: schedule.id },
          data: { lastRunAt: now, lastStatus: status, lastError: errorText },
        }),
        () => ({
          action: status === 'delivered' ? 'report.scheduled_sent' : 'report.scheduled_failed',
          targetType: 'report_schedule',
          targetId: schedule.id,
          tenantId: schedule.tenantId,
          afterJson: { period: schedule.period, status, error: errorText, at: now.toISOString() },
        }),
        () => { throw new Error('report schedule update requires a configured database'); },
      ).catch((error) => {
        logger.warn({ err: String((error as any)?.message || error).slice(0, 160) }, 'report scheduler could not record the attempt');
      });
    }

    if (sent || failed) logger.info({ sent, failed }, 'Scheduled reports processed');
    return { ran: true, declined: null, sent, failed };
  } finally {
    inFlight = false;
  }
}

const intervalMs = (() => {
  const raw = Number(process.env.REPORT_SCHEDULER_INTERVAL_MS);
  return Number.isFinite(raw) && raw > 0 ? raw : 5 * 60 * 1000;
})();

if (process.env.NODE_ENV !== 'test' && process.env.REPORT_SCHEDULER_INTERVAL_MS !== 'off') {
  registerWorker({
    name: 'report-scheduler',
    stop: () => { shuttingDown = true; },
    timers: scheduleWorkerTick('report-scheduler', () => runReportSchedulerPass().then((result) => {
      if (!result.ran) logger.debug({ declined: result.declined }, 'Report scheduler pass did not run');
    }), { firstDelayMs: 90 * 1000, intervalMs }),
  });
  logger.info(`Report scheduler scheduled every ${intervalMs}ms`);
}
