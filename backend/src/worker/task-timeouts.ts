// Remediation timeout sweeper (Tier 2 stability).
//
// A dispatched/executing task whose agent goes silent past its action budget
// is failed server-side, classified, fed to the circuit breaker, and — for
// transient/timeout failures under the retry cap — re-queued automatically
// with backoff metadata in the audit trail.
//
// Startup cron at the bottom: first sweep 90s after boot, then every 60s,
// skipped when NODE_ENV=test (the exported sweepTimedOutTasks() is pure
// enough to call directly from tests with an injected now).
import { prisma, isDbAvailable } from '../lib/prisma.js';
import { isSqliteUrl } from '../lib/db.js';
import { actionTimeoutMs, MAX_AUTO_RETRIES, type FailureClassification } from '../modules/remediation/timeouts.js';
import { taskIndexFields } from '../lib/finding-index.js';

const ACTIVE_STATUSES = ['dispatched', 'executing'];

export type SweepOutcome = { timedOut: number; retried: number; parked: number };

/**
 * Fail every active task that exceeded its action budget, then auto-retry
 * transient/timeout failures up to MAX_AUTO_RETRIES (per device+CVE+action
 * chain within the last 24h) and park anything beyond that for an operator.
 */
export async function sweepTimedOutTasks(now: number = Date.now()): Promise<SweepOutcome> {
  const out: SweepOutcome = { timedOut: 0, retried: 0, parked: 0 };
  if (!(await isDbAvailable())) return out;

    const active = await prisma.remediationTask.findMany({
      where: { status: { in: ACTIVE_STATUSES } },
      select: { id: true, deviceId: true, action: true, paramsJson: true, payloadHash: true, signature: true, findingId: true, tenantId: true, dryRun: true, resultJson: true, updatedAt: true },
      take: 200,
      orderBy: { updatedAt: 'asc' },
    });

  for (const t of active) {
    const budget = actionTimeoutMs(String(t.action));
    const idleMs = now - new Date(t.updatedAt).getTime();
    if (idleMs <= budget) continue;

    // How many attempts has this device+action chain already burned in 24h?
    // (terminal tasks incl. this soon-to-be-failed one)
    const since = new Date(now - 24 * 60 * 60 * 1000);
    const prior = await prisma.remediationTask.findMany({
      where: {
        deviceId: t.deviceId,
        action: t.action,
        updatedAt: { gte: since },
      },
      select: { id: true, status: true },
    });
    const attempt = prior.length; // including this one

    // Preserve any agent-supplied result already on the row (live incident:
    // a resurrected task carried a real exit-127 agent result that the
    // timeout marker overwrote). Timeout metadata overlays it; the agent's
    // exitCode/stdout/attestation survive for forensics.
    let priorResult: any = {};
    try { priorResult = typeof t.resultJson === 'string' ? JSON.parse(t.resultJson) : (t.resultJson || {}); } catch { priorResult = {}; }
    const resultJson: any = {
      ...priorResult,
      timeout: true,
      errorClass: 'timeout' as const,
      reason: `No agent result within ${Math.round(budget / 60000)} min`,
      receivedAt: new Date(now).toISOString(),
    };
    await prisma.remediationTask.update({
      where: { id: t.id },
      data: { status: 'failed', resultJson: (isSqliteUrl() ? JSON.stringify(resultJson) : resultJson) as any },
    });
    out.timedOut++;
    // Round-5 (A1/E1): a timed-out task must demote its promoted finding too -
    // otherwise 'in_progress' findings linger with no live work and the
    // reopenable-state machinery never sees them.
    try {
      const { promoteLinkedFinding } = await import('../modules/remediation/routes.js');
      await promoteLinkedFinding((t as any).findingId, 'failed', ['in_progress', 'remediation_approved']);
    } catch {}

    try {
      const a: any = await import('../modules/audit/routes.js');
      await a.appendAudit({ action: 'remediation.timeout', targetType: 'remediation', targetId: t.id, afterJson: { deviceId: t.deviceId, action: t.action, budgetMinutes: Math.round(budget / 60000), attempt } });
    } catch {}

    // Feed the circuit breaker (timeout is a failure for tripping purposes)
    try {
      const { getRemediationBreaker } = await import('../modules/remediation/breaker-instance.js');
      getRemediationBreaker().record(String(t.deviceId), String(t.action), 'timeout');
    } catch {}

    // Retry chain: same device+action (+same CVE when params carry one)
    const params: any = parseMaybeJson(t.paramsJson);
    const cve: string | null = typeof params?.cve === 'string' ? params.cve : null;
    const terminalPrior = await prisma.remediationTask.findMany({
      where: {
        deviceId: t.deviceId,
        action: t.action,
        status: { in: ['failed', 'verified', 'success', 'rolled_back', 'rejected'] },
        // Windowed count: terminal tasks OLDER than `since` (24h, above) are
        // excluded — ancient history must neither park retries prematurely
        // nor grant extra retries (behavioral pin: task-timeouts.test.ts).
        updatedAt: { gte: since },
        ...(cve ? { targetCve: cve } : {}),
      },
      select: { id: true },
    });
    const retriesAlready = terminalPrior.length - 1; // excluding the one we just failed
    const classification: FailureClassification = { errorClass: 'timeout', retryable: true, detail: 'agent silent past budget' };

    if (retriesAlready < MAX_AUTO_RETRIES) {
      const payloadHash = t.payloadHash; // identical params → identical hash/signature
      await prisma.remediationTask.create({
        data: {
          tenantId: t.tenantId,
          deviceId: t.deviceId,
          findingId: t.findingId,
          ...taskIndexFields(params),
          action: t.action,
          paramsJson: t.paramsJson,
          payloadHash,
          signature: t.signature,
          status: 'scheduled',
          dryRun: Boolean(t.dryRun),
        } as any,
      });
      out.retried++;
      try {
        const a: any = await import('../modules/audit/routes.js');
        await a.appendAudit({ action: 'remediation.auto_retry', targetType: 'remediation', targetId: t.id, afterJson: { deviceId: t.deviceId, action: t.action, attempt: retriesAlready + 2, classification: classification.errorClass } });
      } catch {}
    } else {
      out.parked++;
      try {
        const a: any = await import('../modules/audit/routes.js');
        await a.appendAudit({ action: 'remediation.needs_attention', targetType: 'remediation', targetId: t.id, afterJson: { deviceId: t.deviceId, action: t.action, retriesExhausted: MAX_AUTO_RETRIES, classification: classification.errorClass, reason: 'retries exhausted', taskId: t.id } });
      } catch {}
    }
  }
  return out;
}

function parseMaybeJson(v: any): any {
  if (v == null) return null;
  if (typeof v === 'object') return v;
  if (typeof v === 'string') { try { return JSON.parse(v); } catch { return null; } }
  return null;
}

// Startup cron: skip under test (NODE_ENV=test) so suites can call
// sweepTimedOutTasks() directly with injected time.
if (process.env.NODE_ENV !== 'test') {
  const run = () => sweepTimedOutTasks().catch((e) => console.warn('[task-timeouts] sweep failed', String(e).slice(0, 200)));
  setTimeout(run, 90 * 1000);
  setInterval(run, 60 * 1000);
}
