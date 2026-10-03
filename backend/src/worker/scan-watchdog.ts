// Scan + fleet-liveness watchdog (field-test round 3, "no alerting on scan
// failure / stale heartbeat" gap). Self-scheduled on import like the other
// workers (main.ts side-effect import).
//
//  1. Scan budget: a requested/running scan older than SCAN_BUDGET_MS never
//     got its inventory back (agent died mid-trivy, queue poisoned, host gone).
//     Fail it, audit scan.failed, dispatch the webhook. Ingested results that
//     still arrive late re-open the cycle naturally (next ingest completes any
//     requested/running rows; a failed row just records the outage).
//  2. Offline alert: a device whose Agent beat goes silent past the alert
//     window fires agent.offline once per device per ALERT_COOLDOWN (in-memory
//     dedupe; a restart may re-alert once - acceptable, this is a nudge).
import { prisma, isDbAvailable } from '../lib/prisma.js';
import { registerWorker, scheduleWorkerTick } from './worker-registry.js';

export const SCAN_BUDGET_MS = 30 * 60 * 1000;
export const OFFLINE_ALERT_AFTER_MS = 10 * 60 * 1000;
export const OFFLINE_ALERT_COOLDOWN_MS = 6 * 60 * 60 * 1000;

const lastOfflineAlertAt = new Map<string, number>();

// P2: overlap guard. A slow tick (large stuck set, slow audit/dispatch)
// re-entered here double-failed scans with double scan.failed audits +
// webhook dispatches (same guard family as task-timeouts/auto-dispatch).
let watchdogRunning = false;

export async function sweepScanWatchdog(now: number = Date.now()): Promise<{ scansFailed: number; offlineAlerts: number }> {
  const out = { scansFailed: 0, offlineAlerts: 0 };
  if (shuttingDown) return out;
  if (watchdogRunning) return out;
  watchdogRunning = true;
  try {
    return await sweepScanWatchdogInner(now, out);
  } finally {
    watchdogRunning = false;
  }
}

async function sweepScanWatchdogInner(now: number, out: { scansFailed: number; offlineAlerts: number }): Promise<{ scansFailed: number; offlineAlerts: number }> {
  if (!(await isDbAvailable())) return out;
  const auditMod: any = await import('../modules/audit/routes.js').catch(() => ({}));
  const dispatcher: any = await import('../modules/integration/dispatcher.js').catch(() => ({}));

  // 1) stuck scans
  try {
    const cutoff = new Date(now - SCAN_BUDGET_MS);
    const stuck = await prisma.scan.findMany({
      // startedAt is NOT NULL with @default(now()) on BOTH providers. A
      // null-equality arm MUST NOT be added here: Prisma rejects null
      // equality on NOT NULL columns at query-validation time, the throw
      // is swallowed by the catch-all below, and the ENTIRE stuck-scan sweep
      // silently stops failing anything (found live 2026-09-17: scansFailed
      // was permanently 0). Plain lt filter only.
      where: { status: { in: ['requested', 'running'] }, startedAt: { lt: cutoff } },
      // P2: deterministic order (startedAt, id) — uncapped takes without
      // orderBy page nondeterministically and can starve rows.
      orderBy: [{ startedAt: 'asc' }, { id: 'asc' }],
      take: 100,
      select: { id: true, deviceId: true, status: true, startedAt: true },
    });
    for (const sc of stuck) {
      // Conditional fail: an agent ingest completing this scan concurrently
      // must win — never flip a completed/failed row back to failed.
      const r = await prisma.scan.updateMany({
        where: { id: sc.id, status: { in: ['requested', 'running'] } },
        data: { status: 'failed', finishedAt: new Date(), reportHash: null } as any,
      }).catch(() => ({ count: 0 }));
      if (r.count !== 1) continue;
      out.scansFailed++;
      try {
        if (auditMod.appendAudit) await auditMod.appendAudit({ action: 'scan.failed', targetType: 'scan', targetId: sc.id, afterJson: { deviceId: sc.deviceId, reason: 'agent did not return inventory within budget', startedAt: sc.startedAt } });
      } catch {}
      try { if (dispatcher.dispatch) await dispatcher.dispatch('scan.failed', { scanId: sc.id, deviceId: sc.deviceId }); } catch {}
    }
  } catch { /* watchdog must never crash the tick */ }

  // 2) silent hosts
  try {
    const silentAfter = new Date(now - OFFLINE_ALERT_AFTER_MS);
    const silent = await prisma.agent.findMany({
      // Same rule as startedAt above: lastHeartbeat is NOT NULL — no
      // null-equality arm (it would void the whole silent-host sweep the same
      // way). Behavioral contract is the age cutoff (test-pinned).
      where: { lastHeartbeat: { lt: silentAfter } },
      orderBy: [{ lastHeartbeat: 'asc' }, { deviceId: 'asc' }],
      take: 200,
      select: { deviceId: true, lastHeartbeat: true },
    });
    for (const a of silent) {
      const last = lastOfflineAlertAt.get(a.deviceId) || 0;
      if (now - last < OFFLINE_ALERT_COOLDOWN_MS) continue;
      lastOfflineAlertAt.set(a.deviceId, now);
      out.offlineAlerts++;
      try { if (dispatcher.dispatch) await dispatcher.dispatch('agent.offline', { deviceId: a.deviceId, lastHeartbeat: a.lastHeartbeat }); } catch {}
    }
    // prune the dedupe map for devices that recovered
    for (const [id, at] of lastOfflineAlertAt) if (now - at > 24 * 60 * 60 * 1000) lastOfflineAlertAt.delete(id);
  } catch {}

  return out;
}

// P2 Task 24: armed through the worker registry, and latched by its stop hook.
// The latch is load-bearing for the `scansFailed` counter: this worker's
// `updateMany` already fails closed (a throw is treated as "not claimed", so
// the count stays honest), but the offline-alert arm has no such guard — it
// stamps an in-memory dedupe entry and dispatches a webhook, so a tick that
// runs after `$disconnect` can raise `agent.offline` for a host that is merely
// unreachable because the backend is going down.
let shuttingDown = false;
/** Test-only reader; production has no way to clear the latch. */
export function scanWatchdogShuttingDown(): boolean { return shuttingDown; }

if (process.env.NODE_ENV !== 'test') {
  const run = () => sweepScanWatchdog().catch((e) => console.warn('[scan-watchdog] sweep failed', String(e).slice(0, 200)));
  registerWorker({
    name: 'scan-watchdog',
    stop: () => { shuttingDown = true; },
    timers: scheduleWorkerTick('scan-watchdog', run, { firstDelayMs: 120 * 1000, intervalMs: 5 * 60 * 1000 }),
  });
}
