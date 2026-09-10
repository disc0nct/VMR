/**
 * Real-time agent liveness tracking.
 *
 * Two mechanisms combine so the UI reflects host status within seconds:
 *
 * 1. In-memory liveness registry — every authenticated agent request
 *    (heartbeat / inventory / result) refreshes `lastSeen`. A device is
 *    "live" while now - lastSeen < OFFLINE_AFTER_MS.
 *
 * 2. Socket-drop hook — the 25s long-poll heartbeat holds a TCP connection
 *    open most of the time. When that request closes BEFORE the server
 *    responds, the agent crashed or lost connectivity: markOfflineNow()
 *    flips the DB status instantly (sub-second, no waiting for timeouts).
 *
 * The 15s sweeper persists state flips to the Agent table so the fleet view
 * is correct even without traffic, and survives backend restarts via the
 * DB-lastHeartbeat fallback (a fresh backend trusts a recent lastHeartbeat
 * until the first live beat repopulates the registry).
 */
import { prisma, isDbAvailable } from './prisma.js';

/** Heartbeat cadence (agent long-polls 25s + sleeps ~5s + jitter). */
export const HEARTBEAT_INTERVAL_MS = 30_000;
/** A device is offline after this much silence (3 missed beats). */
export const OFFLINE_AFTER_MS = 90_000;

const lastSeen = new Map<string, number>();

/** Record a live contact from a device (any authenticated agent request). */
export function markAlive(deviceId: string): void {
  if (deviceId) lastSeen.set(deviceId, Date.now());
}

/** Socket-drop hook: the long-poll connection closed unexpectedly. */
export function markOfflineNow(deviceId: string): void {
  if (!deviceId) return;
  lastSeen.delete(deviceId);
  // Persist immediately (fire-and-forget): the fleet view reads this.
  void (async () => {
    try {
      if (!(await isDbAvailable())) return;
      const a = await prisma.agent.findUnique({ where: { deviceId }, select: { id: true, status: true } });
      if (a && a.status !== 'offline') {
        await prisma.agent.update({ where: { id: a.id }, data: { status: 'offline' } });
      }
    } catch { /* best-effort */ }
  })();
}

/**
 * Pure liveness decision for a device: live when the registry has a fresh
 * beat, or (backend restarted / registry cold) when the DB lastHeartbeat is
 * itself within the offline window. `nowMs` injectable for tests.
 */
export function isLive(deviceId: string, dbLastHeartbeat: Date | string | null | undefined, nowMs: number = Date.now()): boolean {
  const ls = lastSeen.get(deviceId);
  if (ls !== undefined) return nowMs - ls < OFFLINE_AFTER_MS;
  if (!dbLastHeartbeat) return false;
  const t = new Date(dbLastHeartbeat).getTime();
  return Number.isFinite(t) && nowMs - t < OFFLINE_AFTER_MS;
}

/**
 * Sweeper tick: flip Agent.status rows whose persisted state disagrees with
 * liveness. Runs every 15s; touches only rows whose state actually changed.
 */
export async function sweepLiveness(): Promise<void> {
  try {
    if (!(await isDbAvailable())) return;
    const agents = await prisma.agent.findMany({ select: { deviceId: true, status: true, lastHeartbeat: true } });
    for (const a of agents) {
      const live = isLive(a.deviceId, a.lastHeartbeat);
      const want = live ? 'active' : 'offline';
      if (a.status !== want) {
        await prisma.agent.update({ where: { id: (a as any).id }, data: { status: want } });
      }
    }
  } catch { /* never crash the process over status sweeps */ }
}

let sweepStarted = false;

/** Start the 15s liveness sweeper (idempotent, skipped in tests via env). */
export function startLivenessSweeper(intervalMs: number = 15_000): void {
  if (sweepStarted) return;
  sweepStarted = true;
  const timer = setInterval(() => { void sweepLiveness(); }, Math.max(5_000, intervalMs));
  // Never hold the process open just for the sweeper.
  if (typeof timer.unref === 'function') timer.unref();
}
