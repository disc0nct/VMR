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
/** A device is offline after this much silence (3 missed beats). Tunable via
 *  VMR_LIVENESS_MS (field-test round 3: a 24s VM reboot never flipped the
 *  dot; on slow-to-reboot fleets operators may want a wider window). Floor
 *  45s (never below 1.5 missed beats), ceiling 10min. */
export const OFFLINE_AFTER_MS = Math.min(600_000, Math.max(45_000, Number(process.env.VMR_LIVENESS_MS) || 90_000));

const lastSeen = new Map<string, number>();
// P2 cap: unknown device ids used to grow this map without bound (every
// unauthenticated id that reached markAlive added an entry that sweepLiveness
// iterated every 15s). Cap + stale-eviction below bound it; callers only
// mark KNOWN devices now (markAlive moved past the 404s).
const LAST_SEEN_CAP = 50000;

/** Record a live contact from a device (any authenticated agent request). */
export function markAlive(deviceId: string): void {
  if (!deviceId) return;
  if (!lastSeen.has(deviceId) && lastSeen.size >= LAST_SEEN_CAP) {
    // Evict the oldest-inserted entry (Maps iterate insertion order).
    const oldest = lastSeen.keys().next();
    if (!oldest.done) lastSeen.delete(oldest.value);
  }
  lastSeen.set(deviceId, Date.now());
}

/** Socket-drop hook: the long-poll connection closed unexpectedly.
 * Batched to avoid DB write storms on fleet flap: coalesces rapid drops per
 * device (5s window) and serializes via a queue drained every 2s. */
const pendingOffline = new Map<string, number>();
let offlineFlushTimer: any = null;
function scheduleOfflineFlush(): void {
  if (offlineFlushTimer) return;
  offlineFlushTimer = setTimeout(() => {
    offlineFlushTimer = null;
    void flushPendingOffline();
  }, 2000);
  try { offlineFlushTimer.unref?.(); } catch {}
}
async function flushPendingOffline(): Promise<void> {
  if (pendingOffline.size === 0) return;
  const batch = [...pendingOffline.entries()];
  pendingOffline.clear();
  try {
    if (!(await isDbAvailable())) return;
    // Single query for all pending devices
    const ids = batch.map(([id]) => id);
    const rows: any[] = await prisma.agent.findMany({ where: { deviceId: { in: ids }, status: { not: 'offline' } }, select: { id: true } });
    if (rows.length === 0) return;
    await prisma.agent.updateMany({ where: { id: { in: rows.map(r => r.id) } }, data: { status: 'offline' } });
  } catch { /* best-effort */ }
}
export function markOfflineNow(deviceId: string): void {
  if (!deviceId) return;
  lastSeen.delete(deviceId);
  const now = Date.now();
  const last = pendingOffline.get(deviceId);
  if (last && now - last < 5000) return; // coalesce flapping socket
  pendingOffline.set(deviceId, now);
  // Also publish to Redis for multi-instance visibility (best-effort, no await)
  try {
    import('./redis-shared.js').then(m => m.getSharedRedis().then(c => c?.publish?.('vmr:liveness', JSON.stringify({ deviceId, status: 'offline', ts: now }))).catch(() => {}));
  } catch {}
  scheduleOfflineFlush();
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
 * liveness. Runs every 15s; single UPDATE per direction (no N+1).
 */
export async function sweepLiveness(): Promise<void> {
  try {
    if (!(await isDbAvailable())) return;
    const cutoff = new Date(Date.now() - OFFLINE_AFTER_MS);
    // Devices with recent heartbeat but marked offline → active (one query)
    // Devices with stale heartbeat but marked active → offline (one query)
    // Uses lastHeartbeat (indexed-ish) instead of loading full table + per-row update.
    await prisma.agent.updateMany({ where: { status: 'offline', lastHeartbeat: { gt: cutoff } }, data: { status: 'active' } });
    await prisma.agent.updateMany({ where: { status: { not: 'offline' }, lastHeartbeat: { lt: cutoff } }, data: { status: 'offline' } });
    // In-memory registry overrides: devices seen live this process but DB stale (race) → active
    const now = Date.now();
    const liveIds: string[] = [];
    for (const [id, ts] of lastSeen.entries()) {
      if (now - ts < OFFLINE_AFTER_MS) liveIds.push(id);
      else lastSeen.delete(id); // stale entries are useless — evict so the map cannot grow stale
    }
    if (liveIds.length > 0 && liveIds.length < 5000) {
      await prisma.agent.updateMany({ where: { deviceId: { in: liveIds }, status: 'offline' }, data: { status: 'active' } });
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
