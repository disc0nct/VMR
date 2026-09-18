/**
 * Realtime command push — long-poll waiter registry (in-process) with optional
 * Redis pub/sub fan-out for multi-instance HA.
 * Agents long-poll /heartbeat?wait=25000; when the server dispatches a command it
 * resolves the waiter instantly → sub-second delivery, zero extra agent deps.
 * Same instance: the in-process waiter map below (unchanged instant path).
 * Other instances (Redis up): pushCommands ALSO publishes to `vmr:cmd:{deviceId}`
 * and waitForCommands subscribes to that channel until resolve/timeout.
 * No Redis → exactly the in-process behavior (all Redis paths are best-effort
 * and never throw into callers). The route contract does not change.
 */
import { getSharedRedis, getSharedSubscriber } from './redis-shared.js';

type Waiter = (commands: any[] | null) => void;

const waiters = new Map<string, Set<Waiter>>();

const CMD_CHANNEL_PREFIX = 'vmr:cmd:';

/** Redis channel carrying command pushes for one device (multi-instance). */
export function realtimeChannel(deviceId: string): string {
  return `${CMD_CHANNEL_PREFIX}${deviceId}`;
}

/** Serialize a command array for Redis transport. */
export function serializeCommands(commands: any[]): string {
  return JSON.stringify(commands ?? []);
}

/** Parse a Redis command payload. Returns null when malformed (never throws). */
export function parseCommands(payload: string): any[] | null {
  try {
    const v = JSON.parse(payload);
    return Array.isArray(v) ? v : null;
  } catch {
    return null;
  }
}

/** Resolve local waiters; shared by the in-process path and Redis delivery. */
function resolveLocal(deviceId: string, commands: any[]): boolean {
  const set = waiters.get(deviceId);
  if (!set || !set.size) return false;
  const list = [...set];
  set.clear();
  waiters.delete(deviceId);
  for (const w of list) w(commands);
  return true;
}

// --- Redis fan-out (best-effort; absence/failure === in-process behavior) ---
// Single pattern subscription (vmr:cmd:*) shared by all devices — eliminates
// per-heartbeat SUBSCRIBE/UNSUBSCRIBE churn (25s long-poll × fleet size).

const CMD_PATTERN = 'vmr:cmd:*';
let patternSubscribed = false;
let patternSubConn: any = null;

function onRedisPMessage(pattern: string, channel: string, payload: string): void {
  if (!channel.startsWith(CMD_CHANNEL_PREFIX)) return;
  const deviceId = channel.slice(CMD_CHANNEL_PREFIX.length);
  if (!deviceId || !waiters.has(deviceId)) return;
  const commands = parseCommands(payload);
  if (!commands) return;
  resolveLocal(deviceId, commands);
}

function onRedisMessage(channel: string, payload: string): void {
  onRedisPMessage(CMD_PATTERN, channel, payload);
}

async function publishCommands(deviceId: string, commands: any[]): Promise<void> {
  const client = await getSharedRedis();
  if (!client) return;
  await client.publish(realtimeChannel(deviceId), serializeCommands(commands));
}

async function ensurePatternSubscribed(): Promise<void> {
  const sub: any = await getSharedSubscriber();
  if (!sub) return;
  if (patternSubscribed && patternSubConn === sub) return;
  try {
    if (!sub.__vmrPatternWired) {
      sub.__vmrPatternWired = true;
      // ioredis emits 'pmessage' for psubscribe; also handle 'message' for compat
      if (typeof sub.on === 'function') {
        try { sub.on('pmessage', onRedisPMessage); } catch {}
        try { sub.on('message', onRedisMessage); } catch {}
      }
    }
    // Prefer psubscribe (one subscription for all devices)
    if (typeof sub.psubscribe === 'function') {
      await sub.psubscribe(CMD_PATTERN);
    } else {
      // Fallback client without psubscribe: no-op (in-process only)
      return;
    }
    patternSubscribed = true;
    patternSubConn = sub;
  } catch {
    patternSubscribed = false;
  }
}

// Legacy per-device API kept for tests/compat — now no-ops (pattern covers all).
async function subscribeDevice(_deviceId: string): Promise<void> {
  await ensurePatternSubscribed();
}

async function unsubscribeDevice(_deviceId: string): Promise<void> {
  // Intentionally no per-device UNSUBSCRIBE — shared pattern stays subscribed.
}

/** Agent asks: block up to timeoutMs for commands. Resolves with null on timeout. */
export function waitForCommands(deviceId: string, timeoutMs: number): Promise<any[] | null> {
  return new Promise((resolve) => {
    let done = false;
    const finish = (commands: any[] | null) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      const set = waiters.get(deviceId);
      if (set) { set.delete(w); if (!set.size) waiters.delete(deviceId); }
      // Per-device unsubscribe after resolve/timeout (refcounted).
      void unsubscribeDevice(deviceId).catch(() => {});
      resolve(commands);
    };
    const w: Waiter = (commands) => finish(commands);
    const timer = setTimeout(() => finish(null), Math.min(timeoutMs, 30000));
    let set = waiters.get(deviceId);
    if (!set) { set = new Set(); waiters.set(deviceId, set); }
    set.add(w);
    // Multi-instance: also wake when another server publishes for this device.
    // No Redis → getSharedSubscriber() resolves null and this is a no-op.
    void subscribeDevice(deviceId).catch(() => {});
  });
}

/** Server pushes commands to any waiting agent (instant dispatch). */
export function pushCommands(deviceId: string, commands: any[]): boolean {
  const delivered = resolveLocal(deviceId, commands);
  // Multi-instance fan-out: other servers' long-polls wake via Redis.
  // Fire-and-forget — local delivery above is unchanged when Redis is absent.
  // Never throws (failures are swallowed by the .catch below by design).
  void publishCommands(deviceId, commands).catch(() => {});
  return delivered;
}

/**
 * Task 6 Phase A — external-transport ingress (NATS subscriber fan-in).
 * Resolves local long-poll waiters for commands that arrived via the broker
 * instead of the in-process push. Additive: pushCommands behavior unchanged.
 */
export function deliverExternal(deviceId: string, commands: any[]): boolean {
  if (!deviceId || !Array.isArray(commands)) return false;
  return resolveLocal(deviceId, commands);
}

export function hasWaiter(deviceId: string): boolean {
  return !!waiters.get(deviceId)?.size;
}
