/**
 * Realtime command push — long-poll waiter registry (in-process).
 * Agents long-poll /heartbeat?wait=25000; when the server dispatches a command it
 * resolves the waiter instantly → sub-second delivery, zero extra agent deps.
 * Multi-instance HA: swap the Map for Redis pub/sub (`PUBLISH vmr:cmd:{deviceId}`)
 * — the route contract below does not change.
 */

type Waiter = (commands: any[] | null) => void;

const waiters = new Map<string, Set<Waiter>>();

/** Agent asks: block up to timeoutMs for commands. Resolves with null on timeout. */
export function waitForCommands(deviceId: string, timeoutMs: number): Promise<any[] | null> {
  return new Promise((resolve) => {
    let done = false;
    const w: Waiter = (commands) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      const set = waiters.get(deviceId);
      if (set) { set.delete(w); if (!set.size) waiters.delete(deviceId); }
      resolve(commands);
    };
    const timer = setTimeout(() => w(null), Math.min(timeoutMs, 30000));
    let set = waiters.get(deviceId);
    if (!set) { set = new Set(); waiters.set(deviceId, set); }
    set.add(w);
  });
}

/** Server pushes commands to any waiting agent (instant dispatch). */
export function pushCommands(deviceId: string, commands: any[]): boolean {
  const set = waiters.get(deviceId);
  if (!set || !set.size) return false;
  const list = [...set];
  set.clear();
  waiters.delete(deviceId);
  for (const w of list) w(commands);
  return true;
}

export function hasWaiter(deviceId: string): boolean {
  return !!waiters.get(deviceId)?.size;
}
