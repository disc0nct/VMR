// Fallback-store bound: in-memory arrays that stand in for DB tables while the
// database is down (audit chain, remediation tasks, devices, scans) must not
// grow without limit — a long outage would otherwise exhaust process memory.
// Keeps the NEWEST entries; oldest entries beyond the cap are dropped.
// Observable: returns dropped count via capArrayCount + metric counter.
export const FALLBACK_STORE_CAP = 10000;

let fallbackDroppedTotal = 0;
export function getFallbackDroppedTotal(): number { return fallbackDroppedTotal; }

// Caps arr at `max` entries (oldest dropped via shift). Safe to call after every
// push; returns arr for chaining. Emits warn on eviction (compliance visibility).
export function capArray<T>(arr: T[], max: number = FALLBACK_STORE_CAP, store: string = 'fallback'): T[] {
  let dropped = 0;
  while (arr.length > max) { arr.shift(); dropped++; }
  if (dropped > 0) {
    fallbackDroppedTotal += dropped;
    try { console.warn(`[fallback] ${store} overflow: dropped ${dropped} oldest entries (total dropped: ${fallbackDroppedTotal}). DB is authoritative; in-memory chain may be unverifiable.`); } catch {}
  }
  return arr;
}
