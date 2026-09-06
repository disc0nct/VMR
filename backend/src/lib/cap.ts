// Fallback-store bound: in-memory arrays that stand in for DB tables while the
// database is down (audit chain, remediation tasks, devices, scans) must not
// grow without limit — a long outage would otherwise exhaust process memory.
// Keeps the NEWEST entries; oldest entries beyond the cap are dropped.
export const FALLBACK_STORE_CAP = 10000;

// Caps arr at `max` entries (oldest dropped via shift). Safe to call after every
// push; returns arr for chaining.
export function capArray<T>(arr: T[], max: number = FALLBACK_STORE_CAP): T[] {
  while (arr.length > max) arr.shift();
  return arr;
}
