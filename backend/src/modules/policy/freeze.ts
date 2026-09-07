// Change-freeze calendar (Tier 3).
//
// Policy type `freeze`, enabled, configJson:
//   { from: 'YYYY-MM-DD', to: 'YYYY-MM-DD', group?: string, reason?: string }
// A freeze is ACTIVE for a device group when the current date (UTC calendar
// day) falls inside [from, to] inclusive AND (no group configured OR the
// policy group matches the device group). While frozen, dispatch is refused
// (423) — tasks stay scheduled and execute after the freeze lifts.

export type FreezePolicy = {
  id?: string;
  type: string;
  enabled: boolean;
  configJson: {
    from: string;
    to: string;
    group?: string;
    reason?: string;
  };
};

function ymdOf(d: Date): string {
  return d.toISOString().slice(0, 10);
}

export function isFrozen(
  now: Date,
  policies: FreezePolicy[],
  deviceGroup: string,
): { frozen: boolean; policy?: FreezePolicy; reason?: string } {
  const today = ymdOf(now);
  for (const p of policies || []) {
    if (!p?.enabled || p.type !== 'freeze') continue;
    const cfg = p.configJson || ({} as any);
    if (!cfg.from || !cfg.to) continue;
    if (cfg.group && cfg.group !== deviceGroup && cfg.group !== '*') continue;
    if (today >= cfg.from && today <= cfg.to) {
      return { frozen: true, policy: p, reason: cfg.reason || `freeze ${cfg.from}..${cfg.to}` };
    }
  }
  return { frozen: false };
}

/** Window blast-radius cap: how many tasks of the given statuses have been
 *  updated since `windowStart` — compared against the maintenance window's
 *  optional maxAutoTasks cap by the caller. Pure date+count math lives here
 *  so the sweeper/dispatcher stays thin. */
export function blastRadiusExceeded(dispatchedInWindow: number, maxAutoTasks: number | undefined): boolean {
  if (!maxAutoTasks || !Number.isFinite(maxAutoTasks) || maxAutoTasks <= 0) return false;
  return dispatchedInWindow >= maxAutoTasks;
}
