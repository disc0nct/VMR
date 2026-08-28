/**
 * Maintenance window helper — simple cron window check for on-prem.
 * Cron: "0 2 * * 6" = Sat 02:00 UTC, durationHours 4 => window Sat 02:00-06:00 UTC
 * For MVP, supports: m h * * dow  (only dow and hour matter). Production should use cron-parser lib.
 */
export interface WindowPolicy {
  group: string;
  cron: string;
  timezone: string;
  durationHours: number;
}

export function parseCronWindow(cron: string, durationHours: number): { dow: number; hour: number; minute: number; durationHours: number } | null {
  const parts = cron.trim().split(/\s+/);
  if (parts.length !== 5) return null;
  const [m, h, , , dow] = parts;
  const minute = parseInt(m, 10);
  const hour = parseInt(h, 10);
  const dowNum = dow === '*' ? -1 : parseInt(dow, 10);
  if (isNaN(minute) || isNaN(hour)) return null;
  return { minute: isNaN(minute) ? 0 : minute, hour, dow: dowNum, durationHours };
}

export function isInWindow(now: Date, policy: WindowPolicy): boolean {
  const parsed = parseCronWindow(policy.cron, policy.durationHours);
  if (!parsed) return false;
  // Use UTC (policies are stored as UTC; for non-UTC, convert via Intl in prod)
  const dow = now.getUTCDay();
  const hour = now.getUTCHours();
  const minute = now.getUTCMinutes();
  // Check dow matches (or wildcard)
  if (parsed.dow !== -1 && dow !== parsed.dow) return false;
  const startMinutes = parsed.hour * 60 + parsed.minute;
  const nowMinutes = hour * 60 + minute;
  const endMinutes = startMinutes + parsed.durationHours * 60;
  return nowMinutes >= startMinutes && nowMinutes < endMinutes;
}

export function findWindowForDevice(deviceGroup: string, policies: any[], now = new Date()): { allowed: boolean; windowId?: string; nextWindow?: string } {
  const windows = policies.filter((p) => p.type === 'maintenance_window' && p.enabled && (p.configJson.group === deviceGroup || p.configJson.group === '*'));
  if (!windows.length) return { allowed: true, windowId: 'no_window_policy' }; // no policy => allow immediate (on-prem default)
  for (const w of windows) {
    const cfg: WindowPolicy = w.configJson as any;
    if (isInWindow(now, cfg)) return { allowed: true, windowId: w.id };
  }
  // not in window — return next window description
  const next = windows[0]?.configJson.cron + ' ' + windows[0]?.configJson.timezone;
  return { allowed: false, nextWindow: next };
}
