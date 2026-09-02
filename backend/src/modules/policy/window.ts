/**
 * Maintenance window helper — cron window check with timezone + blackouts.
 * Cron: "0 2 * * 6" = Sat 02:00 in given timezone, durationHours 4 => window Sat 02:00-06:00 in that tz.
 * Supports m h * * dow (dow or *). Uses Intl for timezone conversion, handles spanning midnight and blackouts.
 */
export interface WindowPolicy {
  group: string;
  cron: string;
  timezone: string;
  durationHours: number;
  blackouts?: string[]; // YYYY-MM-DD in policy timezone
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

function zonedYmd(date: Date, timeZone: string): string {
  try {
    // en-CA gives YYYY-MM-DD
    return new Intl.DateTimeFormat('en-CA', { timeZone, year: 'numeric', month: '2-digit', day: '2-digit' }).format(date);
  } catch {
    return date.toISOString().slice(0,10);
  }
}

function zonedParts(date: Date, timeZone: string): { dow: number; hour: number; minute: number; ymd: string } {
  try {
    const fmt = new Intl.DateTimeFormat('en-US', {
      timeZone,
      weekday: 'short',
      hour: 'numeric',
      minute: 'numeric',
      hour12: false,
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
    });
    const parts = fmt.formatToParts(date);
    const map: Record<string,string> = {};
    for (const p of parts) map[p.type] = p.value;
    // weekday short: Sun, Mon, Tue ...
    const wdMap: Record<string, number> = { Sun:0, Mon:1, Tue:2, Wed:3, Thu:4, Fri:5, Sat:6 };
    const dow = wdMap[map.weekday] ?? date.getUTCDay();
    const hour = parseInt(map.hour, 10);
    const minute = parseInt(map.minute, 10);
    const ymd = `${map.year}-${map.month}-${map.day}`;
    // Intl year returns numeric, month/day already 2-digit
    return { dow: isNaN(dow) ? date.getUTCDay() : dow, hour: isNaN(hour) ? date.getUTCHours() : hour, minute: isNaN(minute) ? date.getUTCMinutes() : minute, ymd };
  } catch {
    return { dow: date.getUTCDay(), hour: date.getUTCHours(), minute: date.getUTCMinutes(), ymd: date.toISOString().slice(0,10) };
  }
}

export function isInWindow(now: Date, policy: WindowPolicy): boolean {
  const parsed = parseCronWindow(policy.cron, policy.durationHours);
  if (!parsed) return false;
  // blackout check first: YYYY-MM-DD in policy timezone
  const tz = policy.timezone || 'UTC';
  if (policy.blackouts && policy.blackouts.length) {
    const ymd = zonedYmd(now, tz);
    if (policy.blackouts.includes(ymd)) return false;
  }
  const zoned = zonedParts(now, tz);
  const dow = zoned.dow;
  const hour = zoned.hour;
  const minute = zoned.minute;
  const startMinutes = parsed.hour * 60 + parsed.minute;
  const nowMinutes = hour * 60 + minute;
  const durationMins = parsed.durationHours * 60;
  const endMinutes = startMinutes + durationMins;

  // Non-spanning window (fits within same day)
  if (endMinutes <= 24*60) {
    if (parsed.dow !== -1 && dow !== parsed.dow) return false;
    return nowMinutes >= startMinutes && nowMinutes < endMinutes;
  }
  // Spanning midnight: two-interval case
  // Example: start 22:00 duration 4h => end 26*60 => overflow 2h
  const overflow = endMinutes - 24*60;
  if (parsed.dow === -1) {
    // daily window spanning: either late evening or early morning
    return nowMinutes >= startMinutes || nowMinutes < overflow;
  }
  // Weekly window spanning: check both current day start interval and next-day overflow from previous day's window
  // Current day is the scheduled dow: window starts today 22:00, continues to tomorrow 02:00
  // So today after start => in window; tomorrow early overflow => in window if previous day was scheduled dow
  if (dow === parsed.dow) {
    if (nowMinutes >= startMinutes) return true;
    // early morning of same day not part of today’s window (it belongs to previous day's window), so check previous?
    // For current dow, early morning should not count unless we consider previous week's wrap? But handle via overflow check below for tomorrow.
    return false;
  }
  // Check overflow: if dow is the day after scheduled dow, and time is early
  const nextDow = (parsed.dow + 1) % 7;
  if (dow === nextDow && nowMinutes < overflow) return true;
  return false;
}

export function findWindowForDevice(deviceGroup: string, policies: any[], now = new Date()): { allowed: boolean; windowId?: string; nextWindow?: string; reason?: string } {
  const windows = policies.filter((p) => p.type === 'maintenance_window' && p.enabled && (p.configJson.group === deviceGroup || p.configJson.group === '*'));
  if (!windows.length) return { allowed: true, windowId: 'no_window_policy', reason: 'no_window_policy' }; // no policy => allow immediate (on-prem default)
  for (const w of windows) {
    const cfg: WindowPolicy = w.configJson as any;
    // Check blackout explicitly to provide reason
    const tz = cfg.timezone || 'UTC';
    if (cfg.blackouts && cfg.blackouts.length) {
      const ymd = zonedYmd(now, tz);
      if (cfg.blackouts.includes(ymd)) {
        return { allowed: false, windowId: w.id, reason: 'blackout', nextWindow: `${cfg.cron} ${tz} (blackout ${ymd})` };
      }
    }
    if (isInWindow(now, cfg)) return { allowed: true, windowId: w.id, reason: 'in_window' };
  }
  // not in window — return next window description
  const next = windows[0]?.configJson.cron + ' ' + (windows[0]?.configJson.timezone || 'UTC');
  return { allowed: false, reason: 'outside_window', nextWindow: next, windowId: windows[0]?.id };
}

/**
 * Cron next occurrences — brute-force minute search using Intl for correctness across DST.
 * Supports only "m h * * dow" style. Returns next `count` Date objects after `from`.
 */
export function getNextOccurrences(policy: WindowPolicy, from = new Date(), count = 4): Date[] {
  const parsed = parseCronWindow(policy.cron, policy.durationHours);
  if (!parsed) return [];
  const tz = policy.timezone || 'UTC';
  const results: Date[] = [];
  // Step minute by minute up to 60 days
  const maxMs = 60 * 24 * 60 * 60 * 1000;
  const step = 60 * 1000; // 1 minute
  let cursor = new Date(from.getTime() + 60 * 1000); // start just after from
  // Round up to next minute
  cursor.setSeconds(0, 0);
  const end = new Date(from.getTime() + maxMs);
  while (cursor < end && results.length < count) {
    const zp = zonedParts(cursor, tz);
    const matchDow = parsed.dow === -1 || zp.dow === parsed.dow;
    const matchTime = zp.hour === parsed.hour && zp.minute === parsed.minute;
    if (matchDow && matchTime) {
      // Check not blackout
      const ymd = zp.ymd;
      if (!(policy.blackouts && policy.blackouts.includes(ymd))) {
        results.push(new Date(cursor));
        // advance a minute to avoid duplicate
        cursor = new Date(cursor.getTime() + step);
        continue;
      }
    }
    cursor = new Date(cursor.getTime() + step);
  }
  return results;
}
