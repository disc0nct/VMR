/**
 * Maintenance-window cron parsing — ONE derivation.
 *
 * The Policies page used to parse cron twice: `humanSchedule` normalised
 * Sunday `7` to `0`, while the weekly-grid builder pushed the raw `7` into a
 * `Record<number, WindowPolicy[]>` sized 0..6. `0 2 * * 7` is a perfectly valid
 * "Sunday 02:00" window, so the single most common way to express "Sunday"
 * threw `TypeError: Cannot read properties of undefined (reading 'push')` and
 * took the whole Policies page down. Normalising in the parser makes the two
 * call sites agree by construction — the intent was already known, it was
 * just written down in the wrong function.
 */

export type CronParts = { minute: number; hour: number; /** 0-6 (Sun-Sat), or -1 for daily. */ dow: number };

/** Cron day-of-week: 0 and 7 both mean Sunday. */
export function normalizeCronDow(dow: number): number {
  return dow === 7 ? 0 : dow;
}

/**
 * Parse a 5-field cron into hour/minute/day-of-week, or null for anything that
 * is not one. `*` in the dow slot means daily (-1).
 */
export function parseCron(cron: string): CronParts | null {
  const p = String(cron ?? "").trim().split(/\s+/);
  if (p.length !== 5) return null;
  const minute = parseInt(p[0], 10);
  const hour = parseInt(p[1], 10);
  const rawDow = p[4] === "*" ? -1 : parseInt(p[4], 10);
  if (Number.isNaN(minute) || Number.isNaN(hour) || (rawDow !== -1 && Number.isNaN(rawDow))) return null;
  return { minute, hour, dow: rawDow === -1 ? -1 : normalizeCronDow(rawDow) };
}

const DAY_NAMES = ["Sundays", "Mondays", "Tuesdays", "Wednesdays", "Thursdays", "Fridays", "Saturdays"];

export type MaintenanceWindow = { cron: string; timezone: string; blackouts?: string[] };

/** "Sundays at 02:00" (or the raw cron when it is not a simple weekly one). */
export function humanSchedule(window: MaintenanceWindow): string {
  const parsed = parseCron(window.cron);
  if (!parsed) return window.cron;
  const time = `${String(parsed.hour).padStart(2, "0")}:${String(parsed.minute).padStart(2, "0")}`;
  if (parsed.dow === -1) return `Daily at ${time}`;
  const day = DAY_NAMES[parsed.dow];
  if (!day) return window.cron;
  return `${day} at ${time}`;
}

/**
 * Bucket windows by day-of-week (0-6) for the weekly grid.
 *
 * The key set is FIXED at 0..6, so a window can never index outside it — the
 * crash was an unbounded key push, and the fix is the bucket, not a guard on
 * the caller.
 */
export function windowsByDow<T extends MaintenanceWindow>(windows: T[]): Record<number, T[]> {
  const perDow: Record<number, T[]> = { 0: [], 1: [], 2: [], 3: [], 4: [], 5: [], 6: [] };
  for (const w of windows) {
    const parsed = parseCron(w.cron);
    if (!parsed) continue;
    if (parsed.dow === -1) {
      for (let d = 0; d < 7; d++) perDow[d].push(w);
    } else {
      perDow[parsed.dow].push(w);
    }
  }
  return perDow;
}

const WD_MAP: Record<string, number> = { Sun: 0, Mon: 1, Tue: 2, Wed: 3, Thu: 4, Fri: 5, Sat: 6 };

/** The next `count` fire times of a window, skipping blacked-out dates. */
export function cronNextOccurrences(window: MaintenanceWindow, count = 4, from: Date = new Date()): Date[] {
  const parsed = parseCron(window.cron);
  if (!parsed) return [];
  const results: Date[] = [];
  let cursor = new Date(from.getTime() + 60000);
  cursor.setSeconds(0, 0);
  const max = new Date(from.getTime() + 35 * 24 * 60 * 60 * 1000);
  const step = 60 * 1000;
  const tz = window.timezone || "UTC";
  while (cursor < max && results.length < count) {
    try {
      const fmt = new Intl.DateTimeFormat("en-US", {
        timeZone: tz, weekday: "short", hour: "numeric", minute: "numeric", hour12: false,
        year: "numeric", month: "2-digit", day: "2-digit",
      });
      const parts = fmt.formatToParts(cursor);
      const m: Record<string, string> = {};
      for (const p of parts) m[p.type] = p.value;
      const dow = WD_MAP[m.weekday] ?? cursor.getUTCDay();
      const hour = parseInt(m.hour, 10);
      const minute = parseInt(m.minute, 10);
      const ymd = `${m.year}-${m.month}-${m.day}`;
      if (parsed.dow !== -1 && dow !== parsed.dow) { cursor = new Date(cursor.getTime() + step); continue; }
      if (hour === parsed.hour && minute === parsed.minute) {
        if (!(window.blackouts && window.blackouts.includes(ymd))) results.push(new Date(cursor));
        cursor = new Date(cursor.getTime() + step);
        continue;
      }
    } catch { /* invalid timezone: skip this minute */ }
    cursor = new Date(cursor.getTime() + step);
  }
  return results;
}

/** The weekday index (0-6) of a blackout date as seen in the window timezone. */
export function blackoutDow(date: string, timezone: string): number | null {
  try {
    const d = new Date(`${date}T12:00:00Z`);
    const fmt = new Intl.DateTimeFormat("en-US", { timeZone: timezone || "UTC", weekday: "short" });
    return WD_MAP[fmt.format(d)] ?? null;
  } catch {
    return null;
  }
}
