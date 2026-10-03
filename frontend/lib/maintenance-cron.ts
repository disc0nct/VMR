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
 *
 * The parser is also the parser's BOUND. It accepts one form and refuses the
 * rest, so a day-of-week is always 0-6 (or -1 for daily) and a field the
 * weekly grid cannot honour can never be drawn as a window that will fire.
 * `configJson` is `z.record(z.any())` on the policy route, so every value here
 * is attacker-influenced: a policy route that stored `0 2 * * 9` reproduced
 * exactly the `perDow[9].push` TypeError that dow 7 used to cause.
 */

export type CronParts = { minute: number; hour: number; /** 0-6 (Sun-Sat), or -1 for daily. */ dow: number };

/** Cron day-of-week: 0 and 7 both mean Sunday. */
export function normalizeCronDow(dow: number): number {
  return dow === 7 ? 0 : dow;
}

/** A bare unsigned integer, 1-2 digits. `1-5/2`, `0,6`, `mon` and `1#2` are not. */
const INTEGER_FIELD = /^\d{1,2}$/;

/**
 * A field as a whole number inside [min,max], or null. The regex is the point:
 * `parseInt` reads the leading digits of `1-5/2` and returns 1, so a list,
 * range, step or nth-weekday field used to parse as one plausible weekday and
 * the calendar then drew (and walked) a window the operator never asked for.
 */
function fieldIn(field: string, min: number, max: number): number | null {
  if (!INTEGER_FIELD.test(field)) return null;
  const n = Number(field);
  return n >= min && n <= max ? n : null;
}

/**
 * Parse the ONE supported form - `minute hour * * dow` - or null for anything
 * else. `*` in the dow slot means daily (-1).
 *
 * The wildcard is only ever `*`, in dow, and only ever `*` in dom and month:
 * the calendar is a WEEKLY grid with a timezone and a duration, so a form it
 * cannot honour (`0 2 1 * 0` is monthly, `0 2 * JAN 0` names a month) is
 * refused rather than quietly rounded down to "some Sunday at 02:00". Rejecting
 * is also what keeps day-of-week INSIDE 0..6: an unbounded dow was how
 * `perDow[9].push(...)` reached the grid in the first place.
 *
 * Every consumer - the grid buckets, the label, the occurrence walk and the
 * blackout skip - reads this result and nothing else, so they cannot disagree.
 */
export function parseCron(cron: string): CronParts | null {
  const p = String(cron ?? "").trim().split(/\s+/);
  if (p.length !== 5) return null;
  const minute = fieldIn(p[0], 0, 59);
  const hour = fieldIn(p[1], 0, 23);
  if (minute === null || hour === null) return null;
  if (p[2] !== "*" || p[3] !== "*") return null;
  let dow: number;
  if (p[4] === "*") {
    dow = -1;
  } else {
    const raw = fieldIn(p[4], 0, 7); // 7 is Sunday, and is folded below
    if (raw === null) return null;
    dow = normalizeCronDow(raw);
  }
  return { minute, hour, dow };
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

/** The `YYYY-MM-DD` a set of `en-US` numeric date parts denotes. */
function ymd(parts: Record<string, string>): string {
  return `${parts.year}-${parts.month}-${parts.day}`;
}

/**
 * The calendar day an instant falls on in `timezone` - which is what a
 * `blackouts: ["YYYY-MM-DD"]` entry means.
 *
 * Exported because TWO decisions compare against that list and they used to
 * disagree: the walker below skipped on the LOCAL day, while the calendar's
 * Next-4 column highlighted on `toISOString().slice(0, 10)`, i.e. the UTC day.
 * A Sunday 23:30 New York window fires on the Monday UTC date, so a Monday
 * blackout lit a Sunday occurrence as paused while the grid showed no reason.
 */
export function localDateInZone(date: Date, timezone: string): string {
  const fmt = new Intl.DateTimeFormat("en-US", { timeZone: timezone || "UTC", year: "numeric", month: "2-digit", day: "2-digit" });
  return ymd(partsOf(fmt, date));
}

function partsOf(fmt: Intl.DateTimeFormat, date: Date): Record<string, string> {
  const m: Record<string, string> = {};
  for (const p of fmt.formatToParts(date)) m[p.type] = p.value;
  return m;
}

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
  // The formatter is a pure function of the timezone, and the walk visits
  // ~33k one-minute steps, so it is built ONCE. Constructing it per step was
  // ~13x the cost of the whole rest of the walk: 4.3s of blocked main thread
  // per window, times the two windows per group the calendar asks for.
  let fmt: Intl.DateTimeFormat | null = null;
  while (cursor < max && results.length < count) {
    try {
      if (!fmt) {
        fmt = new Intl.DateTimeFormat("en-US", {
          timeZone: tz, weekday: "short", hour: "numeric", minute: "numeric", hour12: false,
          year: "numeric", month: "2-digit", day: "2-digit",
        });
      }
      const m = partsOf(fmt, cursor);
      const dow = WD_MAP[m.weekday] ?? cursor.getUTCDay();
      const hour = parseInt(m.hour, 10);
      const minute = parseInt(m.minute, 10);
      if (parsed.dow !== -1 && dow !== parsed.dow) { cursor = new Date(cursor.getTime() + step); continue; }
      if (hour === parsed.hour && minute === parsed.minute) {
        if (!(window.blackouts && window.blackouts.includes(ymd(m)))) results.push(new Date(cursor));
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
