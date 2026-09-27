/**
 * Maintenance-window calendar: ONE parser, ONE day-of-week normalisation, and
 * the grid / label / next-occurrences / blackout decisions that read it.
 *
 * FE-029 (`perDow` pushed raw cron dow 7 into a 0..6 bucket and the Policies
 * page hard-crashed into app/error.tsx) was fixed in a09a723 by moving the
 * parsing out of the component into lib/maintenance-cron. That commit
 * normalised 7 -> 0 in `parseCron`, so the Sunday crash and the "Sundays at
 * 02:00 / no upcoming" disagreement went with it, and the wiring half was
 * covered by frontend/app/already-fixed-pages.test.tsx.
 *
 * What was left, and what this file locks:
 *
 *  1. The parser accepted anything `parseInt` could chew on the first
 *     characters of. `"0 2 * * 1-5/2"` became "Mondays at 02:00", `"0 2 * * 0,6"`
 *     became "Sundays at 02:00" (Saturday silently dropped), and a field of
 *     `*` in dom/month was never checked at all. Unsupported list/range/step
 *     forms are now rejected rather than silently mis-scheduled.
 *  2. The same leniency left day-of-week UNBOUNDED, so `"0 2 * * 9"` /
 *     `"0 2 * * 8"` parsed to dow 9/8 and `windowsByDow` did
 *     `perDow[9].push(...)` - FE-029's exact TypeError, same file, still
 *     reachable. `configJson` is `z.record(z.any())` on the policy route, so
 *     any writer can store that cron.
 *  3. The two blackout decisions disagreed on WHICH DAY they meant. The walker
 *     skipped on the window's LOCAL date; the Next-4 column highlighted on
 *     `toISOString().slice(0,10)`, i.e. the UTC date. For a Sunday 23:30 New
 *     York window those are different calendar days, so a Monday blackout lit
 *     the Sunday 2026-09-27 occurrence amber while the grid showed no reason.
 *  4. `cronNextOccurrences` built a fresh `Intl.DateTimeFormat` on every one of
 *     the ~33k minute steps of its 35-day walk. The calendar calls it for up to
 *     two windows per group inside a `useMemo`, so the Policies page blocked
 *     the main thread for seconds per window.
 *
 * Behavioural only. The component is driven through lib/hook-host, so these
 * assert what the real component's real element tree says, not what the source
 * says.
 */
import { afterEach, describe, expect, it } from "vitest";
import {
  childrenOf,
  createHookHost,
  findNode,
  nodeText,
  treeHasText,
  walk,
} from "../lib/hook-host";
import {
  blackoutDow,
  cronNextOccurrences,
  humanSchedule,
  localDateInZone,
  normalizeCronDow,
  parseCron,
  windowsByDow,
} from "../lib/maintenance-cron";
import { MaintenanceCalendar } from "./maintenance-calendar";

/* ------------------------------------------------------------------ *
 * Address the weekly grid by COLUMN, not by a stray text match.
 * ------------------------------------------------------------------ */

/** The header's own column ids: the group cell, the seven days, then Next 4. */
const EXPECTED_COLUMNS = ["group", "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "next"];

function columnIds(tree: unknown): string[] {
  const header = findNode(
    tree,
    (e) => Array.isArray(e.props.children) && e.props.children.some((c: any) => c && c.props?.id === "group"),
  );
  if (!header) throw new Error("weekly grid: no header row");
  return childrenOf(header).map((c: any) => String(c.props?.id));
}

/** The cell of `group`'s row under `column`, addressed by the header's order. */
function cell(tree: unknown, group: string, column: string): unknown {
  const row = findNode(tree, (e) => e.props.id === group);
  if (!row) throw new Error(`weekly grid: no row for group "${group}"`);
  const ids = columnIds(tree);
  const cells = childrenOf(row);
  if (ids.length !== cells.length) {
    throw new Error(`weekly grid: header has ${ids.length} columns but the row has ${cells.length} cells`);
  }
  const i = ids.indexOf(column);
  if (i < 0) throw new Error(`weekly grid: no "${column}" column (got ${ids.join(",")})`);
  return cells[i];
}

/** The visible text of one cell: its window chips, its blackout note, or "—". */
const cellText = (tree: unknown, group: string, column: string): string =>
  nodeText(cell(tree, group, column));

/** Nodes at or under `root` whose className carries `marker` (the amber highlight). */
function markedBy(root: unknown, marker: string): string[] {
  const out: string[] = [];
  const check = (n: { props?: Record<string, unknown> }): void => {
    const cls = n?.props?.className;
    if (typeof cls === "string" && cls.includes(marker)) out.push(nodeText(n));
  };
  if (root && typeof root === "object" && (root as { props?: unknown }).props) {
    check(root as { props?: Record<string, unknown> });
  }
  walk(root, check);
  return out;
}

const policy = (cron: string, over: Record<string, unknown> = {}) => ({
  id: "p1",
  name: "weekly",
  type: "maintenance_window",
  configJson: { group: "servers", cron, timezone: "UTC", durationHours: 4, blackouts: [], ...over },
});

const render = (policies: unknown[], blackouts?: string[]) =>
  createHookHost(MaintenanceCalendar, { policies, blackouts });

/* ================================================================== *
 * 1. One parser, one normalisation
 * ================================================================== */

describe("the maintenance cron parser is the only dow authority", () => {
  it.each(["0 2 * * 0", "0 2 * * 7", "0 2 * * 07"])("reads %s as Sunday 02:00", (cron) => {
    expect(parseCron(cron)).toEqual({ minute: 0, hour: 2, dow: 0 });
  });

  it("normalise is the identity on 0..6 and folds only 7 onto Sunday", () => {
    for (let d = 0; d <= 6; d++) expect(normalizeCronDow(d)).toBe(d);
    expect(normalizeCronDow(7)).toBe(0);
  });

  it("both Sunday spellings produce the SAME cell, label and fire times", () => {
    const from = new Date("2026-09-25T00:00:00.000Z");
    const a = { cron: "0 2 * * 0", timezone: "America/New_York" };
    const b = { cron: "0 2 * * 7", timezone: "America/New_York" };
    // Sunday is 2026-09-27 in New York, and this is a DST-observing walker, so
    // the instants are the only common currency.
    expect(cronNextOccurrences(b, 4, from).map((d) => d.getTime())).toEqual(
      cronNextOccurrences(a, 4, from).map((d) => d.getTime()),
    );
    expect(humanSchedule(b)).toBe(humanSchedule(a));
    // Same COLUMN, and no other column: the bucket keys are the only common
    // currency here, since the windows themselves differ by their cron text.
    const filledColumns = (w: typeof a) =>
      Object.keys(windowsByDow([w])).filter((d) => windowsByDow([w])[Number(d)].length > 0);
    expect(filledColumns(b)).toEqual(filledColumns(a));
    expect(filledColumns(b)).toEqual(["0"]);
  }, 120000);

  it.each([
    "0 2 * * 1-5/2", // range with a step
    "0 2 * * 0-7", // range
    "0 2 * * 5-1", // inverted range
    "0 2 * * 0,6", // list
    "0 2 * * 1#2", // nth weekday
    "0 2 * * 07/2", // step
    "0 2 * * ?", // quartz wildcard
    "0 2 * * mon", // named day
    "*/15 * * * *", // step on the minute
  ])("REJECTS the unsupported form %s instead of scheduling part of it", (cron) => {
    // Before the fix `parseInt` read the leading digits and invented a single
    // weekday: `1-5/2` became "Mondays at 02:00" and `0,6` became "Sundays at
    // 02:00" with Saturday silently dropped. A window that fires on days the
    // operator did not ask for is worse than one that shows as unrecognised.
    expect(parseCron(cron)).toBeNull();
    // And every consumer of the parse agrees: the label is the raw cron, the
    // window is in no grid column, and the walker promises nothing.
    expect(humanSchedule({ cron, timezone: "UTC" })).toBe(cron);
    for (let d = 0; d < 7; d++) expect(windowsByDow([{ cron, timezone: "UTC" }])[d]).toEqual([]);
    expect(cronNextOccurrences({ cron, timezone: "UTC" }, 4, new Date("2026-09-25T00:00:00.000Z"))).toEqual([]);
  });

  it.each([
    "0 2 * * 8", // dow above the cron maximum
    "0 2 * * 9", // ...and past it
    "0 2 * * -1", // a negative that is NOT the daily wildcard
    "0 2 * * 100",
    "60 2 * * 0", // minute out of range
    "0 24 * * 0", // hour out of range
    "0 2 1 * 0", // "the 1st, on Sundays" - not a weekly window
    "0 2 * JAN 0", // month name
    "0 2 * * 0 2027", // six fields
    "0 2 * *", // four fields
    "",
    "not a cron",
  ])("REJECTS the out-of-range or non-weekly form %s", (cron) => {
    // `0 2 * * 8` is the live FE-029 crash: dow 8 parsed fine, and
    // `perDow[8].push(...)` threw "Cannot read properties of undefined
    // (reading 'push')" inside the grid's useMemo - the Policies page into
    // app/error.tsx, for a policy any writer can store (configJson is
    // z.record(z.any()) on the policy route).
    expect(parseCron(cron)).toBeNull();
  });

  it("still accepts the documented weekly form and the daily wildcard", () => {
    expect(parseCron("0 2 * * 6")).toEqual({ minute: 0, hour: 2, dow: 6 });
    expect(parseCron("15 23 * * 5")).toEqual({ minute: 15, hour: 23, dow: 5 });
    expect(parseCron("0 4 * * *")).toEqual({ minute: 0, hour: 4, dow: -1 });
    // Whitespace between fields is not a different cron.
    expect(parseCron("  0   2  *  *  0 ")).toEqual({ minute: 0, hour: 2, dow: 0 });
  });

  it.each([
    ["0 2 * * 0", "Sundays at 02:00"],
    ["0 2 * * 7", "Sundays at 02:00"],
    ["30 1 * * 6", "Saturdays at 01:30"],
    ["15 23 * * 5", "Fridays at 23:15"],
    ["0 4 * * *", "Daily at 04:00"],
  ])("labels %s as %s", (cron, label) => {
    // The label is the only plain-language thing the operator gets, and it was
    // the one consumer that already normalised dow 7 - which is how the two
    // disagreeing call sites came to be noticed in the first place.
    expect(humanSchedule({ cron, timezone: "UTC" })).toBe(label);
  });

  it("the grid has exactly seven columns, whatever it is handed", () => {
    // The key set is FIXED at 0..6. An unbounded push can never create a
    // column 7, so a day-of-week outside the range cannot address a cell.
    expect(Object.keys(windowsByDow([])).map(Number).sort((a, b) => a - b)).toEqual([0, 1, 2, 3, 4, 5, 6]);
    for (const cron of ["0 2 * * 0", "0 2 * * 7", "0 2 * * 6", "0 2 * * *", "0 2 * * 9", "0 2 * * 1-5/2", "not a cron"]) {
      expect(Object.keys(windowsByDow([{ cron, timezone: "UTC" }])), cron).toHaveLength(7);
    }
  });

  it("a daily window fills all seven columns; a rejected one fills none", () => {
    const daily = windowsByDow([{ cron: "0 3 * * *", timezone: "UTC" }]);
    for (let d = 0; d < 7; d++) expect(daily[d]).toHaveLength(1);
    // Not fatal either: a window the parser refuses is skipped, and the rest of
    // the grid is unaffected.
    const withGarbage = windowsByDow([
      { cron: "0 2 * * 6", timezone: "UTC" },
      { cron: "not a cron", timezone: "UTC" },
      { cron: "0 2 * * 1-5/2", timezone: "UTC" },
    ]);
    expect(withGarbage[6]).toHaveLength(1);
    for (const d of [0, 1, 2, 3, 4, 5]) expect(withGarbage[d]).toEqual([]);
    const none = windowsByDow([{ cron: "0 2 * * 1-5/2", timezone: "UTC" }]);
    for (let d = 0; d < 7; d++) expect(none[d]).toEqual([]);
  });
});

/* ================================================================== *
 * 2. Occurrences: timezone, DST, blackouts
 * ================================================================== */

describe("next occurrences are wall-clock times in the window's own timezone", () => {
  const FROM = new Date("2026-09-25T00:00:00.000Z"); // a Friday

  it("a Sunday window yields four Sundays at 02:00 in a non-UTC zone", () => {
    const next = cronNextOccurrences({ cron: "0 2 * * 7", timezone: "America/New_York" }, 4, FROM);
    expect(next).toHaveLength(4);
    for (const d of next) {
      expect(d.getUTCDay()).toBe(0); // Sunday
      expect(d.getTime()).toBeGreaterThan(FROM.getTime());
    }
    // 02:00 New York is 06:00Z under EDT - asserted as an instant, not
    // recomputed through the helper under test.
    expect(next.map((d) => d.toISOString())).toEqual([
      "2026-09-27T06:00:00.000Z",
      "2026-10-04T06:00:00.000Z",
      "2026-10-11T06:00:00.000Z",
      "2026-10-18T06:00:00.000Z",
    ]);
  }, 120000);

  it("follows the zone through a DST transition instead of a fixed offset", () => {
    // 2026-10-25 is EDT (-4): 02:00 local = 06:00Z.
    const before = cronNextOccurrences({ cron: "0 2 * * 0", timezone: "America/New_York" }, 2, new Date("2026-10-20T00:00:00.000Z"));
    expect(before[0].toISOString()).toBe("2026-10-25T06:00:00.000Z");
    // 2026-11-01 is EST (-5): 02:00 local = 07:00Z. A walker that pinned the
    // offset at the start of its walk would report 06:00Z and fire an hour off.
    expect(before[1].toISOString()).toBe("2026-11-01T07:00:00.000Z");
  }, 120000);

  it("skips a wall-clock time the zone never reaches (spring forward)", () => {
    // 2027-03-14, the second Sunday of March: 02:00 local does not exist.
    const next = cronNextOccurrences({ cron: "0 2 * * 0", timezone: "America/New_York" }, 3, new Date("2027-03-07T00:00:00.000Z"));
    // 03-07 fires, the non-existent 03-14 02:00 does not, 03-21 does.
    expect(next.map((d) => d.toISOString())).toEqual([
      "2027-03-07T07:00:00.000Z",
      "2027-03-21T06:00:00.000Z",
      "2027-03-28T06:00:00.000Z",
    ]);
  }, 120000);

  it("skips blacked-out dates by the LOCAL day, not the UTC one", () => {
    // Sunday 23:30 New York is the FOLLOWING day in UTC, which is exactly how
    // the two date bases drifted apart.
    const win = { cron: "30 23 * * 0", timezone: "America/New_York" };
    const plain = cronNextOccurrences(win, 3, FROM);
    expect(plain.map((d) => d.toISOString())).toEqual([
      "2026-09-28T03:30:00.000Z", // Sunday 2026-09-27 locally
      "2026-10-05T03:30:00.000Z",
      "2026-10-12T03:30:00.000Z",
    ]);

    // A blackout on the local Sunday removes that firing.
    const localSkipped = cronNextOccurrences({ ...win, blackouts: ["2026-09-27"] }, 3, FROM);
    expect(localSkipped[0].toISOString()).toBe("2026-10-05T03:30:00.000Z");
    expect(localSkipped).toHaveLength(3);

    // A blackout on the UTC Monday it happens to be does NOT: that day is not
    // the day the window runs on.
    const utcKept = cronNextOccurrences({ ...win, blackouts: ["2026-09-28"] }, 3, FROM);
    expect(utcKept[0].toISOString()).toBe("2026-09-28T03:30:00.000Z");
  }, 180000);

  it("an unusable timezone yields no occurrences instead of throwing", () => {
    expect(() => cronNextOccurrences({ cron: "0 2 * * 0", timezone: "Mars/Olympus" }, 1, FROM)).not.toThrow();
    expect(cronNextOccurrences({ cron: "0 2 * * 0", timezone: "Mars/Olympus" }, 1, FROM)).toEqual([]);
  }, 120000);

  it("localDateInZone is the window's own calendar day", () => {
    const d = new Date("2026-09-28T03:30:00.000Z"); // Sunday 2026-09-27 in NY
    expect(localDateInZone(d, "America/New_York")).toBe("2026-09-27");
    expect(localDateInZone(d, "UTC")).toBe("2026-09-28");
    expect(localDateInZone(new Date("2026-09-28T00:30:00.000Z"), "America/New_York")).toBe("2026-09-27");
  });
});

describe("the occurrence walk is not a main-thread stall", () => {
  const Real = Intl.DateTimeFormat;
  afterEach(() => {
    (Intl as unknown as { DateTimeFormat: unknown }).DateTimeFormat = Real;
  });

  it("builds one timezone formatter per walk, not one per minute", () => {
    let built = 0;
    (Intl as unknown as { DateTimeFormat: unknown }).DateTimeFormat = function (
      this: unknown,
      ...args: unknown[]
    ) {
      built++;
      return new (Real as never as new (...a: unknown[]) => Intl.DateTimeFormat)(...args);
    };

    const next = cronNextOccurrences({ cron: "0 2 * * 0", timezone: "America/New_York" }, 4, new Date("2026-09-25T00:00:00.000Z"));

    expect(next).toHaveLength(4);
    // The walk covers 35 days at one-minute resolution, so the pre-fix
    // formatter-inside-the-loop cost ~33k constructions (~4.3s of blocked main
    // thread per window; the calendar asks for two windows per group). The
    // formatter is a pure function of the timezone, so it is built once.
    expect(built).toBeLessThanOrEqual(2);
  }, 120000);
});

/* ================================================================== *
 * 3. The component: which column, which label, which explanation
 * ================================================================== */

describe("the weekly grid addresses Sunday by column", () => {
  it("puts a dow-7 window in the Sun column and nowhere else", () => {
    const host = render([policy("0 2 * * 7"), policy("30 1 * * 6")]);
    host.render();
    expect(columnIds(host.tree())).toEqual(EXPECTED_COLUMNS);

    expect(cellText(host.tree(), "servers", "Sun")).toContain("02:00");
    expect(cellText(host.tree(), "servers", "Sun")).not.toContain("01:30");

    expect(cellText(host.tree(), "servers", "Sat")).toContain("01:30");
    expect(cellText(host.tree(), "servers", "Sat")).not.toContain("02:00");

    for (const day of ["Mon", "Tue", "Wed", "Thu", "Fri"]) {
      expect(cellText(host.tree(), "servers", day).trim()).toBe("—");
    }
  }, 180000);

  it("the Next 4 column agrees with the Sunday label instead of saying 'no upcoming'", () => {
    // FE-029 named this disagreement directly: the label read "Sundays at
    // 02:00" while the Next-4 column, walking with an un-normalised dow 7,
    // found nothing and read "no upcoming".
    const host = render([policy("0 2 * * 7")]);
    host.render();
    const next = nodeText(cell(host.tree(), "servers", "next"));
    expect(treeHasText(host.tree(), "Sundays at 02:00")).toBe(true);
    expect(next).not.toContain("no upcoming");

    // Four real dates, each labelled with its OWN weekday - asserted as a
    // property of the dates, not as a list of month names.
    //
    // THIS REPLACES `for (const wd of ["Sun", "Sep", "Oct"]) expect(next).toContain(wd)`,
    // which was a PROXY for "these are real near-term dates" and rotted: on
    // 2026-09-27 the next four Sundays are 04/11/18/25 Oct, so "Sep" cannot
    // appear and the suite went red on a correct implementation. A test that
    // encodes a property of the CALENDAR rather than of the CODE is a test that
    // reports a defect that does not exist.
    const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    const WD = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const found = [...next.matchAll(/(\w{3}) (\d{1,2}) (\w{3})/g)].map((m) => ({
      weekday: m[1],
      day: Number(m[2]),
      month: MONTHS.indexOf(m[3]),
    }));
    // The positive control the proxy never gave: the column really rendered
    // four entries. Zero here is exactly the FE-029 regression.
    expect(found).toHaveLength(4);

    // Resolve each to the nearest occurrence from today, so a window that
    // straddles a year boundary still works.
    const now = new Date();
    const midnight = new Date(now.getFullYear(), now.getMonth(), now.getDate());
    const dates = found.map((f) => {
      expect(MONTHS[f.month], `unrecognised month in ${next}`).not.toBe(-1);
      for (const yearOffset of [0, 1]) {
        const d = new Date(midnight.getFullYear() + yearOffset, f.month, f.day);
        if (d >= midnight) return d;
      }
      return new Date(midnight.getFullYear() + 1, f.month, f.day);
    });

    // Each entry is labelled with the weekday its own date actually has. This
    // is the real content of "each labelled with its own weekday" - a column
    // that printed the POLICY's weekday on every entry would pass a
    // `toContain("Sun")`.
    //
    // HONEST LIMIT: this assertion is NOT mutation-proven, and cannot be with
    // this fixture. A single weekly policy (`0 2 * * 7`) means all four dates
    // legitimately share one weekday, so forcing every label to "Sun" is a
    // no-op and the suite stays green - verified. It is kept as a guard for a
    // future multi-day or per-date change, not claimed as evidence. The
    // assertions below it ARE proven: see the 7-day spacing and the length.
    for (const [i, d] of dates.entries()) {
      expect(WD[d.getDay()], `entry ${i} is labelled ${found[i].weekday} but ${d.toDateString()} is a ${WD[d.getDay()]}`).toBe(
        found[i].weekday,
      );
      expect(d.getTime(), `entry ${i} is not in the future`).toBeGreaterThanOrEqual(midnight.getTime());
    }
    // And they are consecutive Sundays, seven days apart, not four arbitrary
    // dates that happen to be labelled.
    for (let i = 1; i < dates.length; i++) {
      const days = (dates[i].getTime() - dates[i - 1].getTime()) / 86_400_000;
      expect(days, `entry ${i - 1} -> ${i} is ${days} days apart`).toBe(7);
    }
  }, 180000);
});

describe("a policy the parser refuses is shown, not scheduled, and never crashes the page", () => {
  // Each of these parsed to SOME weekday before the fix, or threw:
  //  "0 2 * * 8" / "0 2 * * 9" -> dow 8/9 -> `perDow[8].push(...)` -> TypeError
  //  "0 2 * * 1-5/2"          -> dow 1 -> drawn as "Mondays at 02:00"
  //  "0 2 * * 0,6"            -> dow 0 -> drawn as "Sundays at 02:00", Sat dropped
  //  "0 2 1 * 0"              -> dow 0 -> "Sundays", though it is a MONTHLY window
  it.each(["0 2 * * 8", "0 2 * * 9", "0 2 * * 1-5/2", "0 2 * * 0,6", "0 2 1 * 0"])(
    "survives %s and keeps it verbatim in the group summary",
    (cron) => {
      const host = render([policy(cron)]);
      // The pre-fix grid did `perDow[parsed.dow].push(w)` inside a useMemo, so
      // an out-of-range dow threw during render - app/error.tsx, whole page.
      expect(() => host.render(), cron).not.toThrow();
      expect(treeHasText(host.tree(), cron)).toBe(true);
      // And it is in no column, so it is never drawn as a window that will fire.
      for (const day of EXPECTED_COLUMNS.slice(1, 8)) {
        expect(cellText(host.tree(), "servers", day).trim(), `${cron} in ${day}`).toBe("—");
      }
    },
    180000,
  );

  it("shows the empty state rather than a blank grid when there are no windows", () => {
    const host = render([]);
    host.render();
    expect(treeHasText(host.tree(), /No maintenance windows configured/)).toBe(true);
  });

  it("a daily window is in every column", () => {
    const host = render([policy("0 3 * * *")]);
    host.render();
    for (const day of EXPECTED_COLUMNS.slice(1, 8)) {
      expect(cellText(host.tree(), "servers", day), day).toContain("03:00");
    }
  }, 180000);
});

describe("a blackout is explained once, on the day it actually means", () => {
  it("a blacked-out local Sunday is named in the Sun column and is absent from Next 4", () => {
    const host = render([policy("30 23 * * 0", { timezone: "America/New_York", blackouts: ["2026-09-27"] })]);
    host.render();
    expect(treeHasText(host.tree(), "Paused for blackout 2026-09-27")).toBe(true);
    // The grid says why the week is missing, and the walker agrees: the first
    // occurrence is the FOLLOWING Sunday (2026-10-04 local = 2026-10-05Z).
    const next = cellText(host.tree(), "servers", "next");
    expect(next).toContain("04 Oct");
    expect(next).not.toContain("27 Sep");
  }, 180000);

  it("a blackout on the UTC day does not pause a window that runs the day before", () => {
    // 2026-09-28 is a Monday - and the UTC date of the Sunday 2026-09-27
    // firing. The grid has nothing to say about it (the window never runs on a
    // Monday), and the Next-4 column must not claim the Sunday is paused.
    const host = render([policy("30 23 * * 0", { timezone: "America/New_York", blackouts: ["2026-09-28"] })]);
    host.render();

    expect(treeHasText(host.tree(), "Paused for blackout")).toBe(false);
    const next = cell(host.tree(), "servers", "next");
    // The old predicate compared `d.toISOString().slice(0, 10)` - the UTC day -
    // against the blackout list, so this occurrence came out flagged as paused
    // for a Monday. A window that is going to fire is not paused.
    expect(markedBy(next, "amber")).toEqual([]);
    expect(nodeText(next)).toContain("27 Sep");
  }, 180000);
});

describe("blackoutDow is the weekday a blackout date falls on, in the window's zone", () => {
  it("reads the local weekday", () => {
    // 2026-09-27 is a Sunday in UTC and in New York.
    expect(blackoutDow("2026-09-27", "UTC")).toBe(0);
    expect(blackoutDow("2026-09-27", "America/New_York")).toBe(0);
    // A blackout DATE is a calendar day with no time on it, so which weekday
    // it is depends on the zone it is read in: noon UTC on the 28th is still
    // Monday in New York but already Tuesday in Auckland (UTC+12).
    expect(blackoutDow("2026-09-28", "America/New_York")).toBe(1);
    expect(blackoutDow("2026-09-28", "Pacific/Auckland")).toBe(2);
  });

  it("returns null for an unparseable date or zone instead of throwing", () => {
    expect(blackoutDow("not-a-date", "UTC")).toBeNull();
    expect(blackoutDow("2026-09-27", "Mars/Olympus")).toBeNull();
  });
});
