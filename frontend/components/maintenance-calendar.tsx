"use client";
import { useMemo } from "react";
import { Card, Chip, Table } from "@heroui/react";
import { blackoutDow, cronNextOccurrences, humanSchedule, localDateInZone, parseCron, windowsByDow } from "../lib/maintenance-cron";

type WindowPolicy = {
  id?: string;
  name?: string;
  group: string;
  cron: string;
  timezone: string;
  durationHours: number;
  blackouts?: string[];
};

type Props = {
  policies: any[]; // raw policy objects with type=maintenance_window
  blackouts?: string[]; // global blackout dates if separate
  /**
   * The clock the "Next 4" column walks from. Defaults to the wall clock, so
   * production is unchanged - but a test that asserts WHICH occurrence comes next
   * has to pin it, because the answer moves every day.
   *
   * This was not theoretical. `cronNextOccurrences(w, 4)` walks from `new Date()`,
   * and a test asserted the next Sunday was `27 Sep`. That was true only while
   * today was before 27 Sep; on 28 Sep the same assertion failed with
   * `Sun 04 Oct, Sun 11 Oct, ...`, and no edit to the component or the test can
   * make a wall-clock-dependent assertion true again. A test that is green only on
   * the day it was written is the "tests that cannot fail" class pointed the other
   * way: it fails for a reason that has nothing to do with the code.
   *
   * `cronNextOccurrences` already took a `from: Date` parameter - the seam
   * existed and was simply not reachable from the component.
   */
  now?: Date;
};

const DAYS = ["Sun","Mon","Tue","Wed","Thu","Fri","Sat"];

/**
 * Is this firing blacked out?
 *
 * The day a blackout names is the WINDOW's calendar day, which is not the
 * firing's UTC day: a Sunday 23:30 New York window fires on the Monday UTC
 * date, so `toISOString().slice(0,10)` here used to compare a Monday blackout
 * against a Sunday firing and flag a window that is going to run as paused.
 * `localDateInZone` is the same derivation `cronNextOccurrences` skips on, so
 * the two cannot disagree again.
 */
function isBlackedOut(w: WindowPolicy, at: Date): boolean {
  return !!w.blackouts?.includes(localDateInZone(at, w.timezone));
}

export function MaintenanceCalendar({ policies, blackouts: globalBlackouts, now }: Props) {
  // Filter maintenance_window policies
  const windows: WindowPolicy[] = useMemo(() => {
    return (policies || []).filter((p:any)=> p.type==='maintenance_window').map((p:any)=> {
      const cfg = p.configJson || p;
      return {
        id: p.id,
        name: p.name,
        group: cfg.group || 'default',
        cron: cfg.cron || '0 2 * * 6',
        timezone: cfg.timezone || 'UTC',
        durationHours: cfg.durationHours ?? 4,
        blackouts: [...(cfg.blackouts||[]), ...(globalBlackouts||[])]
      };
    });
  }, [policies, globalBlackouts]);

  const groups = Array.from(new Set(windows.map(w=> w.group)));

  // Build grid: rows=groups, cols=days 0-6; cell shows if window active that day.
  // The "Next 4" occurrences ride the same memo (cronNextOccurrences walks a
  // 35-day minute grid per window — calling it in the render cell re-ran that
  // walk on EVERY render for every row).
  // Everything day-of-week lives in lib/maintenance-cron, and there is exactly
  // one of it: `parseCron` folds cron dow 7 onto Sunday 0 and REFUSES anything
  // outside the supported weekly form, so `0 2 * * 7` lands in the Sunday
  // column and no dow can index past the fixed 0..6 buckets. A window the
  // parser rejects simply has no column and shows its raw cron in the group
  // summary, which is also why this map can never throw.
  const grid = useMemo(() => {
    return groups.map(g => {
      const ws = windows.filter(w=> w.group===g);
      const perDow = windowsByDow(ws);
      const upcoming = ws.slice(0, 2).map(w => ({ w, nexts: cronNextOccurrences(w, 4, now) }));
      return { group: g, perDow, windows: ws, upcoming };
    });
  }, [groups, windows]);

  if (!windows.length) {
    return (
      <Card variant="transparent" className="bg-surface border border-[var(--border-default)]">
        <Card.Header>
          <Card.Title className="text-xs font-semibold uppercase tracking-wide">Maintenance Calendar</Card.Title>
          <Card.Description className="text-2xs mt-2">No maintenance windows configured. Create a maintenance_window policy to gate dispatch.</Card.Description>
        </Card.Header>
      </Card>
    );
  }

  return (
    <div className="space-y-4">
      {/* Weekly grid — HeroUI Table */}
      <Card variant="transparent" className="bg-surface border border-[var(--border-default)] overflow-hidden">
        <Card.Header className="px-4 py-3 border-b border-[var(--border-default)] flex flex-row items-center justify-between gap-2">
          <div>
            <Card.Title className="text-xs font-semibold uppercase tracking-wide">Maintenance Windows — Weekly View</Card.Title>
            <Card.Description className="text-2xs mt-0.5">
              Per-group windows · blackout holidays <Chip color="warning" size="sm" variant="soft" className="mx-1">amber</Chip> windows teal
            </Card.Description>
          </div>
          <span className="mono text-2xs text-text-muted shrink-0">{windows.length} window(s) • {groups.length} group(s)</span>
        </Card.Header>
        <Card.Content className="p-0">
          <Table>
            <Table.ScrollContainer>
              <Table.Content aria-label="Maintenance windows weekly view" className="min-w-[900px]">
                <Table.Header>
                  <Table.Column isRowHeader id="group">Group</Table.Column>
                  {DAYS.map((d) => (
                    <Table.Column key={d} id={d}>{d}</Table.Column>
                  ))}
                  <Table.Column id="next">Next 4</Table.Column>
                </Table.Header>
                <Table.Body>
                  {grid.map(row => (
                    <Table.Row key={row.group} id={row.group}>
                      <Table.Cell>
                        <div className="flex items-center gap-2 font-medium text-text-primary">
                          <span className="w-2 h-2 rounded-full shrink-0" style={{ background: '#14B8A6' }} />
                          {row.group}
                        </div>
                        <div className="mono text-2xs text-text-muted mt-0.5">{row.windows.map(w => `${humanSchedule(w)} · ${w.timezone} · ${w.durationHours}h window`).join(', ')}</div>
                      </Table.Cell>
                      {DAYS.map((_, columnDow) => {
                        const ws = row.perDow[columnDow] || [];
                        const has = ws.length > 0;
                        const upcomingDates: string[] = [];
                        for (const w of ws) {
                          for (const bd of (w.blackouts || [])) {
                            const dow = blackoutDow(bd, w.timezone);
                            if (dow !== null && dow === columnDow) upcomingDates.push(bd);
                          }
                        }
                        const isBlackout = upcomingDates.length > 0;
                        return (
                          <Table.Cell key={columnDow}>
                            {has ? (
                              <div className="space-y-1">
                                {ws.map((w, i) => {
                                  const parsed = parseCron(w.cron);
                                  return (
                                    <Chip
                                      key={i}
                                      color={isBlackout ? "warning" : "accent"}
                                      size="sm"
                                      variant="soft"
                                      className="mono text-2xs"
                                    >
                                      {parsed ? `${String(parsed.hour).padStart(2, '0')}:${String(parsed.minute).padStart(2, '0')}` : w.cron}
                                      <span className="block text-2xs opacity-70">+{w.durationHours}h {w.timezone}</span>
                                    </Chip>
                                  );
                                })}
                                {isBlackout && <div className="mono text-2xs text-amber-600 dark:text-amber-400">Paused for blackout {upcomingDates[0]}</div>}
                              </div>
                            ) : (
                              <span className="text-text-muted">—</span>
                            )}
                          </Table.Cell>
                        );
                      })}
                      <Table.Cell>
                        {row.upcoming.map(({ w, nexts }) => {
                          return (
                            <div key={w.id || w.cron} className="mb-1 mono text-2xs text-text-secondary">
                              <div className="text-accent font-medium">{w.group} • {humanSchedule(w)} · {w.timezone} · {w.durationHours}h window</div>
                              {nexts.length ? (
                                <ul className="list-disc pl-3 space-y-0.5">
                                  {nexts.map((d, i) => (
                                    <li key={i} className={`${isBlackedOut(w, d) ? 'text-amber-600' : ''}`}>{d.toLocaleString('en-GB', { timeZone: w.timezone, weekday: 'short', day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit', timeZoneName: 'short' })}</li>
                                  ))}
                                </ul>
                              ) : <span className="text-text-muted">no upcoming</span>}
                            </div>
                          );
                        })}
                      </Table.Cell>
                    </Table.Row>
                  ))}
                </Table.Body>
              </Table.Content>
            </Table.ScrollContainer>
          </Table>
        </Card.Content>
        <Card.Footer className="px-4 py-2 bg-[var(--bg-code)]/30 border-t border-[var(--border-default)] flex flex-wrap gap-3 text-2xs mono text-text-muted">
          <span className="flex items-center gap-1.5"><Chip color="accent" size="sm" variant="soft">Window (teal)</Chip></span>
          <span className="flex items-center gap-1.5"><Chip color="warning" size="sm" variant="soft">Blackout holiday (amber)</Chip></span>
          <span>Timezone via Intl • duration may span midnight</span>
        </Card.Footer>
      </Card>
    </div>
  );
}

export default MaintenanceCalendar;
