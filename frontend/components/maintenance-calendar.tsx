"use client";
import { useMemo } from "react";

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
};

const DAYS = ["Sun","Mon","Tue","Wed","Thu","Fri","Sat"];

function parseCronCron(cron: string): { minute:number; hour:number; dow:number} | null {
  const p = cron.trim().split(/\s+/);
  if (p.length!==5) return null;
  return { minute: parseInt(p[0],10), hour: parseInt(p[1],10), dow: p[4]==='*' ? -1 : parseInt(p[4],10) };
}

function humanSchedule(w: WindowPolicy): string {
  const parsed = parseCronCron(w.cron);
  if (!parsed || Number.isNaN(parsed.hour) || Number.isNaN(parsed.minute) || Number.isNaN(parsed.dow)) return w.cron;
  const hh = String(parsed.hour).padStart(2, '0');
  const mm = String(parsed.minute).padStart(2, '0');
  const time = `${hh}:${mm}`;
  if (parsed.dow === -1) return `Daily at ${time}`;
  const dow = parsed.dow === 7 ? 0 : parsed.dow;
  const days = ["Sundays", "Mondays", "Tuesdays", "Wednesdays", "Thursdays", "Fridays", "Saturdays"];
  const day = days[dow];
  if (!day) return w.cron;
  return `${day} at ${time}`;
}

function cronNextOccurrences(policy: WindowPolicy, count=4): Date[] {
  const parsed = parseCronCron(policy.cron);
  if (!parsed) return [];
  const results: Date[] = [];
  const now = new Date();
  let cursor = new Date(now.getTime() + 60000);
  cursor.setSeconds(0,0);
  const max = new Date(now.getTime()+ 35*24*60*60*1000);
  const step = 60*1000;
  const tz = policy.timezone || 'UTC';
  while (cursor < max && results.length < count) {
    try {
      const fmt = new Intl.DateTimeFormat('en-US', { timeZone: tz, weekday:'short', hour:'numeric', minute:'numeric', hour12:false, year:'numeric', month:'2-digit', day:'2-digit' });
      const parts = fmt.formatToParts(cursor);
      const m: Record<string,string> = {};
      for (const p of parts) m[p.type]=p.value;
      const wdMap: Record<string,number> = { Sun:0, Mon:1, Tue:2, Wed:3, Thu:4, Fri:5, Sat:6 };
      const dow = wdMap[m.weekday] ?? cursor.getUTCDay();
      const hour = parseInt(m.hour,10);
      const minute = parseInt(m.minute,10);
      const ymd = `${m.year}-${m.month}-${m.day}`;
      if (parsed.dow!==-1 && dow!==parsed.dow) { cursor = new Date(cursor.getTime()+step); continue; }
      if (hour===parsed.hour && minute===parsed.minute) {
        if (!(policy.blackouts && policy.blackouts.includes(ymd))) {
          results.push(new Date(cursor));
        }
        cursor = new Date(cursor.getTime()+step);
        continue;
      }
    } catch {}
    cursor = new Date(cursor.getTime()+step);
  }
  return results;
}

export function MaintenanceCalendar({ policies, blackouts: globalBlackouts }: Props) {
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

  // Build grid: rows=groups, cols=days 0-6; cell shows if window active that day
  const grid = useMemo(() => {
    return groups.map(g => {
      const ws = windows.filter(w=> w.group===g);
      const perDow: Record<number, WindowPolicy[]> = {};
      for (let d=0; d<7; d++) perDow[d]=[];
      for (const w of ws) {
        const parsed = parseCronCron(w.cron);
        if (!parsed) continue;
        if (parsed.dow===-1) { // daily -> fill all
          for (let d=0; d<7; d++) perDow[d].push(w);
        } else {
          perDow[parsed.dow].push(w);
        }
      }
      return { group: g, perDow, windows: ws };
    });
  }, [groups, windows]);

  if (!windows.length) {
    return (
      <div className="bg-surface border border-[var(--border-default)] rounded-lg p-4">
        <div className="text-xs font-semibold text-text-primary uppercase tracking-wide">Maintenance Calendar</div>
        <div className="text-2xs text-text-muted mt-2">No maintenance windows configured. Create a <span className="mono text-accent">maintenance_window</span> policy to gate dispatch.</div>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {/* Weekly grid */}
      <div className="bg-surface border border-[var(--border-default)] rounded-lg overflow-hidden">
        <div className="px-4 py-3 border-b border-[var(--border-default)] flex items-center justify-between">
          <div>
            <div className="text-xs font-semibold text-text-primary uppercase tracking-wide">Maintenance Windows — Weekly View</div>
            <div className="text-2xs text-text-muted mt-0.5">Per-group windows · blackout holidays <span className="inline-block w-2 h-2 bg-amber-500 rounded-sm align-middle ml-1" /> amber · windows teal</div>
          </div>
          <span className="mono text-2xs text-text-muted">{windows.length} window(s) • {groups.length} group(s)</span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-xs border-collapse">
            <thead>
              <tr>
                <th className="text-left mono text-2xs uppercase tracking-widest text-text-muted px-3 py-2 border-b border-[var(--border-default)] bg-[var(--bg-code)]/50" style={{minWidth:120}}>Group</th>
                {DAYS.map((d)=> (
                  <th key={d} className="text-center mono text-2xs uppercase tracking-widest text-text-muted px-2 py-2 border-b border-[var(--border-default)] bg-[var(--bg-code)]/50" style={{minWidth:90}}>{d}</th>
                ))}
                <th className="text-left mono text-2xs uppercase tracking-widest text-text-muted px-3 py-2 border-b border-[var(--border-default)] bg-[var(--bg-code)]/50">Next 4</th>
              </tr>
            </thead>
            <tbody>
              {grid.map(row=> (
                <tr key={row.group} className="border-b last:border-0 border-[var(--border-default)] hover:bg-surface-hover/50">
                  <td className="px-3 py-2 font-medium text-text-primary">
                    <div className="flex items-center gap-2">
                      <span className="w-2 h-2 rounded-full bg-teal-500" style={{background:'#14B8A6'}} />
                      {row.group}
                    </div>
                    <div className="mono text-2xs text-text-muted mt-0.5">{row.windows.map(w=> `${humanSchedule(w)} · ${w.timezone} · ${w.durationHours}h window`).join(', ')}</div>
                  </td>
                  {DAYS.map((_, dow)=> {
                    const ws = row.perDow[dow] || [];
                    const has = ws.length>0;
                    // Check if any blackout falls on next occurrence of this dow? Simplify: show blackout if any policy blackout date's dow matches? Instead highlight amber if that dow date is blackout upcoming
                    // For MVP, cell amber if any window in group has blackout that lands on that DOW in next 7 days
                    const upcomingDates: string[] = [];
                    for (const w of ws) {
                      const nexts = cronNextOccurrences(w, 1);
                      // also check blackouts length: if blackout date corresponds to this dow
                      for (const bd of (w.blackouts||[])) {
                        try { 
                          const d = new Date(bd+"T12:00:00Z");
                          // get dow in w.timezone for that date
                          const fmt = new Intl.DateTimeFormat('en-US', { timeZone: w.timezone||'UTC', weekday:'short' });
                          const wd = fmt.format(d);
                          const map: Record<string,number>={Sun:0,Mon:1,Tue:2,Wed:3,Thu:4,Fri:5,Sat:6};
                          if (map[wd]===dow) upcomingDates.push(bd);
                        } catch {}
                      }
                    }
                    const isBlackout = upcomingDates.length>0;
                    return (
                      <td key={dow} className={`px-2 py-2 text-center align-top ${isBlackout ? 'bg-amber-500/10 border-amber-500/20' : ''}`} style={isBlackout? {background:'rgba(245,158,11,0.12)'}: {}}>
                        {has ? (
                          <div className="space-y-1">
                            {ws.map((w, i)=> {
                              const parsed = parseCronCron(w.cron);
                              return (
                                <div key={i} className={`mono text-2xs px-1.5 py-1 rounded border ${isBlackout ? 'bg-amber-500/20 border-amber-500/30 text-amber-700 dark:text-amber-300' : 'bg-teal-500/10 border-teal-500/30 text-teal-700 dark:text-teal-300'}`} style={isBlackout? {}:{}}>
                                  {parsed ? `${String(parsed.hour).padStart(2,'0')}:${String(parsed.minute).padStart(2,'0')}` : w.cron}
                                  <span className="block text-2xs opacity-70">+{w.durationHours}h {w.timezone}</span>
                                </div>
                              );
                            })}
                            {isBlackout && <div className="mono text-2xs text-amber-600 dark:text-amber-400">Paused for blackout {upcomingDates[0]}</div>}
                          </div>
                        ) : (
                          <span className="text-text-muted">—</span>
                        )}
                      </td>
                    );
                  })}
                  <td className="px-3 py-2 align-top mono text-2xs text-text-secondary max-w-[220px]">
                    {row.windows.slice(0,2).map(w=> {
                      const nexts = cronNextOccurrences(w, 4);
                      return (
                        <div key={w.id || w.cron} className="mb-1">
                          <div className="text-accent font-medium">{w.group} • {humanSchedule(w)} · {w.timezone} · {w.durationHours}h window</div>
                          {nexts.length ? (
                            <ul className="list-disc pl-3 space-y-0.5">
                              {nexts.map((d,i)=> (
                                <li key={i} className={`${w.blackouts?.includes(d.toISOString().slice(0,10)) ? 'text-amber-600' : ''}`}>{d.toLocaleString('en-GB', { timeZone: w.timezone, weekday:'short', day:'2-digit', month:'short', hour:'2-digit', minute:'2-digit', timeZoneName:'short' })}</li>
                              ))}
                            </ul>
                          ) : <span className="text-text-muted">no upcoming</span>}
                        </div>
                      );
                    })}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <div className="px-4 py-2 bg-[var(--bg-code)]/30 border-t border-[var(--border-default)] flex flex-wrap gap-3 text-2xs mono text-text-muted">
          <span className="flex items-center gap-1.5"><span className="w-2.5 h-2.5 rounded-sm bg-teal-500/20 border border-teal-500/30 inline-block" /> Window (teal)</span>
          <span className="flex items-center gap-1.5"><span className="w-2.5 h-2.5 rounded-sm bg-amber-500/20 border border-amber-500/30 inline-block" /> Blackout holiday (amber)</span>
          <span>Timezone via Intl • duration may span midnight</span>
        </div>
      </div>
    </div>
  );
}

export default MaintenanceCalendar;
