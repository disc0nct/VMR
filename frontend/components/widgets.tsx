"use client";
import { useEffect, useState } from "react";
import { ResponsiveContainer, XAxis, YAxis, Tooltip as RechartsTooltip, Area, AreaChart, BarChart, Bar, PieChart, Pie, Cell, Legend, LabelList } from "recharts";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { EvidenceDiff as EvidenceDiffShared } from "./evidence-diff";
import { evidenceDiffProps } from "../lib/evidence-view";
import { useRole } from "./rbac";
import { Button, Card, Chip, Skeleton, Tooltip } from "@heroui/react";
import { EmptyState, ErrorState } from "./ui";
import { humanStatus, slaDueLabel } from "./format";
import { fetchApi } from "./api";

const HButton = Button;


export function EolPosture() {
  const router = useRouter();
  const [summary, setSummary] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState("");

  function load(signal?: AbortSignal) {
    setLoading(true);
    setLoadError("");
    fetchApi("/lifecycle/summary", signal ? { signal } : undefined)
      .then(d => { if (signal?.aborted) return; setSummary(d); })
      .catch((e: any) => { if (signal?.aborted || e?.name === "AbortError") return; setLoadError("Failed to load lifecycle summary. Check the API and retry."); })
      .finally(() => { if (!signal?.aborted) setLoading(false); });
  }
  // AbortController + sig.aborted (posture-page pattern): unmount or a
  // superseding load must never settle state on a dead component.
  useEffect(() => { const c = new AbortController(); load(c.signal); return () => c.abort(); }, []);

  // Zero EOL hosts → EmptyState (never fake zeros); the summary still reports
  // the real fleet numbers for the sections below.
  const pctEol = Number(summary?.fleetPctEol ?? 0);
  const kevOnEol = Number(summary?.kevOnEol ?? 0);
  const meanDays = Number(summary?.meanDaysPastEol ?? 0);
  const coverage = Number(summary?.exceptionCoverage ?? 0);
  return (
    <Card className="h-full cursor-pointer" onClick={() => router.push("/eol")} title="Open the Lifecycle page">
      <Card.Header className="flex flex-row items-center justify-between gap-2">
        <Card.Title className="text-sm font-semibold">OS LIFECYCLE</Card.Title>
        <Card.Description className="mono text-xs">{summary?.generatedAt ? `as of ${new Date(summary.generatedAt).toLocaleString()}` : "fleet rollup"} • click to open</Card.Description>
      </Card.Header>
      <Card.Content className="flex flex-col gap-2">
        {loading ? (
          <div className="mt-3 space-y-2">
            <Skeleton className="h-8 w-24" />
            <Skeleton className="h-3 w-full" />
            <Skeleton className="h-3 w-2/3" />
          </div>
        ) : loadError ? (
          <div className="mt-3" onClick={e => e.stopPropagation()}>
            <ErrorState message={loadError} onRetry={() => load()} />
          </div>
        ) : pctEol <= 0 && kevOnEol <= 0 && meanDays <= 0 && !(summary?.byState?.eol > 0) ? (
          <EmptyStateCompact
            title="No end-of-life hosts"
            description="Every host in the fleet is still inside its vendor's support window — nothing needs an EOL exception."
          />
        ) : (
          <>
            <div className="mt-3 flex items-baseline gap-2">
              <span className="display text-3xl font-bold">{pctEol}%</span>
              <Chip color={kevOnEol > 0 ? "danger" : "default"} size="sm" variant="soft">{kevOnEol} KEV on EOL</Chip>
            </div>
            <div className="mono text-xs text-text-muted mt-1">{meanDays > 0 ? `mean ${meanDays} days past EOL` : "no days-past-EOL data"} • {Math.round(coverage * 100)}% EOL exceptions active</div>
            <div className="mt-auto pt-3 grid grid-cols-3 gap-2 mono text-2xs text-text-secondary">
              <div className="border border-border-default rounded bg-bg-app px-2 py-1.5">
                <div className="text-danger font-bold">{summary?.byState?.eol ?? 0}</div>
                <div>end of life</div>
              </div>
              <div className="border border-border-default rounded bg-bg-app px-2 py-1.5">
                <div className="text-warning font-bold">{(summary?.byState?.approaching_eol ?? 0) + (summary?.byState?.eol_grace ?? 0)}</div>
                <div>EOL soon</div>
              </div>
              <div className="border border-border-default rounded bg-bg-app px-2 py-1.5">
                <div className="text-accent font-bold">{summary?.byState?.supported ?? 0}</div>
                <div>supported</div>
              </div>
            </div>
          </>
        )}
      </Card.Content>
    </Card>
  );
}

function EmptyStateCompact({ title, description }: { title: string; description: string }) {
  return (
    <div className="flex flex-col items-center justify-center py-8 px-4 text-center">
      <div className="w-10 h-10 rounded-full bg-[var(--bg-code)] border border-border-default flex items-center justify-center mb-3">
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="var(--text-muted)" strokeWidth="1.5"><path strokeLinecap="round" strokeLinejoin="round" d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z"/></svg>
      </div>
      <div className="text-sm font-medium text-text-primary">{title}</div>
      <div className="text-xs text-text-secondary mt-1 max-w-sm">{description}</div>
    </div>
  );
}

export function KpiCard({ label, value, trend, accent, foot }: { label: string; value: string; trend: string; accent: string; foot: string }) {
  // color="accent" is a first-class HeroUI v3 Chip color (verified against
  // the v3 docs) and maps to the brand --accent token in globals.css.
  const accentBorder = accent === "vermilion" ? "border-danger/50" : accent === "amber" ? "border-[var(--warning)]/40" : "border-[var(--accent)]/30";
  const trendColor = accent === "vermilion" ? "danger" : accent === "amber" ? "warning" : "accent";
  return (
    <Card className={accentBorder}>
      <Card.Content className="p-4">
        <div className="text-[11px] tracking-[0.14em] text-text-muted">{label}</div>
        <div className="mt-1 flex items-baseline gap-2">
          <span className="display text-3xl font-bold">{value}</span>
          <Chip color={trendColor as "danger" | "warning" | "accent"} size="sm" variant="soft">{trend}</Chip>
        </div>
        <div className="mono text-xs text-text-muted mt-1">{foot}</div>
      </Card.Content>
    </Card>
  );
}

export function RiskBurndown({ trends, burndown, loading }: { trends?: any; burndown?: any[]; loading?: boolean }) {
  const router = useRouter();
  const [selWeek, setSelWeek] = useState<string | null>(null);
  // Support both legacy trends {weeks,risk} and new burndown [{week, open, closed, riskAvg}]
  let data: any[] = [];
  let source = "no data yet";
  let hasReal = false;
  if (burndown && Array.isArray(burndown) && burndown.length) {
    hasReal = burndown.some((b: any) => (b.open + b.closed) > 0 || b.riskAvg > 0);
    data = burndown.map((b: any) => ({ w: b.week, risk: b.riskAvg, open: b.open, closed: b.closed }));
    source = hasReal ? "real" : "no data yet";
  } else if (trends && trends.burndown && Array.isArray(trends.burndown)) {
    const bd = trends.burndown;
    hasReal = bd.some((b: any) => (b.open + b.closed) > 0 || b.riskAvg > 0);
    data = bd.map((b: any) => ({ w: b.week, risk: b.riskAvg, open: b.open, closed: b.closed }));
    source = hasReal ? "real" : "no data yet";
  } else if (trends && trends.weeks && trends.risk && trends.risk.length) {
    hasReal = true;
    data = trends.weeks.map((w: string, i: number) => ({ w, risk: trends.risk[i] }));
    source = "real";
  } else if (trends && Array.isArray(trends) && trends.length) {
    hasReal = true;
    data = trends.map((b: any) => ({ w: b.week, risk: b.riskAvg }));
    source = "real";
  }
  const sel = selWeek ? data.find((d) => d.w === selWeek) : null;
  const selIdx = sel ? data.indexOf(sel) : -1;
  const prev = selIdx > 0 ? data[selIdx - 1] : null;
  const riskDelta = sel && prev ? Math.round((sel.risk - prev.risk) * 10) / 10 : null;
  return (
    <Card>
      <Card.Header className="flex flex-row items-center justify-between gap-2">
        <Card.Title className="text-sm font-semibold">RISK BURNDOWN</Card.Title>
        <Card.Description className="mono text-xs">0—100 • last 4 weeks • {source} • click a point</Card.Description>
      </Card.Header>
      <Card.Content>
        {loading ? <Skeleton className="h-[140px] w-full" /> : (<>
        <div className="h-[140px] mt-3 relative">
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={data} onClick={(s: any) => { const p = s?.activePayload?.[0]?.payload; if (p?.w) setSelWeek((cur) => (cur === p.w ? null : p.w)); }} style={{ cursor: "pointer" }}><defs><linearGradient id="g" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="var(--warning)" stopOpacity={0.35}/><stop offset="100%" stopColor="var(--warning)" stopOpacity={0}/></linearGradient></defs>
              <XAxis dataKey="w" tick={{ fontSize: 11, fill: "var(--text-muted)" }} axisLine={false} tickLine={false} />
              <YAxis domain={[0,100]} tick={{ fontSize: 11, fill: "var(--text-muted)" }} axisLine={false} tickLine={false} width={24} />
              <RechartsTooltip contentStyle={{ background: "var(--bg-surface)", border: "1px solid var(--border-default)", fontSize: 12 }} />
              <Area type="monotone" dataKey="risk" stroke="var(--warning)" fill="url(#g)" strokeWidth={2} dot={{ r: 3, cursor: "pointer" }} activeDot={{ r: 5, cursor: "pointer" }} />
            </AreaChart>
          </ResponsiveContainer>
          {!hasReal && <div className="absolute inset-0 flex items-center justify-center" role="status" aria-live="polite"><span className="mono text-xs bg-bg-app/90 border border-border-default rounded px-2 py-1 text-text-muted">No data — add a host to generate risk history</span></div>}
        </div>
        {sel && (
          <div className="mt-2 mono text-2xs rounded border border-border-default bg-bg-app px-2 py-1.5 flex items-center justify-between gap-2 flex-wrap">
            <span className="text-text-primary">
              Week {sel.w}: risk avg {sel.risk ?? "—"}
              {riskDelta != null && <span className={riskDelta <= 0 ? "text-accent" : "text-danger"}> ({riskDelta > 0 ? "▲ +" : "▼ "}{riskDelta} vs {prev?.w})</span>}
              {sel.open != null && <> • {sel.open} open</>}
              {sel.closed != null && <> • {sel.closed} closed</>}
            </span>
            <HButton variant="ghost" size="sm" onPress={() => router.push("/reports")}>Full trends →</HButton>
          </div>
        )}
        </>)}
      </Card.Content>
    </Card>
  );
}

export function KevCountdown({ findings, hostById, nextKev }: { findings?: any[]; hostById?: Record<string, string>; nextKev?: { id?: string; cveId?: string | null; description?: string | null; deviceId?: string; hostname?: string | null; slaDue?: string | null; kevDueDate?: string | null; effectiveDue?: string | null; riskScore?: number | null } | null }) {
  // Mount gate: the countdown derives from wall-clock `new Date()`, which
  // always differs between SSR prerender and client hydration (React #418).
  // Render a stable placeholder first, tick after mount.
  const [mounted, setMounted] = useState(false);
  useEffect(() => { setMounted(true); }, []);
  // Real KEV countdown from the EARLIER of the SLA and CISA clocks (F-01).
  // Prefer the exact fleet-wide pointer from /reports/summary (nextKev); fall
  // back to the loaded slice. Sorting on `slaDue` alone made a KEV whose CISA
  // deadline had passed show a 30-day countdown here while the queue called it
  // overdue.
  const dueOf = (f: any): string | null => f?.effectiveDue ?? f?.slaDue ?? null;
  const sliceKev = (findings || [])
    .filter((f: any) => f.vulnerability?.kev)
    .sort((a: any, b: any) => (Date.parse(dueOf(a) || '') || Infinity) - (Date.parse(dueOf(b) || '') || Infinity))[0];
  const kev = nextKev !== undefined ? (nextKev ? {
    vulnerability: { cveId: nextKev.cveId, description: nextKev.description },
    deviceId: nextKev.deviceId,
    hostname: nextKev.hostname || undefined,
    device: nextKev.hostname ? { hostname: nextKev.hostname } : undefined,
    dueIso: nextKev.effectiveDue ?? nextKev.slaDue ?? null,
    riskScore: nextKev.riskScore,
  } : null) : (sliceKev ? { ...sliceKev, dueIso: dueOf(sliceKev) } : null);
  if (!kev) {
    return (
      <Card>
        <Card.Header>
          <Card.Title className="text-sm font-semibold flex items-center gap-2"><span className="w-2 h-2 rounded-full bg-[var(--accent)]" /> KEV COUNTDOWN</Card.Title>
        </Card.Header>
        <Card.Content>
          <div className="mt-2 mono text-lg">No KEV exposure</div>
          <div className="text-xs text-text-secondary mt-1">All KEV findings are remediated or no KEV in DB</div>
        </Card.Content>
      </Card>
    );
  }
  const dueIso = (kev as any).dueIso ?? kev.slaDue ?? null;
  if (!dueIso) {
    // A KEV row with neither clock must not render as 1970 / "00h 00m".
    return (
      <Card className="border-danger/30 bg-danger/10">
        <Card.Content className="p-4">
          <div className="text-sm font-semibold flex items-center gap-2"><span className="w-2 h-2 rounded-full bg-danger" /> KEV COUNTDOWN</div>
          <div className="mt-2 mono text-lg">{kev.vulnerability.cveId}</div>
          <div className="text-xs text-text-secondary mt-1">No deadline recorded for this KEV — open the queue to triage it.</div>
        </Card.Content>
      </Card>
    );
  }
  const slaDue = new Date(dueIso);
  const now = mounted ? new Date() : slaDue;
  const diffMs = slaDue.getTime() - now.getTime();
  const diffH = Math.max(0, Math.floor(diffMs / 3600000));
  const diffM = Math.max(0, Math.floor((diffMs % 3600000) / 60000));
  const overdue = diffMs < 0;
  return (
    <Link href="/findings?kev=true" title="Open the KEV findings queue" className="block">
      <Card className={overdue ? "border-danger/50 bg-danger/20" : "border-danger/30 bg-danger/10"}>
        <Card.Content className="p-4">
          <div className="text-sm font-semibold flex items-center gap-2"><span className="w-2 h-2 rounded-full bg-danger transition-opacity" /> KEV COUNTDOWN {overdue && <Chip color="danger" size="sm" variant="soft">OVERDUE</Chip>}</div>
          <div className="mt-2 mono text-2xl font-bold">{overdue ? '00' : String(diffH).padStart(2,'0')}<span className="text-sm text-text-secondary">h</span> {overdue ? '00' : String(diffM).padStart(2,'0')}<span className="text-sm text-text-secondary">m</span></div>
          <div className="text-xs text-text-secondary mt-1">{kev.vulnerability.cveId} • {kev.vulnerability.description?.slice(0,40)} • {kev.hostname || kev.device?.hostname || hostById?.[kev.deviceId] || kev.deviceId} • Due {slaDue.toLocaleDateString()}</div>
          <div className="mt-2 mono text-xs bg-bg-app border border-danger/20 rounded px-2 py-1 text-text-secondary">Due {slaDue.toLocaleString()} {kev.riskScore ? `• risk ${kev.riskScore}` : ''} • click to open KEV queue →</div>
        </Card.Content>
      </Card>
    </Link>
  );
}

export function FindingStream({ findings, onRemediate, onRetry }: { findings: any[]; onRemediate?: (f: any) => void; onRetry?: () => void }) {
  const { can } = useRole();
  const canRemediate = can("approve");
  // Empty fleet uses the shared EmptyState (design-system consistent) with
  // an optional retry action — never a bare plain-text card (fix #14).
  if (!findings.length) return (
    <EmptyState
      icon="M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z"
      title="No findings yet"
      description="Install an agent on a host; it scans every 6h and findings appear here automatically."
      action={onRetry ? <HButton variant="secondary" size="sm" onPress={onRetry}>Retry</HButton> : undefined}
    />
  );
  return (
    <Card>
      <Card.Header className="flex flex-row items-center justify-between gap-2 px-4 py-3">
        <Card.Title className="text-sm font-semibold">PRIORITIZED FINDINGS</Card.Title>
        <Card.Description className="mono text-xs">KEV first • risk desc • SLA asc</Card.Description>
      </Card.Header>
      <Card.Content className="p-0">
        <div className="divide-y divide-[var(--border-default)]">
          {findings.map((f:any)=>(
            <div key={f.id} className="px-4 py-3 hover:bg-[var(--bg-surface-hover)] flex gap-3">
              <div className={`mt-1 w-1.5 h-1.5 rounded-full shrink-0 ${f.vulnerability.kev ? "bg-danger" : f.riskScore>=80 ? "bg-[var(--warning)]" : "bg-[var(--border-strong)]"}`} />
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="mono text-xs font-semibold">{f.vulnerability.cveId}</span>
                  {f.vulnerability.kev && <Chip color="danger" size="sm" variant="soft">KEV</Chip>}
                  <Chip color={f.riskScore>=90 ? "danger" : f.riskScore>=70 ? "warning" : "default"} size="sm" variant="soft">risk {f.riskScore}</Chip>
                  <Chip color="default" size="sm" variant="soft">{f.status}</Chip>
                  {(() => {
                    // Null guard: a missing slaDue renders "—", never the 1970
                    // epoch (new Date(null)) with a fake OVERDUE flag.
                    if (!f.slaDue) return <Chip color="default" size="sm" variant="soft">SLA {slaDueLabel(f.slaDue)}</Chip>;
                    const overdue = new Date(f.slaDue) < new Date();
                    return <Chip color={overdue ? "danger" : "default"} size="sm" variant="soft">SLA {slaDueLabel(f.slaDue)} {overdue && 'OVERDUE'}</Chip>;
                  })()}
                </div>
                <div className="text-sm mt-1">{f.vulnerability.description}</div>
                <div className="mono text-xs text-text-muted mt-1 truncate">{f.deviceId} • {f.evidenceJson ? JSON.stringify(f.evidenceJson).slice(0,80) : ""}</div>
              </div>
              <div className="hidden sm:flex flex-col gap-1 shrink-0">
                {f?.evidenceJson?.os ? (
                  f?.evidenceJson?.os?.fixedBuild && f?.evidenceJson?.os?.fixedBuild !== "*" ? (
                    canRemediate ? (
                      <HButton variant="secondary" size="sm" onPress={() => onRemediate?.(f)} aria-label="OS CVE — Remediate via KB from the Findings page">Remediate KB…</HButton>
                    ) : (
                      <span title="Requires Operator — you are Viewer/Auditor" className="inline-flex"><HButton variant="secondary" size="sm" isDisabled>OS upgrade</HButton></span>
                    )
                  ) : (
                    <span className="inline-flex"><HButton variant="secondary" size="sm" isDisabled aria-label="No patch available — this OS is end of life; no Windows update fixes this CVE">OS Upgrade</HButton></span>
                  )
                ) : canRemediate ? (
                  <HButton variant="primary" size="sm" onPress={()=>onRemediate?.(f)}>Remediate</HButton>
                ) : (
                  <span title="Requires Operator — you are Viewer/Auditor" className="inline-flex"><HButton variant="secondary" size="sm" isDisabled>Remediate</HButton></span>
                )}
              </div>
            </div>
          ))}
        </div>
      </Card.Content>
    </Card>
  );
}

export function RemediationKanban({ tasks, hostById, loading }: { tasks: any[]; hostById?: Record<string, string>; loading?: boolean }) {
  // Full 11-status lifecycle (backend TaskStatus): pending_approval → scheduled →
  // dispatched → executing → success → verified, plus failed → rolled_back,
  // rejected, verify_failed (parked by auto-verify after exhausting
  // attempts — needs operator review, never pending work), and cancelled
  // (operator stop — terminal, never re-queued). Previously
  // rejected|verify_failed collapsed into pending_approval and inflated the
  // Pending count. Each status now gets its own column; a status the kanban
  // doesn't know is counted visibly instead of mis-filed.
  const ORDER = ["pending_approval", "scheduled", "dispatched", "executing", "success", "failed", "verified", "rolled_back", "rejected", "verify_failed", "cancelled"];
  const cols: Record<string, any[]> = Object.fromEntries(ORDER.map(k => [k, []]));
  const unclassified: any[] = [];
  for (const t of tasks) { if ((cols as any)[t.status]) (cols as any)[t.status].push(t); else unclassified.push(t); }
  const MAX_SHOWN = 2;
  return (
    <Card>
      <Card.Header className="flex flex-row items-center justify-between gap-2">
        <Card.Title className="text-sm font-semibold">REMEDIATION — KANBAN</Card.Title>
        <Link href="/remediations" className="text-2xs text-accent hover:underline">Open queue →</Link>
      </Card.Header>
      <Card.Content>
        {loading ? (
          <div className="grid grid-cols-2 md:grid-cols-4 gap-2 mt-3">
            {[...Array(8)].map((_, i) => <Skeleton key={i} className="h-16 w-full rounded-md" />)}
          </div>
        ) : (
        <div className="grid grid-cols-2 md:grid-cols-4 gap-2 mt-3">
          {ORDER.map((k)=>{ const list = cols[k] as any[]; const extra = list.length - MAX_SHOWN;
            return (
            <Link key={k} href={`/remediations?status=${k}`} className="rounded bg-bg-app border border-border-default p-2 block hover:border-accent/50 transition-colors" title={`Open the ${k.replace(/_/g, " ")} queue`}>
              <div className="mono text-[11px] tracking-wide text-text-muted">{humanStatus(k).toUpperCase()} • {list.length} {list.length > 0 && <span className="text-accent">→</span>}</div>
              <div className="mt-1.5 space-y-1.5">
                {list.slice(0, MAX_SHOWN).map((t:any)=>(
                  <div key={t.id} className="mono text-xs bg-[var(--bg-surface)] border border-border-default rounded px-2 py-1">{t.action}<div className="text-text-muted truncate">{hostById?.[t.deviceId] || t.hostname || t.deviceId}</div></div>
                ))}
                {!list.length && <div className="mono text-xs text-text-muted/60">—</div>}
                {extra > 0 && <div className="mono text-2xs text-accent">+{extra} more</div>}
              </div>
            </Link>
            ); })}
          </div>
          )}
          {unclassified.length > 0 && (
            <div className="mono text-2xs text-text-muted mt-2">
              {unclassified.length} task{unclassified.length === 1 ? "" : "s"} with unrecognized status — <Link href="/remediations" className="text-accent hover:underline">open the queue →</Link>
            </div>
          )}
      </Card.Content>
    </Card>
  );
}

export function EvidenceDiff({ evidence, preHash, postHash, preJson, postJson, attestationSig, hashValid, hostname }: { evidence?: any; preHash?: string; postHash?: string; preJson?: any; postJson?: any; attestationSig?: string; hashValid?: boolean; hostname?: string }) {
  // Delegate to the shared humanized component (components/evidence-diff.tsx)
  // so the dashboard and device pages render one consistent, plain-English view
  // instead of this widget's old raw-JSON/"REAL INVALID" duplicate.
  //
  // FE-001: the record→props mapping comes from `lib/evidence-view.ts`, the
  // SAME derivation the findings modal and the device page use. This widget
  // used to hold a third partial copy, which is how a response shape ends up
  // asserted three ways. Explicit props still win over the record, so a
  // caller that already computed a field keeps it.
  const derived = evidenceDiffProps(evidence, { hostname });
  return (
    <EvidenceDiffShared
      evidence={evidence}
      prePath={preHash ?? derived.prePath}
      postPath={postHash ?? derived.postPath}
      preJson={preJson ?? derived.preJson}
      postJson={postJson ?? derived.postJson}
      attestationSig={attestationSig ?? derived.attestationSig}
      hashValid={hashValid ?? derived.hashValid}
      taskId={derived.taskId}
      hostname={derived.hostname}
    />
  );
}

export function SeverityMix({ findings, total: totalProp, severity, loading }: { findings?: any[]; total?: number; severity?: { critical: number; high: number; medium: number; low: number }; loading?: boolean }) {
  const router = useRouter();
  // Prefer exact fleet-wide buckets from /reports/summary when provided;
  // otherwise fall back to counting the loaded slice (memory mode).
  // `name` is the API band value the click navigates with (?severity=Critical);
  // `label` is what the axis shows. They differ on purpose: the bands are
  // riskScore thresholds, not CVSS severity, so the axis reads as risk ranges.
  const bands = severity ? [
    { name: "Critical", label: "Risk ≥90", count: severity.critical, fill: "var(--danger)" },
    { name: "High", label: "Risk 70–89", count: severity.high, fill: "var(--warning)" },
    { name: "Medium", label: "Risk 40–69", count: severity.medium, fill: "var(--accent)" },
    { name: "Low", label: "Risk <40", count: severity.low, fill: "var(--text-muted)" },
  ] : [
    { name: "Critical", label: "Risk ≥90", count: 0, fill: "var(--danger)" },
    { name: "High", label: "Risk 70–89", count: 0, fill: "var(--warning)" },
    { name: "Medium", label: "Risk 40–69", count: 0, fill: "var(--accent)" },
    { name: "Low", label: "Risk <40", count: 0, fill: "var(--text-muted)" },
  ];
  if (!severity) {
    for (const f of findings || []) {
      const r = Number(f?.riskScore ?? 0);
      if (r >= 90) bands[0].count++;
      else if (r >= 70) bands[1].count++;
      else if (r >= 40) bands[2].count++;
      else bands[3].count++;
    }
  }
  const total = totalProp ?? bands.reduce((n, b) => n + b.count, 0);
  return (
    <Card className="h-full">
      <Card.Header className="flex flex-row items-center justify-between gap-2">
        <Card.Title className="text-sm font-semibold">RISK MIX</Card.Title>
        <Card.Description className="mono text-xs">{total} findings • click a bar</Card.Description>
      </Card.Header>
      <Card.Content>
        {loading ? (
          <Skeleton className="h-[140px] w-full" />
        ) : total === 0 ? (
          <div role="status" aria-live="polite" className="mono text-xs text-text-muted mt-3 bg-bg-app border border-dashed border-border-default rounded p-3 text-center">No findings yet</div>
        ) : (
          <div className="h-[140px] mt-3">
            <ResponsiveContainer width="100%" height="100%">
              {/* Original geometry restored (axis band + margins as shipped); the
                  only visible additions are the bar-top count labels. Axis ticks
                  stay hidden (removed earlier by request) and the value scale
                  gets ~15% headroom so the tallest bar's label fits. */}
              <BarChart data={bands} margin={{ top: 4, right: 4, bottom: 0, left: -12 }}>
                <XAxis dataKey="label" tick={{ fontSize: 11, fill: "var(--text-muted)" }} axisLine={false} tickLine={false} />
                <YAxis allowDecimals={false} tick={false} domain={[0, (dataMax: number) => Math.ceil((dataMax || 0) * 1.15)]} axisLine={false} tickLine={false} width={28} />
                <RechartsTooltip contentStyle={{ background: "var(--bg-surface)", border: "1px solid var(--border-default)", fontSize: 12 }} />
                <Bar dataKey="count" radius={[4, 4, 0, 0]} cursor="pointer" onClick={(d: any) => { const name = d?.name ?? d?.payload?.name; if (name) router.push(`/findings?severity=${encodeURIComponent(name)}`); }}>
                  <LabelList dataKey="count" position="top" style={{ fontSize: 11, fill: "var(--text-muted)" }} />
                  {bands.map((b) => <Cell key={b.name} fill={b.fill} cursor="pointer" />)}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        )}
      </Card.Content>
    </Card>
  );
}

export function OsMix({ devices, loading }: { devices?: any[]; loading?: boolean }) {
  const router = useRouter();
  // OS buckets mirror devices/page.tsx `osMatches` filter predicate exactly —
  // keep both in sync (see comment there pointing back here):
  //   windows: os includes "win"
  //   linux:   os includes "lin" | "ubuntu" | "debian"
  //   other:   neither win-ish nor lin-ish
  // NOTE: devices/page.tsx "other" is !(lin||win) while its "linux" also matches
  // ubuntu/debian, so a bare "ubuntu" string matches both filters there; for the
  // donut each host is counted once (windows > linux > other priority).
  let win = 0, lin = 0, other = 0;
  for (const d of devices || []) {
    const os = String(d?.os || "").toLowerCase();
    if (os.includes("win")) win++;
    else if (os.includes("lin") || os.includes("ubuntu") || os.includes("debian")) lin++;
    else other++;
  }
  const total = win + lin + other;
  const data = [
    { name: "Windows", value: win, fill: "var(--accent)" },
    { name: "Linux", value: lin, fill: "var(--warning)" },
    { name: "Other", value: other, fill: "var(--text-muted)" },
  ].filter(d => d.value > 0);
  return (
    <Card className="h-full">
      <Card.Header className="flex flex-row items-center justify-between gap-2">
        <Card.Title className="text-sm font-semibold">OS MIX</Card.Title>
        <Card.Description className="mono text-xs">{total} hosts • click a slice</Card.Description>
      </Card.Header>
      <Card.Content>
        {loading ? (
          <Skeleton className="h-[180px] w-full" />
        ) : total === 0 ? (
          <div role="status" aria-live="polite" className="mono text-xs text-text-muted mt-3 bg-bg-app border border-dashed border-border-default rounded p-3 text-center">No hosts enrolled yet</div>
        ) : (
          <div className="h-[180px] mt-3">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                {/* No inline slice labels: at 2+ slices in this box width they collide
                    ("LinuxWindows"). The Legend below names each slice; counts live
                    in the tooltip + the per-slice legend text. */}
                <Pie data={data} cx="50%" cy="50%" innerRadius={50} outerRadius={70} dataKey="value" onClick={(d: any) => { const name = d?.name ?? d?.payload?.name; if (name) router.push(`/devices?os=${encodeURIComponent(name)}`); }} cursor="pointer">
                  {data.map((d) => <Cell key={d.name} fill={d.fill} cursor="pointer" />)}
                </Pie>
                <RechartsTooltip contentStyle={{ background: "var(--bg-surface)", border: "1px solid var(--border-default)", fontSize: 12 }} />
                <Legend formatter={(v: string, entry: any) => `${v}: ${entry?.payload?.value ?? ""}`} />
              </PieChart>
            </ResponsiveContainer>
          </div>
        )}
      </Card.Content>
    </Card>
  );
}

export function ComplianceFooter({ summary }: { summary: any }) {
  if (!summary) {
    return (
      <Card>
        <Card.Content className="flex flex-col gap-2">
          <Skeleton className="h-4 w-1/3" />
          <div className="mono text-xs text-text-muted">
            Loading compliance… (real CIS/SLA from DB)
          </div>
        </Card.Content>
      </Card>
    );
  }
  return (
    <Card>
      <Card.Content className="flex flex-wrap gap-4 mono text-xs p-4">
        <span className="text-text-secondary">Compliance</span>
        <span>CIS <b className="text-[var(--accent)]">{summary.compliance.cisScore}</b></span>
        <span>SLA <b className="text-[var(--accent)]">{summary.compliance.slaCompliance}%</b></span>
        <span className="text-text-muted">• PDF export • evidence bundle • audit chain • {summary.source}</span>
        <span className="ml-auto text-text-muted">vmr on-prem • signed artifacts • hash-chained audit</span>
      </Card.Content>
    </Card>
  );
}
