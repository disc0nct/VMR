"use client";
import { LineChart, Line, ResponsiveContainer, XAxis, YAxis, Tooltip, Area, AreaChart } from "recharts";
import { useRole, DisabledWithReason } from "./rbac";

export function KpiCard({ label, value, trend, accent, foot }: { label: string; value: string; trend: string; accent: string; foot: string }) {
  const accentClass = accent === "vermilion" ? "border-vermilion/50" : accent === "amber" ? "border-amber0/40" : "border-teal0/30";
  const badgeClass = accent === "vermilion" ? "bg-vermilion text-white" : accent === "amber" ? "bg-amber0 text-white" : "bg-teal0 text-white";
  return (
    <div className={`border ${accentClass} rounded-lg bg-surface p-4`}>
      <div className="text-[11px] tracking-[0.14em] text-text-muted">{label}</div>
      <div className="mt-1 flex items-baseline gap-2"><span className="display text-3xl font-bold">{value}</span><span className={`mono text-xs px-1.5 py-0.5 rounded ${badgeClass}`}>{trend}</span></div>
      <div className="mono text-xs text-text-muted mt-1">{foot}</div>
    </div>
  );
}

export function RiskBurndown({ trends }: { trends?: any }) {
  const hasReal = trends && trends.weeks && trends.risk && trends.risk.length;
  const data = hasReal ? trends.weeks.map((w: string, i: number) => ({ w, risk: trends.risk[i] })) : [];
  const source = hasReal ? "real" : "no data yet";
  return (
    <div className="border border-[var(--border-default)] rounded-lg bg-surface p-4">
      <div className="flex justify-between items-center"><span className="text-sm font-semibold">RISK BURNDOWN</span><span className="mono text-xs text-text-muted">0—100 • last 4 weeks • {source}</span></div>
      <div className="h-[140px] mt-3 relative">
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart data={data}><defs><linearGradient id="g" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="#F59E0B" stopOpacity={0.35}/><stop offset="100%" stopColor="#F59E0B" stopOpacity={0}/></linearGradient></defs>
            <XAxis dataKey="w" tick={{ fontSize: 11, fill: "#9ca3af" }} axisLine={false} tickLine={false} />
            <YAxis domain={[0,100]} tick={{ fontSize: 11, fill: "#9ca3af" }} axisLine={false} tickLine={false} width={24} />
            <Tooltip contentStyle={{ background: "var(--bg-surface)", border: "1px solid var(--border-default)", fontSize: 12 }} />
            <Area type="monotone" dataKey="risk" stroke="#F59E0B" fill="url(#g)" strokeWidth={2} dot />
          </AreaChart>
        </ResponsiveContainer>
        {!hasReal && <div className="absolute inset-0 flex items-center justify-center"><span className="mono text-xs bg-bg-app/90 border border-[var(--border-default)] rounded px-2 py-1 text-text-muted">No data — add a host to generate risk history</span></div>}
      </div>
    </div>
  );
}

export function KevCountdown({ findings }: { findings?: any[] }) {
  // Real KEV countdown from earliest KEV SLA
  const kev = (findings || []).filter((f: any) => f.vulnerability?.kev).sort((a: any, b: any) => new Date(a.slaDue).getTime() - new Date(b.slaDue).getTime())[0];
  if (!kev) {
    return (
      <div className="border border-[var(--border-default)] rounded-lg bg-surface p-4">
        <div className="text-sm font-semibold flex items-center gap-2"><span className="w-2 h-2 rounded-full bg-teal0" /> KEV COUNTDOWN</div>
        <div className="mt-2 mono text-lg">No KEV exposure</div>
        <div className="text-xs text-text-secondary mt-1">All KEV findings are remediated or no KEV in DB</div>
      </div>
    );
  }
  const slaDue = new Date(kev.slaDue);
  const now = new Date();
  const diffMs = slaDue.getTime() - now.getTime();
  const diffH = Math.max(0, Math.floor(diffMs / 3600000));
  const diffM = Math.max(0, Math.floor((diffMs % 3600000) / 60000));
  const overdue = diffMs < 0;
  return (
    <div className={`border rounded-lg p-4 ${overdue ? 'border-vermilion/50 bg-vermilion/20' : 'border-vermilion/30 bg-vermilion/10'}`}>
      <div className="text-sm font-semibold flex items-center gap-2"><span className={`w-2 h-2 rounded-full ${overdue ? 'bg-vermilion animate-pulse' : 'bg-vermilion animate-pulse'}`} /> KEV COUNTDOWN {overdue && <span className="mono text-xs bg-vermilion text-white px-1 rounded">OVERDUE</span>}</div>
      <div className="mt-2 mono text-2xl font-bold">{overdue ? '00' : String(diffH).padStart(2,'0')}<span className="text-sm text-text-secondary">h</span> {overdue ? '00' : String(diffM).padStart(2,'0')}<span className="text-sm text-text-secondary">m</span></div>
      <div className="text-xs text-text-secondary mt-1">{kev.vulnerability.cveId} • {kev.vulnerability.description?.slice(0,40)} • {kev.deviceId} • SLA {slaDue.toLocaleDateString()}</div>
      <div className="mt-2 mono text-xs bg-bg-app border border-vermilion/20 rounded px-2 py-1 text-text-secondary">Next window: Sat 02:00 UTC • 4h • approver required {kev.riskScore ? `• risk ${kev.riskScore}` : ''}</div>
    </div>
  );
}

export function FindingStream({ findings, onRemediate }: { findings: any[]; onRemediate?: (f: any) => void }) {
  const { can } = useRole();
  const canRemediate = can("approve");
  if (!findings.length) return <div className="border border-[var(--border-default)] rounded-lg bg-surface p-6 text-sm text-text-muted">No findings yet — install an agent on a host; it scans every 6h and findings appear here automatically.</div>;
  return (
    <div className="border border-[var(--border-default)] rounded-lg bg-surface overflow-hidden">
      <div className="px-4 py-3 border-b border-[var(--border-default)] flex justify-between items-center"><span className="text-sm font-semibold">PRIORITIZED FINDINGS</span><span className="mono text-xs text-text-muted">KEV first • risk desc • SLA asc</span></div>
      <div className="divide-y divide-[var(--border-default)]">
        {findings.map((f:any)=>(
          <div key={f.id} className="px-4 py-3 hover:bg-surface-hover flex gap-3">
            <div className={`mt-1 w-1.5 h-1.5 rounded-full shrink-0 ${f.vulnerability.kev ? "bg-vermilion" : f.riskScore>=80 ? "bg-amber-500" : "bg-[var(--border-strong)]"}`} />
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <span className="mono text-xs font-semibold">{f.vulnerability.cveId}</span>
                {f.vulnerability.kev && <span className="mono text-[11px] bg-vermilion text-white px-1.5 py-0.5 rounded">KEV</span>}
                <span className={`mono text-xs px-1.5 py-0.5 rounded border ${f.riskScore>=90 ? 'bg-vermilion/10 text-vermilion border-vermilion/20' : f.riskScore>=70 ? 'bg-amber-500/10 text-amber-600 border-amber-500/20' : 'bg-[var(--bg-code)] text-text-muted border-[var(--border-default)]'}`}>risk {f.riskScore}</span>
                <span className="mono text-xs border border-[var(--border-default)] bg-[var(--bg-code)] px-1.5 py-0.5 rounded">{f.status}</span>
                {(() => { const overdue = f.slaDue && new Date(f.slaDue) < new Date(); return <span className={`mono text-xs px-1.5 py-0.5 rounded border ${overdue ? 'bg-vermilion text-white border-vermilion' : 'text-text-muted'}`}>SLA {new Date(f.slaDue).toLocaleDateString()} {overdue && 'OVERDUE'}</span>; })()}
              </div>
              <div className="text-sm mt-1">{f.vulnerability.description}</div>
              <div className="mono text-xs text-text-muted mt-1 truncate">{f.deviceId} • {f.evidenceJson ? JSON.stringify(f.evidenceJson).slice(0,80) : ""}</div>
            </div>
            <div className="hidden sm:flex flex-col gap-1 shrink-0">
              {canRemediate ? (
                <button onClick={()=>onRemediate?.(f)} className="mono text-xs bg-accent text-white px-2 py-1 rounded font-semibold hover:bg-[var(--accent-hover)] focus-visible:ring-2 focus-visible:ring-accent">Remediate</button>
              ) : (
                <span title="Requires Operator — you are Viewer/Auditor" className="inline-flex"><button disabled className="mono text-xs bg-[var(--bg-code)] text-text-muted px-2 py-1 rounded cursor-not-allowed">Remediate</button></span>
              )}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

export function RemediationKanban({ tasks }: { tasks: any[] }) {
  const cols: Record<string, any[]> = { pending_approval: [], scheduled: [], success: [], failed: [] };
  for (const t of tasks) { const k = cols[t.status] ? t.status : "pending_approval"; (cols[k]||cols.pending_approval).push(t); }
  return (
    <div className="border border-[var(--border-default)] rounded-lg bg-surface p-4">
      <div className="text-sm font-semibold">REMEDIATION — KANBAN</div>
      <div className="grid grid-cols-2 gap-2 mt-3">
        {Object.entries(cols).map(([k, list])=>(
          <div key={k} className="rounded bg-bg-app border border-[var(--border-default)] p-2">
            <div className="mono text-[11px] tracking-wide text-text-muted">{k.toUpperCase()} • {list.length}</div>
            <div className="mt-1.5 space-y-1.5">
              {(list as any[]).slice(0,2).map((t:any)=>(
                <div key={t.id} className="mono text-xs bg-surface border border-[var(--border-default)] rounded px-2 py-1">{t.action}<div className="text-text-muted truncate">{t.deviceId}</div></div>
              ))}
              {!list.length && <div className="mono text-xs text-text-muted/60">—</div>}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

export function EvidenceDiff({ evidence }: { evidence?: any }) {
  const hasReal = evidence && evidence.preHash && evidence.postHash;
  if (!hasReal) {
    return (
      <div className="border border-[var(--border-default)] rounded-lg bg-surface p-4">
        <div className="text-sm font-semibold">EVIDENCE DIFF — SIGNATURE</div>
        <div className="mono text-xs text-text-muted mt-1">No evidence yet — run a remediation (approve → execute → verify) to generate before/after hash attestation</div>
        <div className="mt-3 mono text-xs text-text-muted bg-bg-app border border-dashed border-[var(--border-default)] rounded p-3 text-center">Real evidence from DB will appear here</div>
      </div>
    );
  }
  return (
    <div className="border border-accent/20 rounded-lg bg-accent/5 p-4">
      <div className="text-sm font-semibold">EVIDENCE DIFF — SIGNATURE <span className="mono text-xs bg-accent text-white px-1 rounded">REAL</span></div>
      <div className="mono text-xs text-text-muted mt-1">Before/after with hash attestation — task {evidence.taskId}</div>
      <div className="mt-3 grid grid-cols-2 gap-2 mono text-xs">
        <div className="rounded bg-bg-app border border-[var(--border-default)] p-2"><div className="text-text-muted">BEFORE</div><div className="mt-1">{JSON.stringify(evidence.preJson || {}).slice(0,30)} <span className="text-vermilion">vuln</span></div><div className="text-text-muted">{evidence.preHash.slice(0,16)+'…'}</div></div>
        <div className="rounded bg-bg-app border border-accent/30 p-2"><div className="text-accent">AFTER</div><div className="mt-1">{JSON.stringify(evidence.postJson || {}).slice(0,30)} <span className="text-accent">fixed</span></div><div className="text-text-muted">{evidence.postHash.slice(0,16)+'… ✓ sig'}</div></div>
      </div>
      <div className="mono text-[11px] text-text-muted mt-2">attestation: {evidence.attestationSig?.slice(0,16) || 'sig'} • {evidence.taskId}</div>
    </div>
  );
}

export function ComplianceFooter({ summary }: { summary: any }) {
  if (!summary) {
    return (
      <div className="border border-[var(--border-default)] rounded-lg bg-surface p-4 mono text-xs text-text-muted">
        Loading compliance… (real CIS/SLA from DB)
      </div>
    );
  }
  return (
    <div className="border border-[var(--border-default)] rounded-lg bg-surface p-4 flex flex-wrap gap-4 mono text-xs">
      <span className="text-text-secondary">Compliance</span>
      <span>CIS <b className="text-accent">{summary.compliance.cisScore}</b></span>
      <span>SLA <b className="text-accent">{summary.compliance.slaCompliance}%</b></span>
      <span className="text-text-muted">• PDF export • evidence bundle • audit chain • {summary.source}</span>
      <span className="ml-auto text-text-muted">vmr on-prem • signed artifacts • hash-chained audit</span>
    </div>
  );
}
