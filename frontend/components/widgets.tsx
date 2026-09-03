"use client";
import { LineChart, Line, ResponsiveContainer, XAxis, YAxis, Tooltip, Area, AreaChart, BarChart, Bar, PieChart, Pie, Cell } from "recharts";
import Link from "next/link";
import { useRole } from "./rbac";

export function KpiCard({ label, value, trend, accent, foot }: { label: string; value: string; trend: string; accent: string; foot: string }) {
  const accentClass = accent === "vermilion" ? "border-[var(--danger)]/50" : accent === "amber" ? "border-[var(--warning)]/40" : "border-[var(--accent)]/30";
  const badgeClass = accent === "vermilion" ? "bg-[var(--danger)] text-white" : accent === "amber" ? "bg-[var(--warning)] text-white" : "bg-[var(--accent)] text-white";
  return (
    <div className={`border ${accentClass} rounded-lg bg-[var(--bg-surface)] p-4`}>
      <div className="text-[11px] tracking-[0.14em] text-text-muted">{label}</div>
      <div className="mt-1 flex items-baseline gap-2"><span className="display text-3xl font-bold">{value}</span><span className={`mono text-xs px-1.5 py-0.5 rounded ${badgeClass}`}>{trend}</span></div>
      <div className="mono text-xs text-text-muted mt-1">{foot}</div>
    </div>
  );
}

export function RiskBurndown({ trends, burndown }: { trends?: any; burndown?: any[] }) {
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
  return (
    <div className="border border-[var(--border-default)] rounded-lg bg-[var(--bg-surface)] p-4">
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
        {!hasReal && <div className="absolute inset-0 flex items-center justify-center"><span className="mono text-xs bg-[var(--bg-app)]/90 border border-[var(--border-default)] rounded px-2 py-1 text-text-muted">No data — add a host to generate risk history</span></div>}
      </div>
    </div>
  );
}

export function KevCountdown({ findings }: { findings?: any[] }) {
  // Real KEV countdown from earliest KEV SLA
  const kev = (findings || []).filter((f: any) => f.vulnerability?.kev).sort((a: any, b: any) => new Date(a.slaDue).getTime() - new Date(b.slaDue).getTime())[0];
  if (!kev) {
    return (
      <div className="border border-[var(--border-default)] rounded-lg bg-[var(--bg-surface)] p-4">
        <div className="text-sm font-semibold flex items-center gap-2"><span className="w-2 h-2 rounded-full bg-[var(--accent)]" /> KEV COUNTDOWN</div>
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
    <div className={`border rounded-lg p-4 ${overdue ? 'border-[var(--danger)]/50 bg-[var(--danger)]/20' : 'border-[var(--danger)]/30 bg-[var(--danger)]/10'}`}>
      <div className="text-sm font-semibold flex items-center gap-2"><span className={`w-2 h-2 rounded-full ${overdue ? 'bg-[var(--danger)] animate-pulse' : 'bg-[var(--danger)] animate-pulse'}`} /> KEV COUNTDOWN {overdue && <span className="mono text-xs bg-[var(--danger)] text-white px-1 rounded">OVERDUE</span>}</div>
      <div className="mt-2 mono text-2xl font-bold">{overdue ? '00' : String(diffH).padStart(2,'0')}<span className="text-sm text-text-secondary">h</span> {overdue ? '00' : String(diffM).padStart(2,'0')}<span className="text-sm text-text-secondary">m</span></div>
      <div className="text-xs text-text-secondary mt-1">{kev.vulnerability.cveId} • {kev.vulnerability.description?.slice(0,40)} • {kev.deviceId} • SLA {slaDue.toLocaleDateString()}</div>
      <div className="mt-2 mono text-xs bg-[var(--bg-app)] border border-[var(--danger)]/20 rounded px-2 py-1 text-text-secondary">Next window: Sat 02:00 UTC • 4h • approver required {kev.riskScore ? `• risk ${kev.riskScore}` : ''}</div>
    </div>
  );
}

export function FindingStream({ findings, onRemediate }: { findings: any[]; onRemediate?: (f: any) => void }) {
  const { can } = useRole();
  const canRemediate = can("approve");
  if (!findings.length) return <div className="border border-[var(--border-default)] rounded-lg bg-[var(--bg-surface)] p-6 text-sm text-text-muted">No findings yet — install an agent on a host; it scans every 6h and findings appear here automatically.</div>;
  return (
    <div className="border border-[var(--border-default)] rounded-lg bg-[var(--bg-surface)] overflow-hidden">
      <div className="px-4 py-3 border-b border-[var(--border-default)] flex justify-between items-center"><span className="text-sm font-semibold">PRIORITIZED FINDINGS</span><span className="mono text-xs text-text-muted">KEV first • risk desc • SLA asc</span></div>
      <div className="divide-y divide-[var(--border-default)]">
        {findings.map((f:any)=>(
          <div key={f.id} className="px-4 py-3 hover:bg-[var(--bg-surface-hover)] flex gap-3">
            <div className={`mt-1 w-1.5 h-1.5 rounded-full shrink-0 ${f.vulnerability.kev ? "bg-[var(--danger)]" : f.riskScore>=80 ? "bg-amber-500" : "bg-[var(--border-strong)]"}`} />
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <span className="mono text-xs font-semibold">{f.vulnerability.cveId}</span>
                {f.vulnerability.kev && <span className="mono text-[11px] bg-[var(--danger)] text-white px-1.5 py-0.5 rounded">KEV</span>}
                <span className={`mono text-xs px-1.5 py-0.5 rounded border ${f.riskScore>=90 ? 'bg-[var(--danger)]/10 text-[var(--danger)] border-[var(--danger)]/20' : f.riskScore>=70 ? 'bg-amber-500/10 text-amber-600 border-amber-500/20' : 'bg-[var(--bg-code)] text-text-muted border-[var(--border-default)]'}`}>risk {f.riskScore}</span>
                <span className="mono text-xs border border-[var(--border-default)] bg-[var(--bg-code)] px-1.5 py-0.5 rounded">{f.status}</span>
                {(() => { const overdue = f.slaDue && new Date(f.slaDue) < new Date(); return <span className={`mono text-xs px-1.5 py-0.5 rounded border ${overdue ? 'bg-[var(--danger)] text-white border-[var(--danger)]' : 'text-text-muted'}`}>SLA {new Date(f.slaDue).toLocaleDateString()} {overdue && 'OVERDUE'}</span>; })()}
              </div>
              <div className="text-sm mt-1">{f.vulnerability.description}</div>
              <div className="mono text-xs text-text-muted mt-1 truncate">{f.deviceId} • {f.evidenceJson ? JSON.stringify(f.evidenceJson).slice(0,80) : ""}</div>
            </div>
            <div className="hidden sm:flex flex-col gap-1 shrink-0">
              {canRemediate ? (
                <button onClick={()=>onRemediate?.(f)} className="mono text-xs bg-[var(--accent)] text-white px-2 py-1 rounded font-semibold hover:bg-[var(--accent-hover)] focus-visible:ring-2 focus-visible:ring-accent">Remediate</button>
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
    <div className="border border-[var(--border-default)] rounded-lg bg-[var(--bg-surface)] p-4">
      <div className="flex items-center justify-between"><div className="text-sm font-semibold">REMEDIATION — KANBAN</div><Link href="/remediations" className="text-2xs text-accent hover:underline">Open queue →</Link></div>
      <div className="grid grid-cols-2 gap-2 mt-3">
        {Object.entries(cols).map(([k, list])=>(
          <div key={k} className="rounded bg-[var(--bg-app)] border border-[var(--border-default)] p-2">
            <div className="mono text-[11px] tracking-wide text-text-muted">{k.toUpperCase()} • {list.length}</div>
            <div className="mt-1.5 space-y-1.5">
              {(list as any[]).slice(0,2).map((t:any)=>(
                <div key={t.id} className="mono text-xs bg-[var(--bg-surface)] border border-[var(--border-default)] rounded px-2 py-1">{t.action}<div className="text-text-muted truncate">{t.deviceId}</div></div>
              ))}
              {!list.length && <div className="mono text-xs text-text-muted/60">—</div>}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

export function EvidenceDiff({ evidence, preHash, postHash, preJson, postJson, attestationSig, hashValid }: { evidence?: any; preHash?: string; postHash?: string; preJson?: any; postJson?: any; attestationSig?: string; hashValid?: boolean }) {
  // Allow both widget-style {evidence} and device-page style {preHash,postHash,...} plus evidence with preHash/postHash
  const ev = evidence || {};
  const pHash = preHash || ev.preHash || ev.prePath;
  const qHash = postHash || ev.postHash || ev.postPath;
  const pJson = preJson || ev.preJson;
  const qJson = postJson || ev.postJson;
  const sig = attestationSig || ev.attestationSig || ev.attestation;
  const valid = hashValid ?? ev.verified ?? ev.hashValid;
  const hasReal = !!(pHash && qHash) || !!(pJson && qJson);
  if (!hasReal) {
    return (
      <div className="border border-[var(--border-default)] rounded-lg bg-[var(--bg-surface)] p-4">
        <div className="text-sm font-semibold">EVIDENCE DIFF — SIGNATURE</div>
        <div className="mono text-xs text-text-muted mt-1">No evidence yet — run a remediation (approve → execute → verify) to generate before/after hash attestation</div>
        <div className="mt-3 mono text-xs text-text-muted bg-[var(--bg-app)] border border-dashed border-[var(--border-default)] rounded p-3 text-center">Real evidence from DB will appear here</div>
      </div>
    );
  }
  const pre = pHash || (pJson ? JSON.stringify(pJson).slice(0,30) : '—');
  const post = qHash || (qJson ? JSON.stringify(qJson).slice(0,30) : '—');
  return (
    <div className="border border-[var(--accent)]/20 rounded-lg bg-[var(--accent)]/5 p-4">
      <div className="text-sm font-semibold">EVIDENCE DIFF — SIGNATURE <span className="mono text-xs bg-[var(--accent)] text-white px-1 rounded">REAL</span> {valid !== undefined && <span className={`mono text-xs px-1 rounded ${valid ? 'bg-[var(--accent)] text-white' : 'bg-[var(--danger)] text-white'}`}>{valid ? 'VALID' : 'INVALID'}</span>}</div>
      <div className="mono text-xs text-text-muted mt-1">Before/after with hash attestation — task {ev.taskId || '—'}</div>
      <div className="mt-3 grid grid-cols-2 gap-2 mono text-xs">
        <div className="rounded bg-[var(--bg-app)] border border-[var(--border-default)] p-2"><div className="text-text-muted">BEFORE</div><div className="mt-1 break-all">{pJson ? JSON.stringify(pJson).slice(0,60) : pre} <span className="text-[var(--danger)]">vuln</span></div><div className="text-text-muted">{pHash ? String(pHash).slice(0,16)+'…' : ''}</div>{pJson && <pre className="mt-1 text-2xs bg-[var(--bg-code)] border border-[var(--border-default)] rounded p-1 overflow-auto max-h-[60px]">{JSON.stringify(pJson, null, 2).slice(0,200)}</pre>}</div>
        <div className="rounded bg-[var(--bg-app)] border border-[var(--accent)]/30 p-2"><div className="text-[var(--accent)]">AFTER</div><div className="mt-1 break-all">{qJson ? JSON.stringify(qJson).slice(0,60) : post} <span className="text-[var(--accent)]">fixed</span></div><div className="text-text-muted">{qHash ? String(qHash).slice(0,16)+'… ✓ sig' : ''}</div>{qJson && <pre className="mt-1 text-2xs bg-[var(--bg-code)] border border-[var(--border-default)] rounded p-1 overflow-auto max-h-[60px]">{JSON.stringify(qJson, null, 2).slice(0,200)}</pre>}</div>
      </div>
      <div className="mono text-[11px] text-text-muted mt-2">attestation: {sig ? String(sig).slice(0,32)+'…' : '—'} {ev.taskId ? `• ${ev.taskId}` : ''} {valid !== undefined ? `• verified: ${String(valid)}` : ''}</div>
    </div>
  );
}

export function SeverityMix({ findings }: { findings?: any[] }) {
  const bands = [
    { name: "Critical", count: 0, fill: "#DC2626" },
    { name: "High", count: 0, fill: "#F59E0B" },
    { name: "Medium", count: 0, fill: "#3B82F6" },
    { name: "Low", count: 0, fill: "#94A3B8" },
  ];
  for (const f of findings || []) {
    const r = Number(f?.riskScore ?? 0);
    if (r >= 90) bands[0].count++;
    else if (r >= 70) bands[1].count++;
    else if (r >= 40) bands[2].count++;
    else bands[3].count++;
  }
  const total = bands.reduce((n, b) => n + b.count, 0);
  return (
    <div className="border border-[var(--border-default)] rounded-lg bg-[var(--bg-surface)] p-4 h-full">
      <div className="flex justify-between items-center"><span className="text-sm font-semibold">SEVERITY MIX</span><span className="mono text-xs text-text-muted">{total} findings</span></div>
      {total === 0 ? (
        <div className="mono text-xs text-text-muted mt-3 bg-[var(--bg-app)] border border-dashed border-[var(--border-default)] rounded p-3 text-center">No findings yet</div>
      ) : (
        <div className="h-[140px] mt-3">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={bands} margin={{ top: 4, right: 4, bottom: 0, left: -12 }}>
              <XAxis dataKey="name" tick={{ fontSize: 11, fill: "#9ca3af" }} axisLine={false} tickLine={false} />
              <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: "#9ca3af" }} axisLine={false} tickLine={false} width={28} />
              <Tooltip contentStyle={{ background: "var(--bg-surface)", border: "1px solid var(--border-default)", fontSize: 12 }} />
              <Bar dataKey="count" radius={[4, 4, 0, 0]}>
                {bands.map((b) => <Cell key={b.name} fill={b.fill} />)}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>
      )}
    </div>
  );
}

export function OsMix({ devices }: { devices?: any[] }) {
  let win = 0, lin = 0, other = 0;
  for (const d of devices || []) {
    const os = String(d?.os || "").toLowerCase();
    if (os.includes("win")) win++;
    else if (os.includes("lin") || os.includes("ubuntu") || os.includes("debian") || os.includes("centos") || os.includes("rhel") || os.includes("fedora") || os.includes("alpine") || os.includes("suse")) lin++;
    else other++;
  }
  const total = win + lin + other;
  const data = [
    { name: "Windows", value: win, fill: "#3B82F6" },
    { name: "Linux", value: lin, fill: "#F59E0B" },
    { name: "Other", value: other, fill: "#94A3B8" },
  ].filter(d => d.value > 0);
  return (
    <div className="border border-[var(--border-default)] rounded-lg bg-[var(--bg-surface)] p-4 h-full">
      <div className="flex justify-between items-center"><span className="text-sm font-semibold">OS MIX</span><span className="mono text-xs text-text-muted">{total} hosts</span></div>
      {total === 0 ? (
        <div className="mono text-xs text-text-muted mt-3 bg-[var(--bg-app)] border border-dashed border-[var(--border-default)] rounded p-3 text-center">No hosts enrolled yet</div>
      ) : (
        <div className="h-[140px] mt-3">
          <ResponsiveContainer width="100%" height="100%">
            <PieChart>
              <Pie data={data} cx="50%" cy="50%" innerRadius={38} outerRadius={58} dataKey="value" label={({ name, value }: any) => `${name} ${value}`}>
                {data.map((d) => <Cell key={d.name} fill={d.fill} />)}
              </Pie>
              <Tooltip contentStyle={{ background: "var(--bg-surface)", border: "1px solid var(--border-default)", fontSize: 12 }} />
            </PieChart>
          </ResponsiveContainer>
        </div>
      )}
    </div>
  );
}

export function ComplianceFooter({ summary }: { summary: any }) {
  if (!summary) {
    return (
      <div className="border border-[var(--border-default)] rounded-lg bg-[var(--bg-surface)] p-4 mono text-xs text-text-muted">
        Loading compliance… (real CIS/SLA from DB)
      </div>
    );
  }
  return (
    <div className="border border-[var(--border-default)] rounded-lg bg-[var(--bg-surface)] p-4 flex flex-wrap gap-4 mono text-xs">
      <span className="text-text-secondary">Compliance</span>
      <span>CIS <b className="text-[var(--accent)]">{summary.compliance.cisScore}</b></span>
      <span>SLA <b className="text-[var(--accent)]">{summary.compliance.slaCompliance}%</b></span>
      <span className="text-text-muted">• PDF export • evidence bundle • audit chain • {summary.source}</span>
      <span className="ml-auto text-text-muted">vmr on-prem • signed artifacts • hash-chained audit</span>
    </div>
  );
}
