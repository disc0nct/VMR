"use client";
import { LineChart, Line, ResponsiveContainer, XAxis, YAxis, Tooltip, Area, AreaChart } from "recharts";

export function KpiCard({ label, value, trend, accent, foot }: { label: string; value: string; trend: string; accent: string; foot: string }) {
  const accentClass = accent === "vermilion" ? "border-vermilion/50" : accent === "amber" ? "border-amber0/40" : "border-teal0/30";
  const badgeClass = accent === "vermilion" ? "bg-vermilion text-white" : accent === "amber" ? "bg-amber0 text-slate0" : "bg-teal0 text-slate0";
  return (
    <div className={`border ${accentClass} rounded-lg bg-slate1 p-4`}>
      <div className="text-[11px] tracking-[0.14em] text-white/40">{label}</div>
      <div className="mt-1 flex items-baseline gap-2"><span className="display text-3xl font-bold">{value}</span><span className={`mono text-xs px-1.5 py-0.5 rounded ${badgeClass}`}>{trend}</span></div>
      <div className="mono text-xs text-white/40 mt-1">{foot}</div>
    </div>
  );
}

export function RiskBurndown() {
  const data = [{ w: "W1", risk: 72 }, { w: "W2", risk: 68 }, { w: "W3", risk: 65 }, { w: "W4", risk: 68 }];
  return (
    <div className="border border-slate2 rounded-lg bg-slate1 p-4">
      <div className="flex justify-between items-center"><span className="text-sm font-semibold">RISK BURNDOWN</span><span className="mono text-xs text-white/40">0—100 • last 4 weeks</span></div>
      <div className="h-[140px] mt-3">
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart data={data}><defs><linearGradient id="g" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="#F59E0B" stopOpacity={0.35}/><stop offset="100%" stopColor="#F59E0B" stopOpacity={0}/></linearGradient></defs>
            <XAxis dataKey="w" tick={{ fontSize: 11, fill: "#9ca3af" }} axisLine={false} tickLine={false} />
            <YAxis domain={[40,80]} tick={{ fontSize: 11, fill: "#9ca3af" }} axisLine={false} tickLine={false} width={24} />
            <Tooltip contentStyle={{ background: "#0F172A", border: "1px solid #1E293B", fontSize: 12, color: "#E7E5E4" }} />
            <Area type="monotone" dataKey="risk" stroke="#F59E0B" fill="url(#g)" strokeWidth={2} dot />
          </AreaChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
}

export function KevCountdown() {
  return (
    <div className="border border-vermilion/30 rounded-lg bg-vermilion/10 p-4">
      <div className="text-sm font-semibold flex items-center gap-2"><span className="w-2 h-2 rounded-full bg-vermilion animate-pulse" /> KEV COUNTDOWN</div>
      <div className="mt-2 mono text-2xl font-bold">23<span className="text-sm text-white/60">h</span> 14<span className="text-sm text-white/60">m</span></div>
      <div className="text-xs text-white/60 mt-1">CVE-2024-38193 • Win32k EoP • WKS-012 • SLA breaches in 1 day</div>
      <div className="mt-2 mono text-xs bg-slate0 border border-vermilion/20 rounded px-2 py-1 text-white/70">Next window: Sat 02:00 UTC • 4h • approver required</div>
    </div>
  );
}

export function FindingStream({ findings }: { findings: any[] }) {
  if (!findings.length) return <div className="border border-slate2 rounded-lg bg-slate1 p-6 text-sm text-white/50">Loading findings…</div>;
  return (
    <div className="border border-slate2 rounded-lg bg-slate1 overflow-hidden">
      <div className="px-4 py-3 border-b border-slate2 flex justify-between items-center"><span className="text-sm font-semibold">PRIORITIZED FINDINGS</span><span className="mono text-xs text-white/40">KEV first • risk desc • SLA asc</span></div>
      <div className="divide-y divide-slate2">
        {findings.map((f:any)=>(
          <div key={f.id} className="px-4 py-3 hover:bg-slate2/40 flex gap-3">
            <div className={`mt-1 w-1.5 h-1.5 rounded-full shrink-0 ${f.vulnerability.kev ? "bg-vermilion" : f.riskScore>=80 ? "bg-amber0" : "bg-white/30"}`} />
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <span className="mono text-xs font-semibold">{f.vulnerability.cveId}</span>
                {f.vulnerability.kev && <span className="mono text-[11px] bg-vermilion text-white px-1.5 py-0.5 rounded">KEV</span>}
                <span className="mono text-xs bg-slate2 px-1.5 py-0.5 rounded">risk {f.riskScore}</span>
                <span className="mono text-xs border border-slate2 px-1.5 py-0.5 rounded">{f.status}</span>
                <span className="mono text-xs text-white/40">SLA {new Date(f.slaDue).toLocaleDateString()}</span>
              </div>
              <div className="text-sm mt-1">{f.vulnerability.description}</div>
              <div className="mono text-xs text-white/40 mt-1 truncate">{f.deviceId} • {f.evidenceJson ? JSON.stringify(f.evidenceJson).slice(0,80) : ""}</div>
            </div>
            <div className="hidden sm:flex flex-col gap-1 shrink-0">
              <button className="mono text-xs border border-slate2 px-2 py-1 rounded hover:bg-slate2">Triage</button>
              <button className="mono text-xs bg-teal0 text-slate0 px-2 py-1 rounded">Remediate</button>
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
    <div className="border border-slate2 rounded-lg bg-slate1 p-4">
      <div className="text-sm font-semibold">REMEDIATION — KANBAN</div>
      <div className="grid grid-cols-2 gap-2 mt-3">
        {Object.entries(cols).map(([k, list])=>(
          <div key={k} className="rounded bg-slate0 border border-slate2 p-2">
            <div className="mono text-[11px] tracking-wide text-white/50">{k.toUpperCase()} • {list.length}</div>
            <div className="mt-1.5 space-y-1.5">
              {(list as any[]).slice(0,2).map((t:any)=>(
                <div key={t.id} className="mono text-xs bg-slate1 border border-slate2 rounded px-2 py-1">{t.action}<div className="text-white/40 truncate">{t.deviceId}</div></div>
              ))}
              {!list.length && <div className="mono text-xs text-white/20">—</div>}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

export function EvidenceDiff() {
  return (
    <div className="border border-teal0/20 rounded-lg bg-teal0/5 p-4">
      <div className="text-sm font-semibold">EVIDENCE DIFF — SIGNATURE</div>
      <div className="mono text-xs text-white/50 mt-1">The prove-it moment: before/after with hash attestation</div>
      <div className="mt-3 grid grid-cols-2 gap-2 mono text-xs">
        <div className="rounded bg-slate0 border border-slate2 p-2"><div className="text-white/40">BEFORE</div><div className="mt-1">xz 5.4.1 <span className="text-vermilion">vuln</span></div><div className="text-white/30">sha256:a1b2…</div></div>
        <div className="rounded bg-slate0 border border-teal0/30 p-2"><div className="text-teal0">AFTER</div><div className="mt-1">xz 5.4.5 <span className="text-teal0">fixed</span></div><div className="text-white/30">sha256:9f3c… ✓ sig</div></div>
      </div>
      <div className="mono text-[11px] text-white/30 mt-2">attestation: Ed25519 sig valid • chain hash 3c→7a→9f</div>
    </div>
  );
}

export function ComplianceFooter({ summary }: { summary: any }) {
  return (
    <div className="border border-slate2 rounded-lg bg-slate1 p-4 flex flex-wrap gap-4 mono text-xs">
      <span className="text-white/60">Compliance</span>
      <span>CIS <b className="text-teal0">{summary?.compliance?.cisScore ?? 82}</b></span>
      <span>SLA <b className="text-teal0">{summary?.compliance?.slaCompliance ?? 94}%</b></span>
      <span className="text-white/30">• PDF export • evidence bundle • audit chain</span>
      <span className="ml-auto text-white/30">vmr on-prem • signed artifacts • hash-chained audit</span>
    </div>
  );
}
