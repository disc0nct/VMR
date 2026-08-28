"use client";
import { useEffect, useState } from "react";
import { KpiCard, RiskBurndown, KevCountdown, FindingStream, RemediationKanban, EvidenceDiff, ComplianceFooter } from "../components/widgets";

const API = process.env.NEXT_PUBLIC_API_URL || "http://localhost:3001/api/v1";

export default function Dashboard() {
  const [summary, setSummary] = useState<any>(null);
  const [findings, setFindings] = useState<any[]>([]);
  const [tasks, setTasks] = useState<any[]>([]);
  const [devices, setDevices] = useState<any[]>([]);

  useEffect(() => {
    fetch(`${API}/reports/summary`).then(r=>r.json()).then(setSummary).catch(()=>setSummary(null));
    fetch(`${API}/findings`).then(r=>r.json()).then(d=>setFindings(d.findings||[])).catch(()=>{});
    fetch(`${API}/remediations`).then(r=>r.json()).then(d=>setTasks(d.tasks||[])).catch(()=>{});
    fetch(`${API}/devices`).then(r=>r.json()).then(d=>setDevices(d.devices||[])).catch(()=>{});
  }, []);

  return (
    <div className="flex min-h-screen">
      {/* Left rail — forensic filters */}
      <aside className="hidden lg:flex w-[280px] shrink-0 border-r border-slate2 bg-slate1 flex-col">
        <div className="p-5 border-b border-slate2">
          <div className="display text-[22px] font-bold tracking-tight">VMR <span className="text-teal0">CONSOLE</span></div>
          <div className="text-xs tracking-widest text-white/50 mt-1">ON-PREM • AIR-GAPPED READY</div>
          <div className="mt-4 mono text-[11px] bg-slate0 border border-slate2 rounded px-2 py-2">vmr.local • default tenant<br/>3 devices • 100% coverage</div>
        </div>
        <div className="p-4 space-y-5 overflow-auto">
          <div>
            <div className="text-[11px] tracking-[0.14em] text-white/40">DEVICE GROUPS</div>
            <div className="mt-2 space-y-1">
              {[
                ["All devices", 3],
                ["servers", 2],
                ["workstations", 1],
              ].map(([label, count])=>(
                <div key={label as string} className="flex justify-between text-sm px-2 py-1.5 rounded hover:bg-slate2 cursor-pointer"><span>{label}</span><span className="mono text-xs bg-slate2 px-1.5 py-0.5 rounded">{count as number}</span></div>
              ))}
            </div>
          </div>
          <div>
            <div className="text-[11px] tracking-[0.14em] text-white/40">RISK FILTERS</div>
            <div className="mt-2 flex flex-wrap gap-1.5">
              {["KEV", "Risk ≥90", "Overdue SLA", "Critical"].map(t=> <span key={t} className="text-xs border border-slate2 px-2 py-1 rounded-full hover:bg-slate2 cursor-pointer">{t}</span>)}
            </div>
          </div>
          <div>
            <div className="text-[11px] tracking-[0.14em] text-white/40">POLICIES</div>
            <div className="mt-2 mono text-xs space-y-1 text-white/70">
              <div>• Scan: daily (servers)</div>
              <div>• SLA: KEV 24h / Crit 7d</div>
              <div>• Window: Sat 02:00 UTC</div>
            </div>
          </div>
          <div className="pt-4 border-t border-slate2">
            <div className="text-xs text-white/50">Evidence diff viewer — the prove-it moment. Every remediation shows before/after hash attestation.</div>
          </div>
        </div>
      </aside>

      {/* Center — findings + risk */}
      <main className="flex-1 min-w-0 bg-slate0">
        <header className="sticky top-0 z-10 backdrop-blur bg-slate0/80 border-b border-slate2">
          <div className="px-4 lg:px-6 py-3 flex items-center gap-2">
            <div className="display text-xl font-semibold flex-1">Risk & Remediation — <span className="text-white/60">what’s exposed, what’s next, prove it’s fixed</span></div>
            <nav className="hidden md:flex items-center gap-1 mono text-xs">
              <a href="/devices/dev_001" className="border border-slate2 px-2 py-1 rounded hover:bg-slate2">Devices</a>
              <a href="/audit" className="border border-slate2 px-2 py-1 rounded hover:bg-slate2">Audit</a>
              <a href="/reports" className="border border-slate2 px-2 py-1 rounded hover:bg-slate2">Reports</a>
            </nav>
            <span className="hidden lg:inline mono text-xs border border-amber0/30 text-amber0 px-2 py-1 rounded">3 KEV • 2 Critical • 0 Overdue</span>
            <a href="/login" className="text-sm bg-teal0 text-slate0 px-3 py-1.5 rounded font-medium">Sign in</a>
          </div>
        </header>

        <div className="p-4 lg:p-6 space-y-6">
          {/* KPI row */}
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
            <KpiCard label="RISK SCORE" value="68" trend="↑ 2" accent="amber" foot="Burndown 62→68" />
            <KpiCard label="KEV EXPOSURE" value="3" trend="KEV" accent="vermilion" foot="Due in 1d" />
            <KpiCard label="COVERAGE" value="100%" trend="3/3" accent="teal" foot="All agents online" />
            <KpiCard label="MTTR" value="18h" trend="↓ 6h" accent="teal" foot="94% SLA compliance" />
          </div>

          <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
            <div className="xl:col-span-2 space-y-4">
              <RiskBurndown />
              <FindingStream findings={findings} />
            </div>
            <div className="space-y-4">
              <KevCountdown />
              <RemediationKanban tasks={tasks} />
              <EvidenceDiff />
            </div>
          </div>

          {/* Devices mini */}
          <div className="border border-slate2 rounded-lg bg-slate1 overflow-hidden">
            <div className="px-4 py-3 border-b border-slate2 flex justify-between items-center"><span className="text-sm font-semibold tracking-wide">ASSET INVENTORY</span><span className="mono text-xs text-white/50">{devices.length} devices</span><a href="/devices/dev_001" className="mono text-xs text-teal0 hover:underline">View →</a></div>
            <div className="overflow-auto">
              <table className="w-full text-sm">
                <thead className="mono text-xs text-white/50"><tr><th className="text-left px-4 py-2">Hostname</th><th className="text-left">OS</th><th className="text-left">Group</th><th className="text-left">Criticality</th><th className="text-left">Last seen</th></tr></thead>
                <tbody>
                  {devices.map((d:any)=>(
                    <tr key={d.id} className="border-t border-slate2 hover:bg-slate2/50"><td className="px-4 py-2 mono"><a href={`/devices/${d.id}`} className="hover:text-teal0 hover:underline">{d.hostname}</a></td><td>{d.os} {d.osVersion}</td><td><span className="bg-slate2 px-1.5 py-0.5 rounded text-xs mono">{d.group}</span></td><td><span className={`px-1.5 py-0.5 rounded text-xs ${d.criticality>=4?'bg-vermilion text-white':'bg-slate2'}`}>tier {d.criticality}</span></td><td className="mono text-xs text-white/60">{new Date(d.lastSeen).toLocaleString()}</td></tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          <ComplianceFooter summary={summary} />
        </div>
      </main>

      {/* Right drawer — action (desktop) */}
      <aside className="hidden xl:flex w-[360px] shrink-0 border-l border-slate2 bg-slate1 flex-col">
        <div className="p-4 border-b border-slate2">
          <div className="text-sm font-semibold">Remediation — gated & verifiable</div>
          <div className="text-xs text-white/50 mt-1">Approval → maintenance window → dry-run → execute → verify → evidence</div>
        </div>
        <div className="p-4 space-y-3 overflow-auto flex-1">
          <div className="rounded border border-amber0/30 bg-amber0/10 p-3">
            <div className="mono text-xs text-amber0">PENDING APPROVAL • CVE-2024-3094</div>
            <div className="text-sm font-medium mt-1">xz-utils 5.4.1 → 5.4.5 on ubuntu-web01</div>
            <div className="text-xs text-white/60 mt-1">Risk 99 • KEV • SLA 24h • dry-run: simulate apt upgrade</div>
            <div className="mt-2 flex gap-2"><button className="bg-teal0 text-slate0 text-xs px-2.5 py-1.5 rounded font-semibold">Approve</button><button className="border border-slate2 text-xs px-2.5 py-1.5 rounded">Dry-run</button></div>
          </div>
          <div className="rounded border border-slate2 bg-slate0 p-3">
            <div className="mono text-xs text-teal0">SCHEDULED • KB5040442</div>
            <div className="text-sm font-medium mt-1">Windows patch on WKS-012 — Sat 02:00 UTC</div>
            <div className="text-xs text-white/60 mt-1">Pre-hash sha256:a1b2… • rollback snapshot ready</div>
            <div className="mt-2 text-xs mono text-white/40">Window: Prod Sat 02:00 • 4h • auto-verify</div>
          </div>
          <div className="rounded border border-slate2 p-3">
            <div className="text-xs tracking-[0.12em] text-white/40">INTEGRATIONS — ON-PREM</div>
            <div className="mt-2 space-y-1.5 text-xs">
              <div className="flex justify-between"><span>SIEM (Splunk HEC)</span><span className="text-teal0">● connected</span></div>
              <div className="flex justify-between"><span>Ticketing (Jira)</span><span className="text-teal0">● VMR-101</span></div>
              <div className="flex justify-between"><span>Patch repo (WSUS)</span><span className="text-white/50">○ not configured</span></div>
              <div className="flex justify-between"><span>IdP (Keycloak OIDC)</span><span className="text-white/50">○ optional</span></div>
            </div>
          </div>
          <div className="rounded bg-slate0 border border-slate2 p-3 mono text-xs">
            <div className="text-white/40">AUDIT CHAIN (hash-chained)</div>
            <div className="mt-1.5 space-y-1 text-white/70">
              <div>a_003 remediation.approved sha256:9f…</div>
              <div>a_002 finding.triaged sha256:7a…</div>
              <div>a_001 device.enrolled sha256:3c…</div>
            </div>
          </div>
        </div>
      </aside>
    </div>
  );
}
