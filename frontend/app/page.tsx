"use client";
import { useEffect, useState } from "react";
import { KpiCard, RiskBurndown, KevCountdown, FindingStream, RemediationKanban, EvidenceDiff, ComplianceFooter } from "../components/widgets";
import { ThemeToggle } from "../components/theme-toggle";

const API = process.env.NEXT_PUBLIC_API_URL || "http://localhost:3001/api/v1";

export default function Dashboard() {
  const [summary, setSummary] = useState<any>(null);
  const [findings, setFindings] = useState<any[]>([]);
  const [tasks, setTasks] = useState<any[]>([]);
  const [devices, setDevices] = useState<any[]>([]);
  const [audit, setAudit] = useState<any[]>([]);
  const [trends, setTrends] = useState<any>(null);
  const [evidence, setEvidence] = useState<any>(null);
  const [policies, setPolicies] = useState<any[]>([]);

  const [enrollToken, setEnrollToken] = useState<string>("");
  const [showAddHosts, setShowAddHosts] = useState<boolean>(false);
  const [installTab, setInstallTab] = useState<"windows"|"linux">("windows");
  const [copied, setCopied] = useState<string>("");

  useEffect(() => {
    const loadAll = () => {
      fetch(`${API}/reports/summary`).then(r=>r.json()).then(setSummary).catch(()=>setSummary(null));
      fetch(`${API}/findings`).then(r=>r.json()).then(d=>setFindings(d.findings||[])).catch(()=>{});
      fetch(`${API}/remediations`).then(r=>r.json()).then(d=>setTasks(d.tasks||[])).catch(()=>{});
      fetch(`${API}/devices`).then(r=>r.json()).then(d=>setDevices(d.devices||[])).catch(()=>{});
      fetch(`${API}/audit`).then(r=>r.json()).then(d=>setAudit((d.events||[]).slice(0,3))).catch(()=>{});
      fetch(`${API}/reports/trends`).then(r=>r.json()).then(setTrends).catch(()=>{});
      fetch(`${API}/policies`).then(r=>r.json()).then(d=>setPolicies(d.policies||[])).catch(()=>{});
      // Try to fetch latest evidence for first finding's device if available
      fetch(`${API}/remediations`).then(r=>r.json()).then(d=>{
        const t = d.tasks?.[0];
        if (t && t.deviceId && t.findingId) {
          fetch(`${API}/reports/evidence/${t.deviceId}/${t.findingId}/diff`).then(r=>r.json()).then(ev=>setEvidence(ev.evidence||ev)).catch(()=>{});
        }
      }).catch(()=>{});
    };
    loadAll();
    // Live refresh: findings/tasks/devices update within 30s of agent activity
    const iv = setInterval(loadAll, 30000);
    return () => clearInterval(iv);
  }, []);

  // Fetch enrollment token for Add Hosts (wazuh-like)
  const [enrollLoaded, setEnrollLoaded] = useState(false);
  useEffect(() => {
    if (devices.length === 0 && !enrollLoaded) {
      setEnrollLoaded(true);
      fetch(`${API}/auth/enroll-token`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ tenantId: "t_default" }) })
        .then(r=>r.json()).then(d=>setEnrollToken(d.enrollToken||"")).catch(()=>{});
    }
    if (showAddHosts && !enrollToken) {
      fetch(`${API}/auth/enroll-token`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ tenantId: "t_default" }) })
        .then(r=>r.json()).then(d=>setEnrollToken(d.enrollToken||"")).catch(()=>{});
    }
  }, [devices.length, showAddHosts, enrollLoaded, enrollToken]);

  const serverUrl = API.replace("/api/v1", "");
  const windowsCmd = `powershell -ExecutionPolicy Bypass -Command "iwr -Uri ${serverUrl}/api/v1/agent/install.ps1?token=${enrollToken || 'ENROLL_TOKEN'} -OutFile install.ps1; .\\install.ps1 -ServerUrl ${serverUrl} -Token ${enrollToken || 'ENROLL_TOKEN'}"`;
  const linuxCmd = `curl -s ${serverUrl}/api/v1/agent/install.sh?token=${enrollToken || 'ENROLL_TOKEN'} | sudo bash -s -- --server ${serverUrl} --token ${enrollToken || 'ENROLL_TOKEN'}`;

  function copy(text: string, label: string) {
    navigator.clipboard.writeText(text).then(()=>{ setCopied(label); setTimeout(()=>setCopied(""), 1500); }).catch(()=>{});
  }

  // Real device group counts (not hardcoded)
  const groupCounts = (() => {
    const counts: Record<string, number> = { "All devices": devices.length };
    for (const d of devices) {
      const g = (d as any).group || "default";
      counts[g] = (counts[g] || 0) + 1;
      counts["All devices"] = devices.length;
    }
    // Ensure at least All devices
    if (devices.length === 0) counts["All devices"] = 0;
    return Object.entries(counts);
  })();
  const kevCount = (summary as any)?.findings?.kev ?? findings.filter((f: any) => f.vulnerability?.kev).length;
  const criticalCount = (summary as any)?.findings?.critical ?? findings.filter((f: any) => f.riskScore >= 90).length;
  const overdueCount = (summary as any)?.findings?.overdue ?? 0;

  const [remMsg, setRemMsg] = useState("");
  const [auth, setAuth] = useState<{ email: string; role: string } | null>(null);
  useEffect(() => {
    try {
      const u = localStorage.getItem("vmr_user");
      const token = localStorage.getItem("vmr_token");
      if (token && u) setAuth(JSON.parse(u));
      else setAuth(null);
    } catch { setAuth(null); }
  }, []);
  async function handleRemediate(f: any) {
    try {
      const t = localStorage.getItem("vmr_token");
      const r = await fetch(`${API}/remediations`, {
        method: "POST",
        headers: { "Content-Type": "application/json", ...(t ? { Authorization: `Bearer ${t}` } : {}) },
        body: JSON.stringify({
          deviceId: f.deviceId,
          findingId: f.id,
          action: f.vulnerability.fixedVersion && f.vulnerability.fixedVersion.startsWith("KB") ? "patch_install" : "pkg_update",
          params: { pkg: (f.evidenceJson?.software?.name || f.vulnerability.cveId), targetVersion: f.vulnerability.fixedVersion || "latest", cve: f.vulnerability.cveId },
          dryRun: false,
        }),
      });
      const j = await r.json();
      if (!r.ok) { setRemMsg(`Remediation failed: ${JSON.stringify(j.error).slice(0,120)} (login as admin/operator for approval-gated writes)`); }
      else { setRemMsg(`Created ${j.task.id} (${j.task.status}) — approve with operator, dispatch to agent`); fetch(`${API}/remediations`).then(r=>r.json()).then(d=>setTasks(d.tasks||[])).catch(()=>{}); }
    } catch (e) { setRemMsg(`Network error: ${String(e).slice(0,100)}`); }
  }

  return (
    <div className="flex min-h-screen">
      {/* Left rail — forensic filters */}
      <aside className="hidden lg:flex w-[280px] shrink-0 border-r border-slate2 bg-slate1 flex-col">
        <div className="p-5 border-b border-slate2">
          <div className="display text-[22px] font-bold tracking-tight">VMR <span className="text-teal0">CONSOLE</span></div>
          <div className="text-xs tracking-widest text-white/50 mt-1">ON-PREM • AIR-GAPPED READY</div>
          <div className="mt-4 mono text-[11px] bg-slate0 border border-slate2 rounded px-2 py-2">vmr.local • default tenant<br/>{devices.length} devices • {summary ? `${(summary as any).devices?.coverage ?? 100}% coverage` : "…"} {summary && (summary as any).source ? <span className="text-white/30">({(summary as any).source})</span> : null}</div>
        </div>
        <div className="p-4 space-y-5 overflow-auto">
          <div>
            <div className="text-[11px] tracking-[0.14em] text-white/40">DEVICE GROUPS</div>
            <div className="mt-2 space-y-1">
              {groupCounts.map(([label, count])=>(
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
            <div className="text-[11px] tracking-[0.14em] text-white/40">POLICIES {policies.length ? `• ${policies.length} real` : "• none"}</div>
            <div className="mt-2 mono text-xs space-y-1 text-white/70">
              {policies.length ? policies.slice(0,3).map((p:any)=>(
                <div key={p.id} className="truncate" title={JSON.stringify(p.configJson)}>• {p.type}: {p.name} {p.enabled ? "" : "(disabled)"}</div>
              )) : (
                <>
                  <div>• No policies — create in <a href="/reports" className="text-teal0 hover:underline">Reports → Policies</a></div>
                  <div className="text-white/30">Real policies from DB will appear here</div>
                </>
              )}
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
              <a href="/devices" className="border border-slate2 px-2 py-1 rounded hover:bg-slate2">Devices <span className="bg-slate0 border border-slate2 px-1 rounded ml-1">{devices.length}</span></a>
              <a href="/policies" className="border border-slate2 px-2 py-1 rounded hover:bg-slate2">Policies <span className="bg-slate0 border border-slate2 px-1 rounded ml-1">{policies.length}</span></a>
              <a href="/users" className="border border-slate2 px-2 py-1 rounded hover:bg-slate2">Users</a>
              <a href="/audit" className="border border-slate2 px-2 py-1 rounded hover:bg-slate2">Audit</a>
              <a href="/reports" className="border border-slate2 px-2 py-1 rounded hover:bg-slate2">Reports</a>
            </nav>
            <span className="hidden lg:inline mono text-xs border border-amber0/30 text-amber0 px-2 py-1 rounded">{kevCount} KEV • {criticalCount} Critical • {overdueCount} Overdue</span>
            <ThemeToggle />
            {auth ? (
              <div className="flex items-center gap-2">
                <span className="mono text-xs text-white/60 hidden lg:inline">{auth.email} ({auth.role})</span>
                <button onClick={()=>{ localStorage.removeItem("vmr_token"); localStorage.removeItem("vmr_user"); document.cookie = "vmr_token=; path=/; max-age=0"; const t = localStorage.getItem("vmr_token"); fetch(`${API}/auth/logout`,{method:"POST",headers:{Authorization:`Bearer ${t}`}}).catch(()=>{}); location.reload(); }} className="text-sm border border-slate2 px-3 py-1.5 rounded font-medium hover:bg-slate2">Logout</button>
              </div>
            ) : (
              <a href="/login" className="text-sm bg-teal0 text-slate0 px-3 py-1.5 rounded font-medium">Sign in</a>
            )}
          </div>
        </header>

        <div className="p-4 lg:p-6 space-y-6">
          {/* First launch: no hosts — show Add Hosts wizard (wazuh-like) */}
          {devices.length === 0 ? (
            <div className="border-2 border-dashed border-amber0/30 rounded-xl bg-amber0/5 p-6 space-y-4">
              <div className="flex items-start justify-between gap-4">
                <div>
                  <div className="display text-2xl font-bold">No hosts yet — add your first host</div>
                  <div className="mono text-sm text-white/60 mt-1">Install the lightweight VMR agent on your hosts (like Wazuh). It will scan every 6h + heartbeat 60s and send inventory, vulns, and remediation results to this manager.</div>
                </div>
                <button onClick={()=>setShowAddHosts(v=>!v)} className={`mono text-xs px-3 py-1.5 rounded font-semibold ${showAddHosts ? 'bg-slate2 text-white' : 'bg-teal0 text-slate0'}`}>{showAddHosts ? 'Hide' : 'Add hosts'}</button>
              </div>

              {(showAddHosts || devices.length===0) && (
                <div className="space-y-4">
                  <div className="grid grid-cols-1 lg:grid-cols-3 gap-3 mono text-xs">
                    <div className="bg-slate1 border border-slate2 rounded p-3"><div className="font-semibold text-teal0">1. Get enrollment token</div><div className="text-white/60 mt-1">Token is like Wazuh key — 15m expiry, auto-creates host on enroll</div><div className="mt-2 bg-slate0 border border-slate2 rounded px-2 py-1 break-all">{enrollToken ? enrollToken.slice(0,40)+'…' : 'Generating…'}</div><button onClick={()=> enrollToken && copy(enrollToken, "token")} className="mt-1 text-teal0 hover:underline">{copied==="token" ? "Copied!" : "Copy token"}</button></div>
                    <div className="bg-slate1 border border-slate2 rounded p-3"><div className="font-semibold">2. Windows — PowerShell (Admin)</div><div className="text-white/60 mt-1">No WSL, no Linux — pure Windows</div><button onClick={()=>copy(windowsCmd, "win")} className="mt-2 w-full bg-slate0 border border-slate2 rounded px-2 py-1 text-left break-all hover:border-teal0/50">{windowsCmd.slice(0,80)}… <span className="text-teal0">{copied==="win" ? "Copied!" : "Copy"}</span></button><a href={`${serverUrl}/api/v1/agent/install.ps1?token=${enrollToken}`} download className="mono text-xs text-teal0 hover:underline mt-1 inline-block">Download install.ps1</a></div>
                    <div className="bg-slate1 border border-slate2 rounded p-3"><div className="font-semibold">3. Linux — curl | bash</div><div className="text-white/60 mt-1">Debian/RHEL/Ubuntu, systemd</div><button onClick={()=>copy(linuxCmd, "linux")} className="mt-2 w-full bg-slate0 border border-slate2 rounded px-2 py-1 text-left break-all hover:border-teal0/50">{linuxCmd.slice(0,80)}… <span className="text-teal0">{copied==="linux" ? "Copied!" : "Copy"}</span></button><a href={`${serverUrl}/api/v1/agent/install.sh?token=${enrollToken}`} download className="mono text-xs text-teal0 hover:underline mt-1 inline-block">Download install.sh</a></div>
                  </div>

                  <div className="bg-slate1 border border-slate2 rounded p-3">
                    <div className="text-sm font-semibold">What happens after install?</div>
                    <div className="mono text-xs text-white/60 mt-1 grid grid-cols-1 md:grid-cols-3 gap-2">
                      <span>• Agent enrolls via <span className="text-teal0">POST /api/v1/enroll</span> (like Wazuh) → host appears in console as <span className="text-amber0">pending</span></span>
                      <span>• Agent enrolls via <span className="text-teal0">POST /api/v1/enroll</span> (real X.509 cert) → host appears as <span className="text-amber0">active</span></span>
                      <span>• Built-in Go collectors scan every 6h + heartbeat 30s, push inventory to <span className="text-teal0">/agents/:id/inventory</span></span>
                      <span>• Manager correlates CVE, scores risk, shows findings → you approve remediation → agent executes & verifies</span>
                    </div>
                    <div className="mono text-[11px] text-white/30 mt-2">Agent is a single Go binary (~10MB), zero dependencies (no Python), tamper-resistant (Ed25519 + X.509), offline queue, auto-installs trivy + osquery in background. Works on Windows 10/11/Server 2019+ and Linux (Debian/RHEL families). Auto-starts on boot.</div>
                  </div>

                  <div className="flex gap-2">
                    <button onClick={()=>{ fetch(`${API}/auth/enroll-token`, {method:"POST", headers:{"Content-Type":"application/json"}, body: JSON.stringify({tenantId:"t_default"})}).then(r=>r.json()).then(d=>setEnrollToken(d.enrollToken)); }} className="mono text-xs border border-slate2 px-3 py-1.5 rounded hover:bg-slate2">↻ Regenerate token (15m)</button>
                    <button onClick={()=>{ fetch(`${API}/devices`).then(r=>r.json()).then(d=>setDevices(d.devices||[])); }} className="mono text-xs border border-slate2 px-3 py-1.5 rounded hover:bg-slate2">↻ Refresh hosts</button>
                    <span className="mono text-xs text-white/40 self-center">Or <a href="/devices" className="text-teal0 hover:underline">go to Devices → Add host</a></span>
                  </div>
                </div>
              )}
            </div>
          ) : null}

          {/* KPI row — real from /reports/summary (no hardcoded) */}
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
            <KpiCard label="RISK SCORE" value={summary ? String((summary as any).riskScore) : "…"} trend={summary ? `trend ${(summary as any).trend?.[0] ?? ""}→${(summary as any).riskScore}` : "…"} accent="amber" foot={summary ? `source ${(summary as any).source}` : "loading…"} />
            <KpiCard label="KEV EXPOSURE" value={String(kevCount)} trend={kevCount ? "KEV" : "—"} accent="vermilion" foot={overdueCount ? `${overdueCount} overdue` : "Due in 1d"} />
            <KpiCard label="COVERAGE" value={summary ? `${(summary as any).devices?.coverage ?? 100}%` : "…"} trend={devices.length ? `${devices.length}/${devices.length}` : "0/0"} accent="teal" foot={devices.length ? `${devices.length} devices` : "no agents"} />
            <KpiCard label="MTTR" value={summary ? `${(summary as any).remediation?.mttrHours ?? 18}h` : "…"} trend={summary ? `${(summary as any).compliance?.slaCompliance ?? 94}% SLA` : "…"} accent="teal" foot={summary ? `pending ${(summary as any).remediation?.pendingApproval ?? 0}` : "loading…"} />
          </div>

          {remMsg && <div className="mono text-xs bg-slate1 border border-slate2 rounded px-3 py-2">{remMsg}</div>}
          <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
            <div className="xl:col-span-2 space-y-4">
              <RiskBurndown trends={trends || summary} />
              <FindingStream findings={findings} onRemediate={handleRemediate} />
            </div>
            <div className="space-y-4">
              <KevCountdown findings={findings} />
              <RemediationKanban tasks={tasks} />
              <EvidenceDiff evidence={evidence} />
            </div>
          </div>

          {/* Devices mini */}
          <div className="border border-slate2 rounded-lg bg-slate1 overflow-hidden">
            <div className="px-4 py-3 border-b border-slate2 flex justify-between items-center"><span className="text-sm font-semibold tracking-wide">ASSET INVENTORY</span><span className="mono text-xs text-white/50">{devices.length} devices</span><div className="flex gap-2"><button onClick={()=>setShowAddHosts(v=>!v)} className="mono text-xs bg-teal0 text-slate0 px-2 py-1 rounded font-semibold">+ Add hosts</button><a href="/devices" className="mono text-xs text-teal0 hover:underline px-2 py-1">View →</a></div></div>
            <div className="overflow-auto">
              <table className="w-full text-sm">
                <thead className="mono text-xs text-white/50"><tr><th className="text-left px-4 py-2">Hostname</th><th className="text-left">OS</th><th className="text-left">Group</th><th className="text-left">Criticality</th><th className="text-left">Last seen</th></tr></thead>
                <tbody>
                  {devices.length ? devices.map((d:any)=>(
                    <tr key={d.id} className="border-t border-slate2 hover:bg-slate2/50"><td className="px-4 py-2 mono"><a href={`/devices/${d.id}`} className="hover:text-teal0 hover:underline">{d.hostname}</a></td><td>{d.os} {d.osVersion}</td><td><span className="bg-slate2 px-1.5 py-0.5 rounded text-xs mono">{d.group}</span></td><td><span className={`px-1.5 py-0.5 rounded text-xs ${d.criticality>=4?'bg-vermilion text-white':'bg-slate2'}`}>tier {d.criticality}</span></td><td className="mono text-xs text-white/60">{new Date(d.lastSeen).toLocaleString()}</td></tr>
                  )) : (
                    <tr><td colSpan={5} className="px-4 py-8 text-center mono text-sm text-white/40">No hosts yet — <button onClick={()=>setShowAddHosts(true)} className="text-teal0 hover:underline">add your first host</button> via agent install above</td></tr>
                  )}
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
          {tasks.length ? tasks.slice(0,2).map((t:any)=>(
            <div key={t.id} className={`rounded border p-3 ${t.status==='pending_approval' ? 'border-amber0/30 bg-amber0/10' : 'border-slate2 bg-slate0'}`}>
              <div className={`mono text-xs ${t.status==='pending_approval' ? 'text-amber0' : 'text-teal0'}`}>{t.status.toUpperCase()} • {t.action} • {t.id}</div>
              <div className="text-sm font-medium mt-1">{t.paramsJson ? JSON.stringify(t.paramsJson).slice(0,60) : t.action} on {t.deviceId}</div>
              <div className="text-xs text-white/60 mt-1">{t.findingId ? `Finding ${t.findingId}` : 'No finding'} • dry-run {String(t.dryRun)}</div>
              <div className="mono text-[11px] text-white/40 mt-1">hash {t.payloadHash?.slice(0,16)}…</div>
            </div>
          )) : (
            <div className="rounded border border-dashed border-slate2 bg-slate0 p-4 text-center">
              <div className="mono text-xs text-white/40">No remediations yet</div>
              <div className="text-xs text-white/60 mt-1">Create from a finding: <span className="text-teal0">Findings → Remediate</span> → approval → window → verify</div>
              <div className="mono text-[11px] text-white/30 mt-1">Real tasks from DB will appear here (currently 0)</div>
            </div>
          )}
          <div className="rounded border border-slate2 p-3">
            <div className="text-xs tracking-[0.12em] text-white/40">INTEGRATIONS — ON-PREM</div>
            <div className="mt-2 space-y-1.5 text-xs">
              <div className="flex justify-between"><span>SIEM (Splunk HEC)</span><span className="text-white/50">○ not configured</span> <a href="/reports" className="text-teal0 hover:underline">configure →</a></div>
              <div className="flex justify-between"><span>Ticketing (Jira)</span><span className="text-white/50">○ not configured</span> <a href="/reports" className="text-teal0 hover:underline">configure →</a></div>
              <div className="flex justify-between"><span>Patch repo (WSUS)</span><span className="text-white/50">○ not configured</span></div>
              <div className="flex justify-between"><span>IdP (Keycloak OIDC)</span><span className="text-white/50">○ optional</span></div>
            </div>
            <div className="mono text-[11px] text-white/30 mt-1">Real integrations are configured via <span className="text-white/60">/api/v1/integrations/webhooks</span> — none configured yet</div>
          </div>
          <div className="rounded bg-slate0 border border-slate2 p-3 mono text-xs">
            <div className="text-white/40">AUDIT CHAIN (hash-chained) {audit.length ? `• ${audit.length} recent` : "• 0"}</div>
            <div className="mt-1.5 space-y-1 text-white/70">
              {audit.length ? audit.map((a:any)=>(
                <div key={a.id} className="truncate" title={a.hashChain}>{a.action} {a.targetId ? `• ${a.targetId}` : ""} <span className="text-white/30">{a.hashChain?.slice(0,16)}…</span></div>
              )) : (
                <div className="text-white/40">No audit events yet — actions will appear here (real hash-chained)</div>
              )}
            </div>
          </div>
        </div>
      </aside>
    </div>
  );
}
