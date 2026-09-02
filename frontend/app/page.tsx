"use client";
import { useEffect, useState, useCallback } from "react";
import { useRouter } from "next/navigation";
import { Shell, PageHeader, Content } from "../components/shell";
import { Button, Card, Stat, Badge, EmptyState, Skeleton, CopyButton } from "../components/ui";
import { RiskBurndown, KevCountdown, RemediationKanban, EvidenceDiff } from "../components/widgets";
import { useAuth } from "../components/auth";

const API = (process.env.NEXT_PUBLIC_API_URL || "http://localhost:3001/api/v1").replace(/\/$/, "");

export default function Dashboard() {
  const auth = useAuth();
  const router = useRouter();
  const [summary, setSummary] = useState<any>(null);
  const [findings, setFindings] = useState<any[]>([]);
  const [tasks, setTasks] = useState<any[]>([]);
  const [devices, setDevices] = useState<any[]>([]);
  const [trends, setTrends] = useState<any>(null);
  const [evidence, setEvidence] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [remMsg, setRemMsg] = useState("");
  const [enrollToken, setEnrollToken] = useState("");
  const [showAddHosts, setShowAddHosts] = useState(false);

  // gate: middleware already redirects, this is client fallback to avoid flicker/data fetch for anon
  useEffect(() => {
    if (auth.loaded && !auth.user) router.replace("/login?next=%2F");
  }, [auth.loaded, auth.user, router]);

  const loadAll = useCallback(() => {
    if (auth.loaded && !auth.user) return;
    let done = 0;
    const finish = () => { done++; if (done >= 6) setLoading(false); };
    fetch(`${API}/reports/summary`).then(r => r.json()).then(setSummary).catch(() => {}).finally(finish);
    fetch(`${API}/reports/trends`).then(r => r.json()).then(setTrends).catch(() => {}).finally(finish);
    fetch(`${API}/findings`).then(r => r.json()).then(d => setFindings(d.findings || [])).catch(() => {}).finally(finish);
    fetch(`${API}/remediations`).then(r => r.json()).then(d => setTasks(d.tasks || [])).catch(() => {}).finally(finish);
    fetch(`${API}/devices`).then(r => r.json()).then(d => setDevices(d.devices || [])).catch(() => {}).finally(finish);
    // evidence diff for first finding (if any) - will be fetched after findings load via effect
    fetch(`${API}/reports/evidence/bundle.zip`).then(() => {}).catch(()=>{}).finally(finish);
  }, [auth.loaded, auth.user]);

  useEffect(() => {
    if (!auth.loaded) return;
    if (!auth.user) return;
    loadAll();
    const iv = setInterval(loadAll, 30000);
    return () => clearInterval(iv);
  }, [auth.loaded, auth.user, loadAll]);

  useEffect(() => {
    if (!loading && devices.length === 0 && !enrollToken) {
      fetch(`${API}/auth/enroll-token`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ tenantId: "t_default" }) })
        .then(r => r.json()).then(d => setEnrollToken(d.enrollToken || "")).catch(() => {});
    }
  }, [loading, devices.length, enrollToken]);

  // Fetch evidence diff for first finding once findings loaded
  useEffect(() => {
    if (findings.length && !evidence) {
      const f = findings[0];
      fetch(`${API}/reports/evidence/${f.deviceId}/${f.id}/diff`).then(r => r.json()).then(d => setEvidence(d.evidence || d)).catch(() => {});
    }
  }, [findings, evidence]);

  async function handleRemediate(f: any) {
    const t = localStorage.getItem("vmr_token");
    const isKb = f.vulnerability.fixedVersion?.startsWith("KB");
    const res = await fetch(`${API}/remediations`, {
      method: "POST",
      headers: { "Content-Type": "application/json", ...(t ? { Authorization: `Bearer ${t}` } : {}) },
      body: JSON.stringify({
        deviceId: f.deviceId, findingId: f.id,
        action: isKb ? "patch_install" : "pkg_update",
        params: { pkg: f.evidenceJson?.software?.name || f.vulnerability.cveId, targetVersion: f.vulnerability.fixedVersion || "latest", cve: f.vulnerability.cveId },
      }),
    });
    const j = await res.json();
    if (!res.ok) setRemMsg(`Failed: ${typeof j.error === "string" ? j.error : JSON.stringify(j.error).slice(0, 80)} — requires Operator role`);
    else { setRemMsg(`Created ${j.task.id} (${j.task.status})`); loadAll(); }
    setTimeout(() => setRemMsg(""), 5000);
  }

  const kev = summary?.findings?.kev ?? 0;
  const critical = summary?.findings?.critical ?? 0;
  const total = summary?.findings?.total ?? 0;
  const overdue = summary?.findings?.overdue ?? 0;
  const serverUrl = API.replace("/api/v1", "");
  const winCmd = `powershell -ExecutionPolicy Bypass -Command "iwr -Uri ${serverUrl}/api/v1/agent/install.ps1?token=${enrollToken} -OutFile install.ps1; .\\install.ps1"`;
  const linuxCmd = `curl -s ${serverUrl}/api/v1/agent/install.sh?token=${enrollToken} | sudo bash`;

  return (
    <Shell active="/">
      <PageHeader title="Dashboard" subtitle="Security posture overview — what's exposed, what's next, prove it's fixed"
        actions={remMsg ? <span className="text-xs text-accent">{remMsg}</span> : undefined} />
      <Content>
        {/* Stats row */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
          {loading ? (<><Skeleton className="h-[76px]" /><Skeleton className="h-[76px]" /><Skeleton className="h-[76px]" /><Skeleton className="h-[76px]" /></>) : (
            <>
              <Stat label="Risk Score" value={summary?.riskScore ?? "—"} accent={summary?.riskScore >= 70 ? "danger" : summary?.riskScore >= 40 ? "warning" : "accent"} sub={`source: ${summary?.source || "—"}`} />
              <Stat label="Findings" value={total} accent={total > 0 ? "warning" : "accent"} sub={`${critical} critical · ${overdue} overdue`} />
              <Stat label="KEV Exposure" value={kev} accent={kev > 0 ? "danger" : "accent"} sub="CISA known exploited" />
              <Stat label="Hosts" value={devices.length} accent="default" sub={summary ? `${summary.devices.coverage}% coverage` : ""} />
            </>
          )}
        </div>

        {/* Risk Burndown + KEV Countdown + Kanban + EvidenceDiff — Task 8 F11 §22 real widgets with var(--bg-surface) tokens */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          <div className="lg:col-span-2">
            <RiskBurndown trends={trends} burndown={summary?.burndown || trends?.burndown} />
          </div>
          <div className="lg:col-span-1">
            <KevCountdown findings={findings} />
          </div>
        </div>
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <RemediationKanban tasks={tasks} />
          <EvidenceDiff evidence={evidence} />
        </div>

        {/* Empty state: no hosts → enrollment wizard */}
        {!loading && devices.length === 0 && (
          <Card title="Get started" subtitle="Install the VMR agent on your first host">
            <div className="space-y-4">
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
                <div className="border border-[var(--border-default)] rounded-md p-3 space-y-2">
                  <div className="text-xs font-semibold text-text-primary">Windows — PowerShell (Admin)</div>
                  <code className="block text-2xs mono bg-[var(--bg-code)] border border-[var(--border-default)] rounded p-2 break-all text-text-secondary">{winCmd.slice(0, 120)}…</code>
                  <CopyButton text={winCmd} label="Copy Windows command" />
                </div>
                <div className="border border-[var(--border-default)] rounded-md p-3 space-y-2">
                  <div className="text-xs font-semibold text-text-primary">Linux — curl</div>
                  <code className="block text-2xs mono bg-[var(--bg-code)] border border-[var(--border-default)] rounded p-2 break-all text-text-secondary">{linuxCmd.slice(0, 120)}…</code>
                  <CopyButton text={linuxCmd} label="Copy Linux command" />
                </div>
              </div>
              <div className="text-2xs text-text-muted">
                The agent is a single Go binary (~10 MB, zero dependencies). It auto-enrolls with an X.509 cert, installs as a service, scans every 6h, and auto-installs trivy + osquery for deep vulnerability detection.
              </div>
              <Button variant="primary" onClick={() => { fetch(`${API}/auth/enroll-token`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ tenantId: "t_default" }) }).then(r => r.json()).then(d => setEnrollToken(d.enrollToken)); }}>
                Generate new enrollment token
              </Button>
            </div>
          </Card>
        )}

        <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
          {/* Findings — condensed Top 5 KEV */}
          <div className="xl:col-span-2">
            {(() => {
              const kevFindings = [...findings].filter((f: any) => f.vulnerability?.kev).sort((a: any, b: any) => b.riskScore - a.riskScore).slice(0, 5);
              return (
                <Card title="Findings" subtitle={`${total} total · ${kev} KEV · ${critical} critical — Top 5 KEV`} padding="p-0"
                  actions={<a href="/findings" className="text-xs text-accent hover:underline">View all → /findings</a>}>
                  {loading ? <div className="p-4 space-y-2">{[...Array(5)].map((_, i) => <Skeleton key={i} />)}</div>
                  : findings.length === 0 ? (
                    <EmptyState icon="M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z"
                      title="No findings" description="Install an agent on a host. It scans every 6h and findings appear here automatically." />
                  ) : kevFindings.length === 0 ? (
                    <div className="p-6 text-center">
                      <div className="text-xs text-text-muted">No KEV findings — showing top risk</div>
                      <div className="overflow-auto max-h-[400px] mt-3">
                        <table className="data-table">
                          <thead><tr><th>Severity</th><th>CVE</th><th>CVSS</th><th>Status</th><th>Host</th><th></th></tr></thead>
                          <tbody>
                            {[...findings].sort((a: any, b: any) => b.riskScore - a.riskScore).slice(0, 5).map((f: any) => (
                              <tr key={f.id}>
                                <td>{f.vulnerability.kev ? <Badge variant="danger">KEV</Badge> : f.riskScore >= 80 ? <Badge variant="warning">HIGH</Badge> : <Badge variant="neutral">{f.riskScore >= 50 ? "MED" : "LOW"}</Badge>}</td>
                                <td className="mono font-medium">{f.vulnerability.cveId}</td>
                                <td className="mono">{f.vulnerability.cvss ?? "—"}</td>
                                <td><Badge variant={f.status === "verified" || f.status === "verified_fixed" ? "success" : f.status === "failed" ? "danger" : "neutral"}>{f.status}</Badge></td>
                                <td className="text-text-secondary">{f.deviceId.slice(-8)}</td>
                                <td>{auth.can("approve") && <Button variant="ghost" onClick={() => handleRemediate(f)}>Remediate</Button>}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                      <a href="/findings" className="inline-block mt-3 text-xs text-accent hover:underline">View all → /findings</a>
                    </div>
                  ) : (
                    <div className="overflow-auto max-h-[400px]">
                      <table className="data-table">
                        <thead><tr><th>Severity</th><th>CVE</th><th>CVSS</th><th>Risk</th><th>Status</th><th>Host</th><th></th></tr></thead>
                        <tbody>
                          {kevFindings.map((f: any) => (
                            <tr key={f.id}>
                              <td><Badge variant="danger">KEV</Badge></td>
                              <td className="mono font-medium">{f.vulnerability.cveId}</td>
                              <td className="mono">{f.vulnerability.cvss ?? "—"}</td>
                              <td><span className={`mono text-xs font-bold ${f.riskScore >= 90 ? 'text-vermilion' : f.riskScore >= 70 ? 'text-amber-600' : 'text-text-muted'}`}>{f.riskScore}</span></td>
                              <td><Badge variant={f.status === "verified" || f.status === "verified_fixed" ? "success" : f.status === "failed" ? "danger" : "neutral"}>{f.status}</Badge></td>
                              <td className="text-text-secondary">{f.deviceId.slice(-8)}</td>
                              <td>{auth.can("approve") && <Button variant="ghost" onClick={() => handleRemediate(f)}>Remediate</Button>}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                      <div className="px-4 py-2 border-t border-[var(--border-default)] text-center">
                        <a href="/findings" className="text-xs text-accent hover:underline">View all → /findings</a>
                      </div>
                    </div>
                  )}
                </Card>
              );
            })()}
          </div>

          {/* Right column: Remediation + Top CVEs */}
          <div className="space-y-4">
            <Card title="Remediation">
              {loading ? <Skeleton /> : tasks.length === 0 ? (
                <EmptyState icon="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z" title="No remediations" description="Create from a finding above." />
              ) : (
                <div className="space-y-1.5">
                  {tasks.slice(0, 5).map((t: any) => (
                    <div key={t.id} className="flex items-center justify-between gap-2 text-xs py-1.5 border-b border-[var(--border-default)] last:border-0">
                      <div className="min-w-0">
                        <div className="mono text-text-primary truncate">{t.action}</div>
                        <div className="text-2xs text-text-muted">{t.deviceId.slice(-8)} · {t.status}</div>
                      </div>
                      <Badge variant={t.status === "verified" ? "success" : t.status === "failed" ? "danger" : t.status === "pending_approval" ? "warning" : "neutral"}>{t.status}</Badge>
                    </div>
                  ))}
                </div>
              )}
            </Card>

            <Card title="Top vulnerabilities">
              {loading ? <Skeleton /> : findings.length === 0 ? <div className="text-xs text-text-muted p-2">No data</div> : (
                <div className="space-y-2">
                  {findings.slice(0, 5).map((f: any) => (
                    <div key={f.id} className="text-xs">
                      <div className="flex items-center justify-between">
                        <span className="mono text-text-primary font-medium">{f.vulnerability.cveId}</span>
                        <span className={`mono font-bold ${f.riskScore >= 80 ? "text-danger" : f.riskScore >= 50 ? "text-amber-600 dark:text-amber-400" : "text-text-muted"}`}>{f.riskScore}</span>
                      </div>
                      <div className="text-2xs text-text-muted truncate">{f.vulnerability.description?.slice(0, 60)}</div>
                    </div>
                  ))}
                </div>
              )}
            </Card>
          </div>
        </div>

        {/* Device status: online / offline */}
        <Card title="Device status" subtitle={`${devices.filter((d: any) => d.online).length} online · ${devices.filter((d: any) => !d.online).length} offline`} padding="p-0"
          actions={<a href="/settings" className="text-xs text-accent hover:underline">Settings</a>}>
          {loading ? <div className="p-4"><Skeleton /></div> : devices.length === 0 ? (
            <EmptyState icon="M9 3v2m6-2v2M9 19v2m6-2v2M5 9H3m2 6H3m18-6h-2m-2 6h2M7 19h10a2 2 0 002-2V7a2 2 0 00-2-2H7a2 2 0 00-2 2v10a2 2 0 002 2zM9 9h6v6H9z"
              title="No devices" description="Add your first host using the enrollment wizard above." />
          ) : (
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3 p-4">
              {devices.map((d: any) => (
                <div key={d.id} className={`border rounded-lg p-3 ${d.online ? "border-accent/30 bg-accent/5" : "border-[var(--border-default)] bg-[var(--bg-code)]"}`}>
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2 min-w-0">
                      <span className={`w-2 h-2 rounded-full shrink-0 ${d.online ? "bg-accent" : "bg-danger"}`} />
                      <a href={`/devices/${d.id}`} className="mono text-xs font-medium text-text-primary hover:text-accent truncate">{d.hostname}</a>
                    </div>
                    <Badge variant={d.online ? "success" : "danger"}>{d.online ? "ONLINE" : "OFFLINE"}</Badge>
                  </div>
                  <div className="mt-1.5 text-2xs text-text-muted">
                    {d.os} {d.osVersion} · {d.group}
                    {d.heartbeatAgeSeconds != null && <span> · hb {d.heartbeatAgeSeconds < 60 ? `${d.heartbeatAgeSeconds}s` : `${Math.floor(d.heartbeatAgeSeconds / 60)}m`} ago</span>}
                  </div>
                  {d.online && <div className="mt-1 flex items-center gap-1"><span className="w-1.5 h-1.5 rounded-full bg-accent animate-pulse" /><span className="text-2xs text-accent">live</span></div>}
                </div>
              ))}
            </div>
          )}
        </Card>

        {/* Hosts table */}
        <Card title="Hosts" subtitle={`${devices.length} managed`} padding="p-0"
          actions={<a href="/devices" className="text-xs text-accent hover:underline">Manage</a>}>
          {loading ? <div className="p-4"><Skeleton /></div> : devices.length === 0 ? (
            <EmptyState icon="M9 3v2m6-2v2M9 19v2m6-2v2M5 9H3m2 6H3m18-6h-2m-2 6h2M7 19h10a2 2 0 002-2V7a2 2 0 00-2-2H7a2 2 0 00-2 2v10a2 2 0 002 2zM9 9h6v6H9z"
              title="No hosts" description="Add your first host using the enrollment wizard above." />
          ) : (
            <div className="overflow-auto">
              <table className="data-table">
                <thead><tr><th>Status</th><th>Hostname</th><th>OS</th><th>Group</th><th>Tier</th><th>Last heartbeat</th></tr></thead>
                <tbody>
                  {devices.slice(0, 10).map((d: any) => (
                    <tr key={d.id}>
                      <td>{d.online ? <Badge variant="success">ONLINE</Badge> : <Badge variant="danger">OFFLINE</Badge>}</td>
                      <td><a href={`/devices/${d.id}`} className="text-accent hover:underline mono">{d.hostname}</a></td>
                      <td className="text-text-secondary">{d.os} {d.osVersion}</td>
                      <td><Badge variant="neutral">{d.group}</Badge></td>
                      <td>{d.criticality >= 4 ? <Badge variant="danger">T{d.criticality}</Badge> : <Badge variant="neutral">T{d.criticality}</Badge>}</td>
                      <td className="text-text-muted text-2xs">{d.lastHeartbeat ? new Date(d.lastHeartbeat).toLocaleString() : new Date(d.lastSeen).toLocaleString()}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>

        {/* Footer */}
        <div className="flex items-center justify-between text-2xs text-text-muted mono pt-2 pb-4">
          <span>VMR on-prem · signed artifacts · hash-chained audit</span>
          <span>{summary?.source && `source: ${summary.source}`}</span>
        </div>
      </Content>
    </Shell>
  );
}
