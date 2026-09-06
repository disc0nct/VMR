"use client";
import { useEffect, useState, useCallback } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { Shell, PageHeader, Content } from "../components/shell";
import { Button, Card, Stat, Badge, EmptyState, Skeleton, Meter, Segments, riskColor } from "../components/ui";
import { RiskBurndown, KevCountdown, RemediationKanban, EvidenceDiff, SeverityMix, OsMix, EolPosture } from "../components/widgets";
import { EnrollWizard } from "../components/enroll-wizard";
import { humanAction, humanStatus, timeAgo } from "../components/format";
import { useAuth, authHeaders } from "../components/auth";

const API = (process.env.NEXT_PUBLIC_API_URL || "http://localhost:3001/api/v1").replace(/\/$/, "");

function pkgOf(f: any): string {
  let e: any = f?.evidenceJson;
  if (typeof e === "string") {
    try { e = JSON.parse(e); } catch { return "—"; }
  }
  if (!e || typeof e !== "object") return "—";
  // Windows OS findings carry os evidence (product/release/build) — the
  // "package" is the OS itself, so show a human OS label instead of "—".
  if (e.os) {
    const prod = String(e.os.product || "");
    const rel = String(e.os.release || "");
    if (prod === "windows-server") return `Windows Server ${rel} (OS)`;
    if (prod === "windows") {
      if (rel === "7" || rel === "8" || rel === "8.1") return `Windows ${rel} (OS)`;
      if (rel && /^\d{4}/.test(rel)) return `Windows 10 ${rel} (OS)`;
      return "Windows (OS)";
    }
    return "Windows (OS)";
  }
  return e.pkg ?? e.software?.name ?? e.package ?? "—";
}

/* ── Widget layout: persisted per user in localStorage. Layout = 2-col grid, each
   widget knows its col span + collapsed state. Adjustable + dynamic. ───────── */
type WidgetKey = "burndown" | "kev" | "kanban" | "evidence" | "findings" | "remediation" | "topvulns" | "hosts" | "deviceStatus" | "severityMix" | "osMix" | "eol";
type WidgetCfg = { order: WidgetKey[]; hidden: WidgetKey[] };
const DEFAULT_LAYOUT: WidgetCfg = {
  order: ["findings", "deviceStatus", "burndown", "kev", "severityMix", "osMix", "eol", "kanban", "remediation", "topvulns", "hosts", "evidence"],
  hidden: [],
};
function loadLayout(): WidgetCfg {
  try {
    const raw = localStorage.getItem("vmr-dash-layout");
    if (raw) return { ...DEFAULT_LAYOUT, ...JSON.parse(raw) };
  } catch {}
  return DEFAULT_LAYOUT;
}

/* ── Compact device status strip (moved to top per feedback) ─────────────────── */
function DeviceStatusStrip({ devices, loading }: { devices: any[]; loading: boolean }) {
  const online = devices.filter((d: any) => d.online);
  const offline = devices.filter((d: any) => !d.online);
  return (
    <Card title="Device status" subtitle={loading ? "…" : `${online.length} online · ${offline.length} offline`} padding="p-3">
      {loading ? (
        <Skeleton className="h-10" />
      ) : devices.length === 0 ? (
        <div className="text-xs text-text-muted mono">No agents enrolled yet — see enrollment below</div>
      ) : (
        <div className="flex flex-wrap gap-2">
          {online.map((d: any) => (
            <Link key={d.id} href={`/devices/${d.id}`} title={`${d.os} ${d.osVersion} · hb ${d.heartbeatAgeSeconds ?? "?"}s ago`}
              className="inline-flex items-center gap-1.5 border border-accent/40 bg-accent/10 rounded-full pl-2 pr-2.5 py-1 hover:border-accent transition-colors">
              <span className="w-1.5 h-1.5 rounded-full bg-accent animate-pulse" />
              <span className="mono text-2xs font-medium text-text-primary">{d.hostname}</span>
            </Link>
          ))}
          {offline.map((d: any) => (
            <Link key={d.id} href={`/devices/${d.id}`} title={`${d.os} ${d.osVersion} · last seen ${d.lastSeen ? new Date(d.lastSeen).toLocaleString() : "?"}`}
              className="inline-flex items-center gap-1.5 border border-[var(--border-default)] bg-[var(--bg-code)] rounded-full pl-2 pr-2.5 py-1 opacity-80 hover:opacity-100 transition-opacity">
              <span className="w-1.5 h-1.5 rounded-full bg-danger" />
              <span className="mono text-2xs text-text-muted">{d.hostname}</span>
            </Link>
          ))}
        </div>
      )}
    </Card>
  );
}

function ErrorState({ message, onRetry }: { message: string; onRetry: () => void }) {
  return (
    <div className="border border-danger/30 bg-danger/10 rounded-lg p-4 text-center space-y-2">
      <div className="mono text-xs text-danger">{message}</div>
      <Button variant="secondary" onClick={onRetry}>Retry</Button>
    </div>
  );
}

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
  const [loadError, setLoadError] = useState("");
  const [remPendingId, setRemPendingId] = useState<string | null>(null);
  const [layout, setLayout] = useState<WidgetCfg>(DEFAULT_LAYOUT);
  const [customize, setCustomize] = useState(false);

  // load persisted layout client-side only (no hydration mismatch)
  useEffect(() => { setLayout(loadLayout()); }, []);

  // gate: middleware already redirects, this is client fallback to avoid flicker/data fetch for anon
  useEffect(() => {
    if (auth.loaded && !auth.user) router.replace("/login?next=%2F");
  }, [auth.loaded, auth.user, router]);

  const loadAll = useCallback(() => {
    if (auth.loaded && !auth.user) return;
    setLoadError("");
    let done = 0;
    const finish = () => { done++; if (done >= 5) setLoading(false); };
    const markFail = () => setLoadError("Failed to load dashboard data. Check the API and retry.");
    const H = authHeaders();
    fetch(`${API}/reports/summary`, { headers: H }).then(r => { if (!r.ok) throw new Error(String(r.status)); return r.json(); }).then(setSummary).catch(markFail).finally(finish);
    fetch(`${API}/reports/trends`, { headers: H }).then(r => { if (!r.ok) throw new Error(String(r.status)); return r.json(); }).then(setTrends).catch(markFail).finally(finish);
    fetch(`${API}/findings`, { headers: H }).then(r => { if (!r.ok) throw new Error(String(r.status)); return r.json(); }).then(d => setFindings(d.findings || [])).catch(markFail).finally(finish);
    fetch(`${API}/remediations`, { headers: H }).then(r => { if (!r.ok) throw new Error(String(r.status)); return r.json(); }).then(d => setTasks(d.tasks || [])).catch(markFail).finally(finish);
    fetch(`${API}/devices`, { headers: H }).then(r => { if (!r.ok) throw new Error(String(r.status)); return r.json(); }).then(d => setDevices(d.devices || [])).catch(markFail).finally(finish);
  }, [auth.loaded, auth.user]);

  useEffect(() => {
    if (!auth.loaded) return;
    if (!auth.user) return;
    loadAll();
    const iv = setInterval(loadAll, 30000);
    return () => clearInterval(iv);
  }, [auth.loaded, auth.user, loadAll]);

  // Fetch evidence diff for first finding once findings loaded
  useEffect(() => {
    if (findings.length && !evidence) {
      const f = findings[0];
      fetch(`${API}/reports/evidence/${f.deviceId}/${f.id}/diff`, { headers: authHeaders() }).then(r => r.json()).then(d => setEvidence(d.evidence || null)).catch(() => { setEvidence(null); });
    }
  }, [findings, evidence]);

  async function handleRemediate(f: any) {
    if (remPendingId) return;
    setRemPendingId(f.id);
    try {
      const t = localStorage.getItem("vmr_token");
      const isKb = f.vulnerability?.fixedVersion?.startsWith("KB");
      const idemKey = (typeof crypto !== "undefined" && "randomUUID" in crypto)
        ? crypto.randomUUID()
        : `${Date.now()}-${Math.random().toString(36).slice(2)}`;
      const res = await fetch(`${API}/remediations`, {
        method: "POST",
        headers: { "Content-Type": "application/json", ...(t ? { Authorization: `Bearer ${t}` } : {}), "Idempotency-Key": idemKey },
        body: JSON.stringify({
          deviceId: f.deviceId, findingId: f.id,
          action: isKb ? "patch_install" : "pkg_update",
          params: { pkg: f.evidenceJson?.software?.name || f.vulnerability?.cveId, targetVersion: f.vulnerability?.fixedVersion || "latest", cve: f.vulnerability?.cveId },
        }),
      });
      const j = await res.json().catch(() => ({}));
      if (!res.ok) setRemMsg(`Failed: ${typeof j.error === "string" ? j.error : JSON.stringify(j.error || res.status).slice(0, 120)}`);
      else { setRemMsg(`Task ${j.task?.id ?? ""} created (${(j.task?.status || "").replace(/_/g, " ")}) — approve it in the Remediations queue`); loadAll(); }
    } catch (e: any) {
      setRemMsg(`Failed: ${String(e?.message || e).slice(0, 120)}`);
    } finally {
      setRemPendingId(null);
    }
    setTimeout(() => setRemMsg(""), 6000);
  }

  // ── layout persistence helpers ────────────────────────────────────────────
  function saveLayout(next: WidgetCfg) { setLayout(next); try { localStorage.setItem("vmr-dash-layout", JSON.stringify(next)); } catch {} }
  function toggleHidden(k: WidgetKey) {
    const hidden = layout.hidden.includes(k) ? layout.hidden.filter(x => x !== k) : [...layout.hidden, k];
    saveLayout({ ...layout, hidden });
  }
  function move(k: WidgetKey, dir: -1 | 1) {
    const order = [...layout.order];
    const i = order.indexOf(k);
    const j = i + dir;
    if (i < 0 || j < 0 || j >= order.length) return;
    [order[i], order[j]] = [order[j], order[i]];
    saveLayout({ ...layout, order });
  }

  const kev = summary?.findings?.kev ?? 0;
  const critical = summary?.findings?.critical ?? 0;
  const total = summary?.findings?.total ?? 0;
  const overdue = summary?.findings?.overdue ?? 0;
  // Empty fleet: hide the device strip (nothing to show) and put enrollment first.
  const fleetEmpty = !loading && devices.length === 0;

  // hostname map for task rows
  const hostById: Record<string, string> = {};
  for (const d of devices) hostById[d.id] = d.hostname;

  /* widget render registry — order/hidden come from layout state */
  const widgets: Record<string, { title: string; span2?: boolean; render: () => React.ReactNode }> = {
    deviceStatus: { title: "Device status", render: () => <DeviceStatusStrip devices={devices} loading={loading} /> },
    burndown: {
      title: "Risk burndown", span2: true,
      render: () => <RiskBurndown trends={trends} burndown={summary?.burndown || trends?.burndown} />,
    },
    findings: {
      title: "Findings", span2: true,
      render: () => {
        const top = [...findings].sort((a: any, b: any) => (Number(b.vulnerability?.kev) - Number(a.vulnerability?.kev)) || (b.riskScore - a.riskScore)).slice(0, 8);
        return (
          <Card title="Findings" subtitle={`${total} total · ${kev} KEV · ${critical} critical`} padding="p-0"
            actions={<Link href="/findings" className="text-xs text-accent hover:underline">View all →</Link>}>
            {loading ? <div className="p-4 space-y-2">{[...Array(5)].map((_, i) => <Skeleton key={i} />)}</div>
            : findings.length === 0 ? (
              loadError ? <div className="p-4"><ErrorState message={loadError} onRetry={() => { setLoading(true); loadAll(); }} /></div> : (
              <EmptyState icon="M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z"
                title="No findings" description="Install an agent on a host. It scans every 6h and findings appear here automatically." />
              )
            ) : (
              <div className="overflow-auto max-h-[420px]">
                <table className="data-table">
                  <thead><tr><th>Severity</th><th>CVE</th><th>Package</th><th>Description</th><th>Risk</th><th>Status</th><th>Hostname</th><th></th></tr></thead>
                  <tbody>
                    {top.map((f: any) => {
                      const sev = f.vulnerability?.kev ? <Badge variant="danger">KEV</Badge> : f.riskScore >= 80 ? <Badge variant="warning">HIGH</Badge> : <Badge variant="neutral">{f.riskScore >= 50 ? "MED" : "LOW"}</Badge>;
                      return (
                        <tr key={f.id}>
                          <td>{sev}</td>
                          <td className="mono font-medium whitespace-nowrap">{f.vulnerability?.cveId ?? "—"}</td>
                          <td className="mono text-2xs text-text-secondary max-w-[160px]">
                            <span className="block truncate" title={pkgOf(f)}>{pkgOf(f)}</span>
                          </td>
                          <td className="text-text-secondary text-2xs max-w-[320px] truncate" title={f.vulnerability?.description || f.description || ""}>
                            {f.description || f.vulnerability?.description?.slice(0, 90) || "—"}
                          </td>
                          <td><span className={`mono text-xs font-bold ${f.riskScore >= 90 ? "text-vermilion" : f.riskScore >= 70 ? "text-amber-600 dark:text-amber-400" : "text-text-muted"}`}>{f.riskScore}</span></td>
                          <td><Badge variant={f.status === "verified" || f.status === "verified_fixed" ? "success" : f.status === "failed" ? "danger" : "neutral"}><span title={f.status}>{humanStatus(f.status || "")}</span></Badge></td>
                          <td><Link href={`/devices/${f.deviceId}`} className="mono text-xs text-accent hover:underline whitespace-nowrap">{f.hostname || f.device?.hostname || hostById[f.deviceId] || (f.deviceId && f.deviceId.slice(-8)) || "—"}</Link></td>
                          <td>{auth.can("approve") && <Button variant="ghost" onClick={() => handleRemediate(f)} loading={remPendingId === f.id} disabled={remPendingId !== null}>Remediate</Button>}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </Card>
        );
      },
    },
    kev: { title: "KEV countdown", render: () => <KevCountdown findings={findings} /> },
    severityMix: { title: "Severity mix", render: () => <SeverityMix findings={findings} /> },
    osMix: { title: "OS mix", render: () => <OsMix devices={devices} /> },
    eol: { title: "OS Lifecycle", render: () => <EolPosture /> },
    kanban: { title: "Remediation kanban", render: () => <RemediationKanban tasks={tasks} /> },
    remediation: {
      title: "Recent remediations",
      render: () => (
        <Card title="Remediation">
          {loading ? <Skeleton /> : tasks.length === 0 ? (
            loadError ? <ErrorState message={loadError} onRetry={() => { setLoading(true); loadAll(); }} /> :
            <EmptyState icon="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z" title="No remediations" description="Create from a finding above." />
          ) : (
            <div className="space-y-1.5">
              {tasks.slice(0, 5).map((t: any) => (
                <div key={t.id} className="flex items-center justify-between gap-2 text-xs py-1.5 border-b border-[var(--border-default)] last:border-0">
                  <div className="min-w-0">
                    <div className="mono text-text-primary truncate" title={t.action}>{humanAction(t.action || "")}</div>
                    <div className="text-2xs text-text-muted" title={t.status}>{hostById[t.deviceId] || (t.deviceId && t.deviceId.slice(-8)) || "—"} · {humanStatus(t.status || "")}{(t.createdAt || t.updatedAt) ? ` · ${timeAgo(t.updatedAt || t.createdAt)}` : ""}</div>
                  </div>
                  <Badge variant={t.status === "verified" ? "success" : t.status === "failed" ? "danger" : t.status === "pending_approval" ? "warning" : "neutral"}>{humanStatus(t.status || "")}</Badge>
                </div>
              ))}
            </div>
          )}
        </Card>
      ),
    },
    topvulns: {
      title: "Top vulnerabilities",
      render: () => (
        <Card title="Top vulnerabilities">
          {loading ? <Skeleton /> : findings.length === 0 ? <div className="text-xs text-text-muted p-2">No data</div> : (
            <div className="space-y-2">
              {findings.slice(0, 5).map((f: any) => {
                const pkg = pkgOf(f);
                const desc = f.description || f.vulnerability?.description?.slice(0, 60) || "—";
                return (
                <div key={f.id} className="text-xs">
                  <div className="flex items-center justify-between">
                    <span className="mono text-text-primary font-medium">{f.vulnerability?.cveId ?? "—"}</span>
                    <span className={`mono font-bold ${f.riskScore >= 80 ? "text-danger" : f.riskScore >= 50 ? "text-amber-600 dark:text-amber-400" : "text-text-muted"}`}>{f.riskScore}</span>
                  </div>
                  <div className="text-2xs text-text-muted truncate">{pkg && pkg !== "—" ? <><span className="mono text-accent">{pkg}</span>{" · "}</> : ""}{desc}</div>
                </div>
                );
              })}
            </div>
          )}
        </Card>
      ),
    },
    hosts: {
      title: "Hosts", span2: true,
      render: () => (
        <Card title="Hosts" subtitle={`${devices.length} managed`} padding="p-0"
          actions={<Link href="/devices" className="text-xs text-accent hover:underline">Manage</Link>}>
          {loading ? <div className="p-4"><Skeleton /></div> : devices.length === 0 ? (
            loadError ? <div className="p-4"><ErrorState message={loadError} onRetry={() => { setLoading(true); loadAll(); }} /></div> :
            <EmptyState icon="M9 3v2m6-2v2M9 19v2m6-2v2M5 9H3m2 6H3m18-6h-2m-2 6h2M7 19h10a2 2 0 002-2V7a2 2 0 00-2-2H7a2 2 0 00-2 2v10a2 2 0 002 2zM9 9h6v6H9z"
              title="No hosts" description="Add your first host using the enrollment wizard below." />
          ) : (
            <div className="overflow-auto">
              <table className="data-table">
                <thead><tr><th>Status</th><th>Hostname</th><th>OS</th><th>Group</th><th>Tier</th><th>Last heartbeat</th></tr></thead>
                <tbody>
                  {devices.slice(0, 10).map((d: any) => (
                    <tr key={d.id}>
                      <td>{d.online ? <Badge variant="success">ONLINE</Badge> : <Badge variant="danger">OFFLINE</Badge>}</td>
                      <td><Link href={`/devices/${d.id}`} className="text-accent hover:underline mono">{d.hostname}</Link></td>
                      <td className="text-text-secondary">{d.os} {d.osVersion}</td>
                      <td><Badge variant="neutral">{d.group}</Badge></td>
                      <td>{d.criticality >= 4 ? <Badge variant="danger">T{d.criticality}</Badge> : <Badge variant="neutral">T{d.criticality}</Badge>}</td>
                      <td className="text-text-muted text-2xs" title={d.lastHeartbeat || d.lastSeen ? timeAgo(d.lastHeartbeat || d.lastSeen) : "—"}>{d.lastHeartbeat ? new Date(d.lastHeartbeat).toLocaleString() : d.lastSeen ? new Date(d.lastSeen).toLocaleString() : "—"}{d.lastHeartbeat || d.lastSeen ? ` (${timeAgo(d.lastHeartbeat || d.lastSeen)})` : ""}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      ),
    },
    evidence: {
      title: "Evidence", span2: true,
      render: () => <EvidenceDiff evidence={evidence} hostname={devices.find((d: any) => d.id === (evidence?.deviceId || evidence?.device))?.hostname} />,
    },
  };

  return (
    <Shell active="/">
      <PageHeader title="Dashboard" subtitle="Security posture overview — what's exposed, what's next, prove it's fixed"
        actions={
          <div className="flex items-center gap-2">
            <Button variant="secondary" onClick={() => setCustomize(c => !c)}>{customize ? "Done" : "Customize"}</Button>
          </div>
        } />
      <Content>
        {loadError && !loading && (
          <ErrorState message={loadError} onRetry={() => { setLoading(true); loadAll(); }} />
        )}
        {/* Empty fleet → enrollment first so no scrolling is needed */}
        {fleetEmpty && (
          <Card title="Get started" subtitle="Install the VMR agent on your first host">
            <EnrollWizard />
          </Card>
        )}

        {/* Stats row */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
          {loading ? (<><Skeleton className="h-[76px]" /><Skeleton className="h-[76px]" /><Skeleton className="h-[76px]" /><Skeleton className="h-[76px]" /></>) : (
            <>
              {(() => {
                const score = Number(summary?.riskScore);
                const hasScore = Number.isFinite(score);
                const rc = hasScore ? riskColor(score) : undefined;
                const sev = { critical: 0, high: 0, medium: 0, low: 0 };
                for (const f of findings || []) {
                  const r = Number((f as any)?.riskScore ?? 0);
                  if (r >= 90) sev.critical++;
                  else if (r >= 70) sev.high++;
                  else if (r >= 40) sev.medium++;
                  else sev.low++;
                }
                const nowTs = Date.now();
                const kevOverdue = (findings || []).filter((f: any) => f?.vulnerability?.kev && f?.slaDue && new Date(f.slaDue).getTime() < nowTs).length;
                const onlineCount = (devices || []).filter((d: any) => d?.online).length;
                const offlineCount = (devices || []).length - onlineCount;
                return (<>
              <Stat label="Risk Score" value={summary?.riskScore ?? "—"} valueColor={rc}
                sub={`source: ${summary?.source || "—"}`}
                meter={hasScore ? <Meter pct={score} color={rc as string} label={`Risk score ${score} of 100`} /> : undefined} />
              <Stat label="Findings" value={total} accent={total > 0 ? "warning" : "accent"} sub={`${critical} critical · ${overdue} overdue`}
                meter={total > 0 ? (
                  <div className="space-y-1">
                    <Segments label={`${sev.critical} critical, ${sev.high} high, ${sev.medium} medium, ${sev.low} low`} parts={[
                      { name: "Critical", value: sev.critical, color: "#DC2626" },
                      { name: "High", value: sev.high, color: "#F59E0B" },
                      { name: "Medium", value: sev.medium, color: "#3B82F6" },
                      { name: "Low", value: sev.low, color: "#94A3B8" },
                    ]} />
                    <div className="flex gap-2 text-2xs font-mono text-text-muted">
                      <span><span className="inline-block w-1.5 h-1.5 rounded-full mr-1" style={{ backgroundColor: "#DC2626" }} />{sev.critical}</span>
                      <span><span className="inline-block w-1.5 h-1.5 rounded-full mr-1" style={{ backgroundColor: "#F59E0B" }} />{sev.high}</span>
                      <span><span className="inline-block w-1.5 h-1.5 rounded-full mr-1" style={{ backgroundColor: "#3B82F6" }} />{sev.medium}</span>
                      <span><span className="inline-block w-1.5 h-1.5 rounded-full mr-1" style={{ backgroundColor: "#94A3B8" }} />{sev.low}</span>
                    </div>
                  </div>
                ) : undefined} />
              <Stat label="KEV Exposure" value={kev} accent={kev > 0 ? "danger" : "accent"}
                sub={kev > 0 ? `${kevOverdue} of ${kev} past SLA` : "clear — no known-exploited CVEs"}
                meter={kev > 0
                  ? <Meter pct={(kevOverdue / kev) * 100} color="#ef4444" trackColor="rgba(245,158,11,.25)" label={`${kevOverdue} of ${kev} KEV findings past SLA`} />
                  : <Meter pct={100} color="#22c55e" label="No KEV exposure" />} />
              <Stat label="Hosts" value={devices.length} accent="default"
                sub={summary?.devices?.coverage != null ? `${summary.devices.coverage}% coverage` : `${onlineCount} online · ${offlineCount} offline`}
                meter={devices.length > 0 ? (
                  <div className="space-y-1">
                    <Segments label={`${onlineCount} online, ${offlineCount} offline`} parts={[
                      { name: "Online", value: onlineCount, color: "#22c55e" },
                      { name: "Offline", value: offlineCount, color: "#ef4444" },
                    ]} />
                    <div className="flex gap-2 text-2xs font-mono text-text-muted">
                      <span><span className="inline-block w-1.5 h-1.5 rounded-full mr-1" style={{ backgroundColor: "#22c55e" }} />{onlineCount} online</span>
                      <span><span className="inline-block w-1.5 h-1.5 rounded-full mr-1" style={{ backgroundColor: "#ef4444" }} />{offlineCount} offline</span>
                    </div>
                  </div>
                ) : undefined} />
                </>);
              })()}
            </>
          )}
        </div>

        {/* Customize bar */}
        {customize && (
          <Card title="Customize dashboard" subtitle="Reorder (◀ ▶), show/hide widgets. Saved per browser.">
            <div className="flex flex-wrap gap-2">
              {layout.order.map((k: any, i: number) => (
                <div key={k} className="inline-flex items-center gap-1 border border-[var(--border-default)] rounded px-2 py-1 mono text-2xs">
                  <span className={layout.hidden.includes(k) ? "text-text-muted line-through" : "text-text-primary"}>{(widgets[k as any]?.title || k) as string}</span>
                  <button className="text-text-muted hover:text-accent px-0.5" onClick={() => move(k, -1)} disabled={i === 0} title="Move earlier">◀</button>
                  <button className="text-text-muted hover:text-accent px-0.5" onClick={() => move(k, 1)} disabled={i === layout.order.length - 1} title="Move later">▶</button>
                  <button className="text-text-muted hover:text-vermilion px-0.5" onClick={() => toggleHidden(k)} title={layout.hidden.includes(k) ? "Show" : "Hide"}>{layout.hidden.includes(k) ? "＋" : "✕"}</button>
                </div>
              ))}
              <Button variant="ghost" onClick={() => saveLayout(DEFAULT_LAYOUT)}>Reset</Button>
            </div>
          </Card>
        )}

        {/* Widget grid — two columns, wide widgets span both.
            Device status and the EOL posture are hidden while the fleet is
            empty (nothing to show). */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 items-stretch">
          {layout.order.filter((k: any) => !layout.hidden.includes(k) && !(k === "deviceStatus" && fleetEmpty) && !(k === "eol" && fleetEmpty)).map((k: any) => {
            const w = widgets[k as any];
            if (!w) return null;
            const cls = (w as any).span2 ? "lg:col-span-2" : "";
            return <div key={k} className={`${cls} h-full [&>div]:h-full`}>{(w as any).render()}</div>;
          })}
        </div>

        {/* Footer */}
        <div className="flex items-center justify-between text-2xs text-text-muted mono pt-2 pb-4">
          <span>VMR on-prem · signed artifacts · hash-chained audit</span>
          <span>{summary?.source && `source: ${summary.source}`}</span>
        </div>
      </Content>
      {remMsg && (
        <div className={`fixed bottom-4 right-4 z-50 max-w-sm px-4 py-2.5 rounded-lg border shadow-xl mono text-xs ${remMsg.startsWith("Failed") ? "bg-vermilion text-white border-vermilion" : "bg-surface border-[var(--border-default)] text-text-primary"}`}>
          {remMsg}
        </div>
      )}
    </Shell>
  );
}
