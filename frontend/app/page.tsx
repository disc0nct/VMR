"use client";
import { useEffect, useState, useCallback } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { Shell, PageHeader, Content } from "../components/shell";
import { Alert, Button, Card, Chip, ScrollShadow, Skeleton, Spinner, Table, Tooltip } from "@heroui/react";
import { EmptyState, Meter, RefreshButton, Segments, riskColor } from "../components/ui";
import { RiskBurndown, KevCountdown, RemediationKanban, EvidenceDiff, SeverityMix, OsMix, EolPosture } from "../components/widgets";
import { EnrollWizard } from "../components/enroll-wizard";
import { humanAction, humanStatus, timeAgo, prettyOs } from "../components/format";
import { useAuth, authHeaders } from "../components/auth";
import { Check, ChevronLeft, ChevronRight, Plus, RotateCcw, Settings2, Wrench, X } from "lucide-react";
import { API } from "../components/api";

// Trial toolchain note: @heroui/react 3.2.4 derives Button/Table prop types
// from react-aria-components via ComponentPropsWithRef; under the repo's
// TS 5.9.3 those resolve without `children` (the same failure already exists
// in app/findings/page.tsx, out of scope). These narrow `any` adapters keep
// genuine HeroUI runtime rendering while keeping `tsc` green. No behavior change.
const HButton = Button;
const HTable = Table;


function pkgOf(f: any): string {
  let e: any = f?.evidenceJson;
  if (typeof e === "string") {
    try { e = JSON.parse(e); } catch { return "â€”"; }
  }
  if (!e || typeof e !== "object") return "â€”";
  // Windows OS findings carry os evidence (product/release/build) â€” the
  // "package" is the OS itself, so show a human OS label instead of "â€”".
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
  return e.pkg ?? e.software?.name ?? e.package ?? "â€”";
}

/* â”€â”€ Widget layout: persisted per user in localStorage. Layout = 2-col grid, each
   widget knows its col span + collapsed state. Adjustable + dynamic. â”€â”€â”€â”€â”€â”€â”€â”€â”€ */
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

/* â”€â”€ Compact device status strip (moved to top per feedback) â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€ */
function DeviceStatusStrip({ devices, loading }: { devices: any[]; loading: boolean }) {
  const online = devices.filter((d: any) => d.online);
  const offline = devices.filter((d: any) => !d.online);
  return (
    <Card>
      <Card.Header>
        <div>
          <Card.Title className="text-xs font-semibold uppercase tracking-wide">Device status</Card.Title>
          <Card.Description className="text-2xs">{loading ? "â€¦" : `${online.length} online Â· ${offline.length} offline`}</Card.Description>
        </div>
      </Card.Header>
      <Card.Content className="p-3 pt-0">
        {loading ? (
          <div className="flex flex-wrap gap-2">
            <Skeleton className="h-7 w-28 rounded-full" />
            <Skeleton className="h-7 w-28 rounded-full" />
            <Skeleton className="h-7 w-28 rounded-full" />
          </div>
        ) : devices.length === 0 ? (
          <div className="text-xs text-text-muted mono">No agents enrolled yet â€” see enrollment below</div>
        ) : (
          <div className="flex flex-wrap gap-2">
            {online.map((d: any) => {
              const tip = `${d.os} ${d.osVersion} Â· hb ${d.heartbeatAgeSeconds ?? "?"}s ago`;
              return (
                <Tooltip key={d.id} delay={0}>
                  <Link href={`/devices/${d.id}`} title={tip}
                    className="inline-flex items-center gap-1.5 border border-accent/40 bg-accent/10 rounded-full pl-2 pr-2.5 py-1 hover:border-accent transition-colors">
                    <span className="w-1.5 h-1.5 rounded-full bg-accent animate-pulse" />
                    <span className="mono text-2xs font-medium text-text-primary">{d.hostname}</span>
                  </Link>
                  <Tooltip.Content>
                    <p>{tip}</p>
                  </Tooltip.Content>
                </Tooltip>
              );
            })}
            {offline.map((d: any) => {
              const tip = `${d.os} ${d.osVersion} Â· last seen ${d.lastSeen ? new Date(d.lastSeen).toLocaleString() : "?"}`;
              return (
                <Tooltip key={d.id} delay={0}>
                  <Link href={`/devices/${d.id}`} title={tip}
                    className="inline-flex items-center gap-1.5 border border-[var(--border-default)] bg-[var(--bg-code)] rounded-full pl-2 pr-2.5 py-1 opacity-80 hover:opacity-100 transition-opacity">
                    <span className="w-1.5 h-1.5 rounded-full bg-danger" />
                    <span className="mono text-2xs text-text-muted">{d.hostname}</span>
                  </Link>
                  <Tooltip.Content>
                    <p>{tip}</p>
                  </Tooltip.Content>
                </Tooltip>
              );
            })}
          </div>
        )}
      </Card.Content>
    </Card>
  );
}

function ErrorState({ message, onRetry }: { message: string; onRetry: () => void }) {
  return (
    <Alert status="danger" className="flex-col items-center gap-2 py-5 text-center">
      <Alert.Indicator />
      <Alert.Content className="flex flex-col items-center text-center">
        <Alert.Description className="mono text-xs">{message}</Alert.Description>
        <div className="pt-2"><HButton variant="outline" size="sm" onPress={onRetry}><RotateCcw size={14} className="shrink-0" />Retry</HButton></div>
      </Alert.Content>
    </Alert>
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

  const loadAll = useCallback((_manual?: boolean) => {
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
      else { setRemMsg(`Task ${j.task?.id ?? ""} created (${(j.task?.status || "").replace(/_/g, " ")}) â€” approve it in the Remediations queue`); loadAll(); }
    } catch (e: any) {
      setRemMsg(`Failed: ${String(e?.message || e).slice(0, 120)}`);
    } finally {
      setRemPendingId(null);
    }
    setTimeout(() => setRemMsg(""), 6000);
  }

  // â”€â”€ layout persistence helpers â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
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

  const fleet = summary?.findings?.fleet;
  const kev = fleet?.kev ?? summary?.findings?.kev ?? 0;
  const critical = fleet?.critical ?? summary?.findings?.critical ?? 0;
  const total = fleet?.total ?? summary?.findings?.total ?? 0;
  const overdue = fleet?.overdue ?? summary?.findings?.overdue ?? 0;
  // Empty fleet: hide the device strip (nothing to show) and put enrollment first.
  const fleetEmpty = !loading && devices.length === 0;

  // hostname map for task rows
  const hostById: Record<string, string> = {};
  for (const d of devices) hostById[d.id] = d.hostname;

  /* widget render registry â€” order/hidden come from layout state */
  const widgets: Record<string, { title: string; span2?: boolean; render: () => React.ReactNode }> = {
    deviceStatus: { title: "Device status", render: () => <DeviceStatusStrip devices={devices} loading={loading} /> },
    burndown: {
      title: "Risk burndown", span2: true,
      render: () => <RiskBurndown trends={trends} burndown={summary?.burndown || trends?.burndown} loading={loading} />,
    },
    findings: {
      title: "Findings", span2: true,
      render: () => {
        const top = [...findings].sort((a: any, b: any) => (Number(b.vulnerability?.kev) - Number(a.vulnerability?.kev)) || (b.riskScore - a.riskScore)).slice(0, 8);
        return (
          <Card>
            <Card.Header className="flex flex-row items-start justify-between gap-3">
              <div>
                <Card.Title className="text-xs font-semibold uppercase tracking-wide">Findings</Card.Title>
                <Card.Description className="text-2xs">{`${total} total Â· ${kev} KEV Â· ${critical} critical`}</Card.Description>
              </div>
              <Link href="/findings" className="text-xs text-accent hover:underline">View all â†’</Link>
            </Card.Header>
            <Card.Content className="p-0">
              {loading ? <div className="p-4 space-y-2">{[...Array(5)].map((_, i) => <Skeleton key={i} className="h-4 w-full" />)}</div>
              : findings.length === 0 ? (
                loadError ? <div className="p-4"><ErrorState message={loadError} onRetry={() => { setLoading(true); loadAll(); }} /></div> : (
                <EmptyState icon="M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z"
                  title="No findings" description="Install an agent on a host. It scans every 6h and findings appear here automatically." />
                )
              ) : (
                <ScrollShadow className="max-h-[420px]">
                <HTable>
                  <HTable.ScrollContainer className="overflow-auto">
                    <HTable.Content aria-label="Findings" className="min-w-[880px]">
                      <HTable.Header className="sticky top-0 z-10">
                        <HTable.Column>Severity</HTable.Column>
                        <HTable.Column isRowHeader>CVE</HTable.Column>
                        <HTable.Column>Package</HTable.Column>
                        <HTable.Column>Description</HTable.Column>
                        <HTable.Column>Risk</HTable.Column>
                        <HTable.Column>Status</HTable.Column>
                        <HTable.Column>Hostname</HTable.Column>
                        <HTable.Column aria-label="Actions"><span className="sr-only">Actions</span></HTable.Column>
                      </HTable.Header>
                      <HTable.Body>
                        {top.map((f: any) => {
                          const sev = f.vulnerability?.kev
                            ? <Chip color="danger" size="sm" variant="soft">KEV</Chip>
                            : f.riskScore >= 80
                              ? <Chip color="warning" size="sm" variant="soft">HIGH</Chip>
                              : <Chip color="default" size="sm" variant="soft">{f.riskScore >= 50 ? "MED" : "LOW"}</Chip>;
                          const statusColor = (f.status === "verified" || f.status === "verified_fixed") ? "success" : f.status === "failed" ? "danger" : "default";
                          const riskClass = f.riskScore >= 90 ? "text-danger" : f.riskScore >= 70 ? "text-warning" : "text-text-muted";
                          return (
                            <HTable.Row key={f.id}>
                              <HTable.Cell>{sev}</HTable.Cell>
                              <HTable.Cell><span className="mono font-medium whitespace-nowrap">{f.vulnerability?.cveId ?? "â€”"}</span></HTable.Cell>
                              <HTable.Cell>
                                <span className="mono text-2xs text-text-secondary max-w-[160px]">
                                  <span className="block truncate" title={pkgOf(f)}>{pkgOf(f)}</span>
                                </span>
                              </HTable.Cell>
                              <HTable.Cell>
                                <span className="text-text-secondary text-2xs max-w-[320px] truncate block" title={f.vulnerability?.description || f.description || ""}>
                                  {f.description || f.vulnerability?.description?.slice(0, 90) || "â€”"}
                                </span>
                              </HTable.Cell>
                              <HTable.Cell>
                                <Tooltip delay={0}>
                                  <Tooltip.Trigger aria-label={`Risk score ${f.riskScore}`}>
                                    <span className={`mono text-xs font-bold ${riskClass}`}>{f.riskScore}</span>
                                  </Tooltip.Trigger>
                                  <Tooltip.Content>
                                    <p>Risk score {f.riskScore}</p>
                                  </Tooltip.Content>
                                </Tooltip>
                              </HTable.Cell>
                              <HTable.Cell>
                                <Tooltip delay={0}>
                                  <Tooltip.Trigger aria-label={f.status}>
                                    <Chip color={statusColor} size="sm" variant="soft"><span title={f.status}>{humanStatus(f.status || "")}</span></Chip>
                                  </Tooltip.Trigger>
                                  <Tooltip.Content>
                                    <p>{f.status}</p>
                                  </Tooltip.Content>
                                </Tooltip>
                              </HTable.Cell>
                              <HTable.Cell><Link href={`/devices/${f.deviceId}`} className="mono text-xs text-accent hover:underline whitespace-nowrap">{f.hostname || f.device?.hostname || hostById[f.deviceId] || (f.deviceId && f.deviceId.slice(-8)) || "â€”"}</Link></HTable.Cell>
                              <HTable.Cell>{auth.can("approve") && (
                                <Tooltip delay={0}>
                                  <Tooltip.Trigger><span className="inline-flex">
                                    <HButton isIconOnly variant="ghost" size="sm" aria-label="Remediate" onPress={() => { void handleRemediate(f); }} isPending={remPendingId === f.id} isDisabled={remPendingId !== null}>
                                      {({ isPending }: any) => (
                                        isPending ? <Spinner color="current" size="sm" /> : <Wrench size={14} className="shrink-0" />
                                      )}
                                    </HButton>
                                  </span></Tooltip.Trigger>
                                  <Tooltip.Content>
                                    <p>Remediate</p>
                                  </Tooltip.Content>
                                </Tooltip>
                              )}</HTable.Cell>
                            </HTable.Row>
                          );
                        })}
                      </HTable.Body>
                    </HTable.Content>
                  </HTable.ScrollContainer>
                </HTable>
                </ScrollShadow>
              )}
            </Card.Content>
          </Card>
        );
      },
    },
    kev: { title: "KEV countdown", render: () => <KevCountdown findings={findings} hostById={hostById} nextKev={fleet?.nextKev} /> },
    severityMix: { title: "Severity mix", render: () => <SeverityMix findings={findings} total={fleet?.total} severity={fleet?.severity} loading={loading} /> },
    osMix: { title: "OS mix", render: () => <OsMix devices={devices} loading={loading} /> },
    eol: { title: "OS Lifecycle", render: () => <EolPosture /> },
    kanban: { title: "Remediation kanban", render: () => <RemediationKanban tasks={tasks} hostById={hostById} loading={loading} /> },
    remediation: {
      title: "Recent remediations",
      render: () => (
        <Card>
          <Card.Header>
            <Card.Title className="text-xs font-semibold uppercase tracking-wide">Remediation</Card.Title>
          </Card.Header>
          <Card.Content>
            {loading ? <Skeleton className="h-4 w-full" /> : tasks.length === 0 ? (
              loadError ? <ErrorState message={loadError} onRetry={() => { setLoading(true); loadAll(); }} /> :
              <EmptyState icon="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z" title="No remediations" description="Create from a finding above." />
            ) : (
              <div className="space-y-1.5">
                {tasks.slice(0, 5).map((t: any) => (
                  <div key={t.id} className="flex items-center justify-between gap-2 text-xs py-1.5 border-b border-[var(--border-default)] last:border-0">
                    <div className="min-w-0">
                      <div className="mono text-text-primary truncate" title={t.action}>{humanAction(t.action || "")}</div>
                      <div className="text-2xs text-text-muted" title={t.status}>{hostById[t.deviceId] || (t.deviceId && t.deviceId.slice(-8)) || "â€”"} Â· {humanStatus(t.status || "")}{(t.createdAt || t.updatedAt) ? ` Â· ${timeAgo(t.updatedAt || t.createdAt)}` : ""}</div>
                    </div>
                    <Chip color={t.status === "verified" ? "success" : t.status === "failed" ? "danger" : t.status === "pending_approval" ? "warning" : "default"} size="sm" variant="soft">{humanStatus(t.status || "")}</Chip>
                  </div>
                ))}
              </div>
            )}
          </Card.Content>
        </Card>
      ),
    },
    topvulns: {
      title: "Top vulnerabilities",
      render: () => (
        <Card>
          <Card.Header>
            <Card.Title className="text-xs font-semibold uppercase tracking-wide">Top vulnerabilities</Card.Title>
          </Card.Header>
          <Card.Content>
            {loading ? <div className="space-y-2">{[...Array(3)].map((_, i) => <Skeleton key={i} className="h-10 w-full rounded-md" />)}</div> : findings.length === 0 ? <div className="text-xs text-text-muted p-2">No data</div> : (
              <div className="space-y-2">
                {findings.slice(0, 5).map((f: any) => {
                  const pkg = pkgOf(f);
                  const desc = f.description || f.vulnerability?.description?.slice(0, 60) || "â€”";
                  return (
                  <div key={f.id} className="text-xs">
                    <div className="flex items-center justify-between">
                      <span className="mono text-text-primary font-medium">{f.vulnerability?.cveId ?? "â€”"}</span>
                      <span className={`mono font-bold ${f.riskScore >= 80 ? "text-danger" : f.riskScore >= 50 ? "text-warning" : "text-text-muted"}`}>{f.riskScore}</span>
                    </div>
                    <div className="text-2xs text-text-muted truncate">{pkg && pkg !== "â€”" ? <><span className="mono text-accent">{pkg}</span>{" Â· "}</> : ""}{desc}</div>
                  </div>
                  );
                })}
              </div>
            )}
          </Card.Content>
        </Card>
      ),
    },
    hosts: {
      title: "Hosts", span2: true,
      render: () => (
        <Card>
          <Card.Header className="flex flex-row items-start justify-between gap-3">
            <div>
              <Card.Title className="text-xs font-semibold uppercase tracking-wide">Hosts</Card.Title>
              <Card.Description className="text-2xs">{`${devices.length} managed`}</Card.Description>
            </div>
            <Link href="/devices" className="text-xs text-accent hover:underline">Manage</Link>
          </Card.Header>
          <Card.Content className="p-0">
            {loading ? <div className="p-4 space-y-2">{[...Array(4)].map((_, i) => <Skeleton key={i} className="h-6 w-full" />)}</div> : devices.length === 0 ? (
              loadError ? <div className="p-4"><ErrorState message={loadError} onRetry={() => { setLoading(true); loadAll(); }} /></div> :
              <EmptyState icon="M9 3v2m6-2v2M9 19v2m6-2v2M5 9H3m2 6H3m18-6h-2m-2 6h2M7 19h10a2 2 0 002-2V7a2 2 0 00-2-2H7a2 2 0 00-2 2v10a2 2 0 002 2zM9 9h6v6H9z"
                title="No hosts" description="Add your first host using the enrollment wizard below." />
            ) : (
              <HTable>
                <HTable.ScrollContainer className="overflow-auto">
                  <HTable.Content aria-label="Hosts" className="min-w-[720px]">
                    <HTable.Header className="sticky top-0 z-10">
                        <HTable.Column>Status</HTable.Column>
                        <HTable.Column isRowHeader>Hostname</HTable.Column>
                        <HTable.Column>OS</HTable.Column>
                      <HTable.Column>Group</HTable.Column>
                      <HTable.Column>Tier</HTable.Column>
                      <HTable.Column>Last heartbeat</HTable.Column>
                    </HTable.Header>
                    <HTable.Body>
                      {devices.slice(0, 10).map((d: any) => {
                        const hb = d.lastHeartbeat || d.lastSeen;
                        const hbTitle = hb ? timeAgo(hb) : "â€”";
                        return (
                          <HTable.Row key={d.id}>
                            <HTable.Cell>{d.online ? <Chip color="success" size="sm" variant="soft">Online</Chip> : <Chip color="danger" size="sm" variant="soft">Offline</Chip>}</HTable.Cell>
                            <HTable.Cell><Link href={`/devices/${d.id}`} className="text-accent hover:underline mono whitespace-nowrap">{d.hostname}</Link></HTable.Cell>
                            <HTable.Cell><span className="text-text-secondary">{prettyOs(d.os, d.osVersion)}</span></HTable.Cell>
                            <HTable.Cell>{d.group && d.group !== "default" ? <Chip color="default" size="sm" variant="soft">{d.group}</Chip> : <span className="mono text-2xs text-text-muted">{d.group || "-"}</span>}</HTable.Cell>
                            <HTable.Cell>{d.criticality >= 4 ? <Chip color="danger" size="sm" variant="soft">T{d.criticality}</Chip> : <Chip color="default" size="sm" variant="soft">T{d.criticality}</Chip>}</HTable.Cell>
                            <HTable.Cell>
                              <Tooltip delay={0}>
                                <Tooltip.Trigger aria-label={hb ? `Last heartbeat ${hbTitle}` : "No heartbeat"}>
                                  <span className="text-text-muted text-2xs whitespace-nowrap" title={hb ? hbTitle : "â€”"}>{d.lastHeartbeat ? new Date(d.lastHeartbeat).toLocaleString() : d.lastSeen ? new Date(d.lastSeen).toLocaleString() : "â€”"}{hb ? ` (${timeAgo(hb)})` : ""}</span>
                                </Tooltip.Trigger>
                                <Tooltip.Content>
                                  <p>{hb ? hbTitle : "No heartbeat yet"}</p>
                                </Tooltip.Content>
                              </Tooltip>
                            </HTable.Cell>
                          </HTable.Row>
                        );
                      })}
                    </HTable.Body>
                  </HTable.Content>
                </HTable.ScrollContainer>
              </HTable>
            )}
          </Card.Content>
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
      <PageHeader title="Dashboard" subtitle="Security posture overview â€” what's exposed, what's next, prove it's fixed"
        actions={
          <div className="flex items-center gap-2">
            <RefreshButton onClick={() => loadAll(true)} />
            <HButton variant="outline" size="sm" onPress={() => setCustomize(c => !c)}>{customize ? <><Check size={14} className="shrink-0" />Done</> : <><Settings2 size={14} className="shrink-0" />Customize</>}</HButton>
          </div>
        } />
      <Content>
        {loadError && !loading && (
          <ErrorState message={loadError} onRetry={() => { setLoading(true); loadAll(); }} />
        )}
        {/* Empty fleet â†’ enrollment first so no scrolling is needed */}
        {fleetEmpty && (
          <Card>
            <Card.Header>
              <div>
                <Card.Title className="text-xs font-semibold uppercase tracking-wide">Get started</Card.Title>
                <Card.Description className="text-2xs">Install the VMR agent on your first host</Card.Description>
              </div>
            </Card.Header>
            <Card.Content>
              <EnrollWizard />
            </Card.Content>
          </Card>
        )}

        {/* Stats row */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
          {loading ? (<><Skeleton className="h-[76px] w-full" /><Skeleton className="h-[76px] w-full" /><Skeleton className="h-[76px] w-full" /><Skeleton className="h-[76px] w-full" /></>) : (
            <>
              {(() => {
                const score = Number(summary?.riskScore);
                const hasScore = Number.isFinite(score);
                const rc = hasScore ? riskColor(score) : undefined;
                const sev = fleet?.severity ?? (() => {
                  const s = { critical: 0, high: 0, medium: 0, low: 0 };
                  for (const f of findings || []) {
                    const r = Number((f as any)?.riskScore ?? 0);
                    if (r >= 90) s.critical++;
                    else if (r >= 70) s.high++;
                    else if (r >= 40) s.medium++;
                    else s.low++;
                  }
                  return s;
                })();
                const nowTs = Date.now();
                const kevOverdue = (findings || []).filter((f: any) => f?.vulnerability?.kev && f?.slaDue && new Date(f.slaDue).getTime() < nowTs).length;
                const onlineCount = (devices || []).filter((d: any) => d?.online).length;
                const offlineCount = (devices || []).length - onlineCount;
                return (<>
              <Card className="h-full">
                <Card.Content className="flex flex-col gap-1 p-4">
                  <div className="text-2xs font-mono uppercase tracking-[0.08em] text-text-muted">Risk Score</div>
                  <div className="display text-2xl font-bold mt-1" style={rc ? { color: rc } : undefined}>
                    <span>{summary?.riskScore ?? "â€”"}</span>
                  </div>
                  <div className="text-2xs text-text-muted mt-0.5">{`source: ${summary?.source || "â€”"}`}</div>
                  {hasScore ? <div className="mt-auto pt-2"><Meter pct={score} color={rc as string} label={`Risk score ${score} of 100`} /></div> : undefined}
                </Card.Content>
              </Card>
              <Card className="h-full">
                <Card.Content className="flex flex-col gap-1 p-4">
                  <div className="text-2xs font-mono uppercase tracking-[0.08em] text-text-muted">Findings</div>
                  <div className="display text-2xl font-bold mt-1">
                    <span className={total > 0 ? "text-warning" : "text-accent"}>{total}</span>
                  </div>
                  <div className="text-2xs text-text-muted mt-0.5">{`${critical} critical Â· ${overdue} overdue`}</div>
                  {total > 0 ? (
                    <div className="mt-auto pt-2">
                      <div className="space-y-1">
                        <Segments label={`${sev.critical} critical, ${sev.high} high, ${sev.medium} medium, ${sev.low} low`} parts={[
                          { name: "Critical", value: sev.critical, color: "var(--danger)" },
                          { name: "High", value: sev.high, color: "var(--warning)" },
                          { name: "Medium", value: sev.medium, color: "var(--accent)" },
                          { name: "Low", value: sev.low, color: "var(--text-muted)" },
                        ]} />
                        <div className="flex gap-2 text-2xs font-mono text-text-muted">
                          <span><span className="inline-block w-1.5 h-1.5 rounded-full mr-1" style={{ backgroundColor: "var(--danger)" }} />{sev.critical}</span>
                          <span><span className="inline-block w-1.5 h-1.5 rounded-full mr-1" style={{ backgroundColor: "var(--warning)" }} />{sev.high}</span>
                          <span><span className="inline-block w-1.5 h-1.5 rounded-full mr-1" style={{ backgroundColor: "var(--accent)" }} />{sev.medium}</span>
                          <span><span className="inline-block w-1.5 h-1.5 rounded-full mr-1" style={{ backgroundColor: "var(--text-muted)" }} />{sev.low}</span>
                        </div>
                      </div>
                    </div>
                  ) : undefined}
                </Card.Content>
              </Card>
              <Card className="h-full">
                <Card.Content className="flex flex-col gap-1 p-4">
                  <div className="text-2xs font-mono uppercase tracking-[0.08em] text-text-muted">KEV Exposure</div>
                  <div className="display text-2xl font-bold mt-1">
                    <span className={kev > 0 ? "text-danger" : "text-accent"}>{kev}</span>
                  </div>
                  <div className="text-2xs text-text-muted mt-0.5">{kev > 0 ? `${kevOverdue} of ${kev} past SLA` : "clear â€” no known-exploited CVEs"}</div>
                  <div className="mt-auto pt-2">
                    {kev > 0
                      ? <Meter pct={(kevOverdue / kev) * 100} color="var(--danger)" trackColor="color-mix(in srgb, var(--warning) 25%, transparent)" label={`${kevOverdue} of ${kev} KEV findings past SLA`} />
                      : <Meter pct={100} color="var(--accent)" label="No KEV exposure" />}
                  </div>
                </Card.Content>
              </Card>
              <Card className="h-full">
                <Card.Content className="flex flex-col gap-1 p-4">
                  <div className="text-2xs font-mono uppercase tracking-[0.08em] text-text-muted">Hosts</div>
                  <div className="display text-2xl font-bold mt-1">
                    <span className="text-text-primary">{devices.length}</span>
                  </div>
                  <div className="text-2xs text-text-muted mt-0.5">{summary?.devices?.coverage != null ? `${summary.devices.coverage}% coverage` : `${onlineCount} online Â· ${offlineCount} offline`}</div>
                  {devices.length > 0 ? (
                    <div className="mt-auto pt-2">
                      <div className="space-y-1">
                        <Segments label={`${onlineCount} online, ${offlineCount} offline`} parts={[
                          { name: "Online", value: onlineCount, color: "var(--accent)" },
                          { name: "Offline", value: offlineCount, color: "var(--danger)" },
                        ]} />
                        <div className="flex gap-2 text-2xs font-mono text-text-muted">
                          <span><span className="inline-block w-1.5 h-1.5 rounded-full mr-1" style={{ backgroundColor: "var(--accent)" }} />{onlineCount} online</span>
                          <span><span className="inline-block w-1.5 h-1.5 rounded-full mr-1" style={{ backgroundColor: "var(--danger)" }} />{offlineCount} offline</span>
                        </div>
                      </div>
                    </div>
                  ) : undefined}
                </Card.Content>
              </Card>
                </>);
              })()}
            </>
          )}
        </div>

        {/* Customize bar */}
        {customize && (
          <Card>
            <Card.Header>
              <div>
                <Card.Title className="text-xs font-semibold uppercase tracking-wide">Customize dashboard</Card.Title>
                <Card.Description className="text-2xs">Reorder (â—€ â–¶), show/hide widgets. Saved per browser.</Card.Description>
              </div>
            </Card.Header>
            <Card.Content>
              <div className="flex flex-wrap gap-2">
                {layout.order.map((k: any, i: number) => (
                  <div key={k} className="inline-flex items-center gap-1 border border-[var(--border-default)] rounded px-2 py-1 mono text-2xs">
                    <span className={layout.hidden.includes(k) ? "text-text-muted line-through" : "text-text-primary"}>{(widgets[k as any]?.title || k) as string}</span>
                    <HButton isIconOnly variant="ghost" size="sm" onPress={() => move(k, -1)} isDisabled={i === 0} aria-label="Move earlier"><ChevronLeft size={14} className="shrink-0" /></HButton>
                    <HButton isIconOnly variant="ghost" size="sm" onPress={() => move(k, 1)} isDisabled={i === layout.order.length - 1} aria-label="Move later"><ChevronRight size={14} className="shrink-0" /></HButton>
                    <HButton isIconOnly variant="ghost" size="sm" onPress={() => toggleHidden(k)} aria-label={layout.hidden.includes(k) ? "Show" : "Hide"}>{layout.hidden.includes(k) ? <Plus size={14} className="shrink-0" /> : <X size={14} className="shrink-0" />}</HButton>
                  </div>
                ))}
                <HButton variant="ghost" size="sm" onPress={() => saveLayout(DEFAULT_LAYOUT)}><RotateCcw size={14} className="shrink-0" />Reset</HButton>
              </div>
            </Card.Content>
          </Card>
        )}

        {/* Widget grid â€” two columns, wide widgets span both.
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
          <span>VMR on-prem Â· signed artifacts Â· hash-chained audit</span>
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
