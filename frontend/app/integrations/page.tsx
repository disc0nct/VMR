"use client";
import { useEffect, useState, useCallback } from "react";
import { Shell, PageHeader, Content } from "../../components/shell";
import { Card, Badge, Button, Skeleton } from "../../components/ui";

const API = (process.env.NEXT_PUBLIC_API_URL || "http://localhost:3001/api/v1").replace(/\/$/, "");

type Provider = {
  id: string;
  name: string;
  subtitle: string;
  description: string;
  env: string;
  icon: string;
};

const PROVIDERS: Provider[] = [
  { id: "greenbone", name: "Greenbone", subtitle: "OpenVAS / GVM", description: "Greenbone OpenVAS Scanner 23 — OMP XML ingest, Trivy-compatible", env: "GVM_HOST", icon: "M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z" },
  { id: "wazuh", name: "Wazuh / SIEM", subtitle: "SIEM • CEF", description: "Wazuh Manager 4.8 — POST /manager/api/v1/events + CEF:0|VMR|", env: "WAZUH_URL", icon: "M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z" },
  { id: "ocs", name: "OCS Inventory", subtitle: "Inventory", description: "OCS Inventory NG 2.12 — GET /ocsapi/v1/computers → Device", env: "OCS_URL", icon: "M5 12h14M5 12a2 2 0 01-2-2V6a2 2 0 012-2h14a2 2 0 012 2v4a2 2 0 01-2 2M5 12a2 2 0 00-2 2v4a2 2 0 002 2h14a2 2 0 002-2v-4a2 2 0 00-2-2m-2-4h.01M17 16h.01" },
  { id: "glpi", name: "GLPI", subtitle: "Ticketing", description: "GLPI 10 — initSession + POST /apirest.php/Ticket, stub if no env", env: "GLPI_URL", icon: "M15 5v2m0 4v2m0 4v2M5 5a2 2 0 00-2 2v3a2 2 0 110 4v3a2 2 0 002 2h14a2 2 0 002-2v-3a2 2 0 110-4V7a2 2 0 00-2-2H5z" },
  { id: "grafana", name: "Grafana", subtitle: "Dashboards", description: "Grafana 10 — POST /api/dashboards/db burndown, GET /api/health", env: "GRAFANA_URL", icon: "M7 12l3-3 3 3 4-4M8 21l4-4 4 4M3 4h18M4 4h16v12a1 1 0 01-1 1H5a1 1 0 01-1-1V4z" },
  { id: "tactical", name: "Tactical RMM", subtitle: "Endpoint Mgmt", description: "Tactical RMM — mesh scheduling, lab-full profile only", env: "TACTICAL_URL", icon: "M9 3v2m6-2v2M9 19v2m6-2v2M5 9H3m2 6H3m18-6h-2m2 6h2M7 19h10a2 2 0 002-2V7a2 2 0 00-2-2H7a2 2 0 00-2 2v10a2 2 0 002 2zM9 9h6v6H9z" },
];

function authHeaders(): Record<string, string> {
  if (typeof window === "undefined") return {};
  const t = localStorage.getItem("vmr_token");
  return t ? { Authorization: `Bearer ${t}` } : {};
}

export default function IntegrationsPage() {
  const [testResults, setTestResults] = useState<Record<string, { loading: boolean; data?: any; error?: string }>>({});
  const [dispatches, setDispatches] = useState<any[]>([]);
  const [dispatchLoading, setDispatchLoading] = useState(true);
  const [n8nMsg, setN8nMsg] = useState("");
  const [dispatchMsg, setDispatchMsg] = useState("");

  const fetchDispatches = useCallback(async () => {
    setDispatchLoading(true);
    try {
      const res = await fetch(`${API}/integrations/dispatches?limit=5`, { headers: authHeaders() });
      const j = await res.json();
      setDispatches(j.dispatches || j.logs || []);
    } catch {
      // fallback to logs endpoint
      try {
        const res2 = await fetch(`${API}/integrations/logs?limit=5`, { headers: authHeaders() });
        const j2 = await res2.json();
        setDispatches(j2.logs || j2.dispatches || []);
      } catch {}
    }
    setDispatchLoading(false);
  }, []);

  useEffect(() => {
    fetchDispatches();
    const iv = setInterval(fetchDispatches, 15000);
    return () => clearInterval(iv);
  }, [fetchDispatches]);

  async function handleTest(providerId: string) {
    setTestResults((s) => ({ ...s, [providerId]: { loading: true } }));
    try {
      const res = await fetch(`${API}/integrations/${providerId}/test`, { headers: authHeaders() });
      const j = await res.json();
      setTestResults((s) => ({ ...s, [providerId]: { loading: false, data: j } }));
      // refresh dispatches after test (test may trigger a dispatch)
      setTimeout(fetchDispatches, 600);
    } catch (e: any) {
      setTestResults((s) => ({ ...s, [providerId]: { loading: false, error: String(e).slice(0, 120) } }));
    }
  }

  async function handleExportN8n() {
    setN8nMsg("");
    try {
      const res = await fetch(`${API}/integrations/n8n/workflow`, { headers: authHeaders() });
      const blob = await res.blob();
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "vmr-n8n-workflow.json";
      document.body.appendChild(a);
      a.click();
      a.remove();
      window.URL.revokeObjectURL(url);
      setN8nMsg("Downloaded vmr-n8n-workflow.json");
      setTimeout(() => setN8nMsg(""), 2500);
    } catch (e: any) {
      setN8nMsg("Export failed: " + String(e).slice(0, 80));
    }
  }

  async function handleDispatchAll() {
    setDispatchMsg("Dispatching test CVE...");
    try {
      const res = await fetch(`${API}/integrations/wazuh/dispatch`, {
        method: "POST",
        headers: { "Content-Type": "application/json", ...authHeaders() },
        body: JSON.stringify({ event: "remediation.dispatched", payload: { cve: "CVE-2024-3094", risk: 95, host: "ubuntu-web01" }, format: "CEF" }),
      });
      await res.json();
      setDispatchMsg("Dispatched CEF to SIEM (stub if no WAZUH_URL)");
      fetchDispatches();
      setTimeout(() => setDispatchMsg(""), 2500);
    } catch (e: any) {
      setDispatchMsg("Dispatch failed");
    }
  }

  return (
    <Shell active="/integrations">
      <PageHeader
        title="Integrations"
        subtitle="Hub — Greenbone • Wazuh/SIEM (CEF) • OCS • GLPI • Grafana • Tactical RMM — air-gapped stub when --profile lab-full not set"
        actions={
          <div className="flex items-center gap-2">
            <Button variant="secondary" onClick={handleExportN8n}>Export n8n workflow</Button>
            <Button variant="primary" onClick={handleDispatchAll}>Test CEF Dispatch</Button>
          </div>
        }
      />
      <Content>
        {n8nMsg && <div className="text-xs text-accent bg-accent/10 border border-accent/20 rounded px-3 py-2">{n8nMsg}</div>}
        {dispatchMsg && <div className="text-xs text-text-secondary bg-[var(--bg-code)] border border-[var(--border-default)] rounded px-3 py-2">{dispatchMsg}</div>}

        <div className="bg-[var(--bg-code)] border border-[var(--border-default)] rounded-md px-3 py-2 mono text-2xs text-text-muted">
          <span className="font-semibold text-text-secondary">Lab mode:</span> All adapters stub when env vars not set (<span className="mono">WAZUH_URL</span>,{" "}
          <span className="mono">GLPI_URL+APP_TOKEN+USER_TOKEN</span>, <span className="mono">GRAFANA_URL</span>, <span className="mono">OCS_URL</span>) — Windows-native dev without Docker keeps working. Set vars and run{" "}
          <span className="mono">docker compose --profile lab-full up</span> for real connections.
        </div>

        {/* Grid 2x3 */}
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {PROVIDERS.map((p) => {
            const tr = testResults[p.id];
            const ok = tr?.data?.ok;
            const latency = tr?.data?.latency;
            const isStub = tr?.data?.stub;
            return (
              <Card
                key={p.id}
                title={p.name}
                subtitle={`${p.subtitle} • ${p.env}`}
                className="flex flex-col"
                actions={<Badge variant={ok === undefined ? "neutral" : ok ? "success" : "danger"}>{ok === undefined ? "idle" : ok ? (isStub ? "stub OK" : "connected") : "error"}</Badge>}
              >
                <div className="space-y-3">
                  <div className="flex items-start gap-3">
                    <div className="w-9 h-9 rounded bg-[var(--bg-code)] border border-[var(--border-default)] flex items-center justify-center shrink-0">
                      <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" className="text-text-secondary">
                        <path strokeLinecap="round" strokeLinejoin="round" d={p.icon} />
                      </svg>
                    </div>
                    <div className="flex-1 min-w-0">
                      <div className="text-xs text-text-secondary leading-relaxed">{p.description}</div>
                      <div className="mono text-2xs text-text-muted mt-1">env: {p.env}</div>
                    </div>
                  </div>

                  <div className="flex items-center gap-2">
                    <Button variant="primary" loading={!!tr?.loading} onClick={() => handleTest(p.id)}>
                      Test connection
                    </Button>
                    {latency !== undefined && (
                      <span className="mono text-xs text-text-secondary">
                        {latency} ms
                      </span>
                    )}
                    {isStub && <Badge variant="neutral">stub</Badge>}
                    {ok && !isStub && <Badge variant="success">{latency} ms</Badge>}
                  </div>

                  {tr?.data && (
                    <div className="bg-[var(--bg-code)] border border-[var(--border-default)] rounded p-2 mono text-2xs space-y-1">
                      <div className="flex justify-between">
                        <span className="text-text-muted">Provider</span>
                        <span className="text-text-primary font-medium">{tr.data.provider || p.id}</span>
                      </div>
                      <div className="flex justify-between">
                        <span className="text-text-muted">Status</span>
                        <span className={ok ? "text-accent" : "text-danger"}>{ok ? "ok" : "fail"}</span>
                      </div>
                      {tr.data.url && <div className="truncate text-text-muted">url: {tr.data.url}</div>}
                      {tr.data.error && <div className="text-danger">err: {String(tr.data.error).slice(0, 80)}</div>}
                    </div>
                  )}
                  {tr?.error && <div className="text-xs text-danger">{tr.error}</div>}

                  <div className="pt-2 border-t border-[var(--border-default)]">
                    <div className="mono text-2xs text-text-muted mb-1">Last dispatches (global)</div>
                    {dispatchLoading ? (
                      <Skeleton className="h-6" />
                    ) : dispatches.length === 0 ? (
                      <div className="mono text-2xs text-text-muted">No dispatches yet — trigger a test.</div>
                    ) : (
                      <div className="space-y-1">
                        {dispatches.slice(0, 2).map((d: any, i: number) => (
                          <div key={i} className="flex items-center justify-between mono text-2xs bg-surface border border-[var(--border-default)] rounded px-2 py-1">
                            <span className="truncate text-text-secondary">{d.event || d.provider || "event"}</span>
                            <Badge variant={d.ok ? "success" : "danger"}>{d.ok ? "ok" : "fail"}</Badge>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              </Card>
            );
          })}
        </div>

        {/* Last 5 dispatches table */}
        <Card
          title="Recent dispatches"
          subtitle="Last 5 webhook / adapter deliveries — HMAC X-VMR-Signature sha256=HMAC(secret,rawBody), CEF when X-VMR-Format: CEF"
          actions={
            <div className="flex items-center gap-2">
              <Button variant="secondary" onClick={fetchDispatches}>Refresh</Button>
              <Button variant="secondary" onClick={handleExportN8n}>n8n workflow export</Button>
            </div>
          }
          padding="p-0"
        >
          {dispatchLoading ? (
            <div className="p-4">
              <Skeleton className="h-8" />
            </div>
          ) : dispatches.length === 0 ? (
            <div className="p-6 text-center">
              <div className="mono text-xs text-text-muted">No dispatches — run a Test connection or create a finding/remediation to trigger webhooks.</div>
              <div className="mono text-2xs text-text-muted mt-2">Stub URLs: siem.local, jira.local, hook-test, example.com, email — simulated without network (air-gapped).</div>
            </div>
          ) : (
            <div className="overflow-auto">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Event</th>
                    <th>Provider</th>
                    <th>Format</th>
                    <th>Target</th>
                    <th>Status</th>
                    <th>Latency</th>
                  </tr>
                </thead>
                <tbody>
                  {dispatches.slice(0, 5).map((d: any, i: number) => (
                    <tr key={i}>
                      <td className="mono text-2xs text-text-muted">{d.timestamp ? new Date(d.timestamp).toLocaleTimeString() : "—"}</td>
                      <td className="mono text-xs text-text-primary">{d.event || "—"}</td>
                      <td><Badge variant="neutral">{d.provider || (d.url?.includes("siem") ? "siem" : d.url?.includes("glpi") ? "glpi" : d.url?.includes("grafana") ? "grafana" : "webhook")}</Badge></td>
                      <td className="mono text-2xs">{d.format || (d.cef ? "CEF" : "JSON")}</td>
                      <td className="mono text-2xs text-text-secondary truncate max-w-[180px]">{d.url || "—"}</td>
                      <td>{d.ok ? <Badge variant="success">ok {d.status || 200}</Badge> : <Badge variant="danger">fail {d.status || 0}</Badge>}</td>
                      <td className="mono text-2xs">{d.latencyMs != null ? `${d.latencyMs} ms` : "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <div className="px-4 py-2 border-t border-[var(--border-default)] mono text-2xs text-text-muted flex items-center justify-between">
            <span>HMAC: X-VMR-Signature = sha256=HMAC(secret,rawBody) • CEF: CEF:0|VMR|Remediation|1.0|...|cs1=CVE</span>
            <span>{dispatches.length} shown • total {dispatches.length}</span>
          </div>
        </Card>

        <div className="mono text-2xs text-text-muted text-center">
          Behind --profile lab-full • Windows-native dev without Docker not broken (all adapters stub when env missing) • Palette frozen slate0 #020617 / stone #E7E5E4 / amber #F59E0B / vermilion #DC2626 / teal #14B8A6
        </div>
      </Content>
    </Shell>
  );
}
