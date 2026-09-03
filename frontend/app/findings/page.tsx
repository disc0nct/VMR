"use client";
import { useEffect, useState, useCallback } from "react";
import Link from "next/link";
import { Shell, PageHeader, Content } from "../../components/shell";
import { Card, Badge, Button, Skeleton, EmptyState } from "../../components/ui";
import { useAuth } from "../../components/auth";
import { useRole } from "../../components/rbac";

const API = (process.env.NEXT_PUBLIC_API_URL || "http://localhost:3001/api/v1").replace(/\/$/, "");

type Filters = {
  kev: boolean;
  riskMin: number;
  group: string;
  q: string;
  status: string; // All | open | dismissed | verified | triaged
};

export default function FindingsPage() {
  const auth = useAuth();
  const { can } = useRole();
  const [findings, setFindings] = useState<any[]>([]);
  const [stats, setStats] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [groups, setGroups] = useState<string[]>([]);
  const [filters, setFilters] = useState<Filters>({ kev: false, riskMin: 0, group: "", q: "", status: "All" });
  const [triageTarget, setTriageTarget] = useState<any | null>(null);
  const [triageStatus, setTriageStatus] = useState("triaged");
  const [triageReason, setTriageReason] = useState("");
  const [triageMsg, setTriageMsg] = useState("");
  const [triageLoading, setTriageLoading] = useState(false);

  const canTriage = can("triage");
  const canDismiss = can("approve") || can("triage"); // Operator+ can dismiss, Analyst can triage; we check role via can("approve") for dismiss

  const fetchFindings = useCallback(async () => {
    setLoading(true);
    const params = new URLSearchParams();
    if (filters.kev) params.set("kev", "true");
    if (filters.riskMin > 0) params.set("risk_min", String(filters.riskMin));
    if (filters.group) params.set("group", filters.group);
    if (filters.q.trim()) params.set("q", filters.q.trim());
    if (filters.status !== "All") {
      // map Verified tab to verified_fixed
      if (filters.status === "Verified") params.set("status", "verified_fixed");
      else params.set("status", filters.status);
    }
    if (filters.status === "dismissed" || filters.status === "Dismissed") params.set("includeDismissed", "true");
    // for All we hide dismissed by default; for dismissed tab we include
    const t = typeof window !== "undefined" ? localStorage.getItem("vmr_token") : null;
    try {
      const res = await fetch(`${API}/findings?${params.toString()}`, { headers: t ? { Authorization: `Bearer ${t}` } : {} });
      const j = await res.json();
      setFindings(j.findings || []);
      setStats(j.stats || null);
    } catch {}
    setLoading(false);
  }, [filters]);

  useEffect(() => {
    fetchFindings();
  }, [fetchFindings]);

  useEffect(() => {
    // load groups from devices
    const t = typeof window !== "undefined" ? localStorage.getItem("vmr_token") : null;
    fetch(`${API}/devices`, { headers: t ? { Authorization: `Bearer ${t}` } : {} })
      .then(r => r.json())
      .then(d => {
        const devs: any[] = d.devices || [];
        const gs = [...new Set(devs.map((x: any) => x.group).filter(Boolean))] as string[];
        setGroups(gs);
      })
      .catch(() => {});
  }, []);

  async function handleTriage() {
    if (!triageTarget) return;
    if (triageStatus === "dismissed" && triageReason.trim().length < 5) {
      setTriageMsg("dismissedReason required (min 5 chars)");
      return;
    }
    if (triageStatus === "dismissed" && !can("approve")) {
      setTriageMsg("Requires Operator to dismiss — you are Analyst/Auditor/Viewer");
      return;
    }
    if (!canTriage) {
      setTriageMsg("Requires Analyst+ to triage");
      return;
    }
    setTriageLoading(true);
    setTriageMsg("");
    const t = localStorage.getItem("vmr_token");
    const res = await fetch(`${API}/findings/${triageTarget.id}/triage`, {
      method: "POST",
      headers: { "Content-Type": "application/json", ...(t ? { Authorization: `Bearer ${t}` } : {}) },
      body: JSON.stringify({ status: triageStatus, dismissedReason: triageReason }),
    });
    const j = await res.json();
    if (!res.ok) {
      setTriageMsg(j.error || "Failed");
    } else {
      setTriageMsg("Triaged");
      setTriageTarget(null);
      setTriageReason("");
      fetchFindings();
      setTimeout(() => setTriageMsg(""), 2000);
    }
    setTriageLoading(false);
  }

  const overdueCount = findings.filter((f: any) => f.slaDue && new Date(f.slaDue) < new Date()).length;

  return (
    <Shell active="/findings">
      <PageHeader
        title="Findings"
        subtitle={`Global queue — ${stats ? `${stats.total} total · ${stats.kevCount} KEV · ${stats.critical} critical · ${stats.overdue} overdue` : "loading"} ${overdueCount ? `· ${overdueCount} overdue now` : ""}`}
        actions={
          <div className="flex items-center gap-2">
            <span className="mono text-2xs text-text-muted">KEV first • risk desc • SLA asc</span>
            <Button variant="secondary" onClick={fetchFindings}>Refresh</Button>
          </div>
        }
      />
      <Content>
        {/* Filters bar */}
        <Card padding="p-3">
          <div className="flex flex-wrap gap-4 items-end">
            {/* Search CVE */}
            <div className="flex-1 min-w-[180px]">
              <label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Search CVE</label>
              <input
                value={filters.q}
                onChange={e => setFilters(s => ({ ...s, q: e.target.value }))}
                placeholder="CVE-2024-3094 or keyword"
                className="w-full bg-[var(--bg-input)] border border-[var(--border-default)] rounded-md px-2.5 py-1.5 mono text-xs text-text-primary placeholder:text-text-muted focus:border-accent outline-none"
              />
            </div>
            {/* Group dropdown */}
            <div className="min-w-[140px]">
              <label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Group</label>
              <select
                value={filters.group}
                onChange={e => setFilters(s => ({ ...s, group: e.target.value }))}
                className="w-full bg-[var(--bg-input)] border border-[var(--border-default)] rounded-md px-2.5 py-1.5 mono text-xs text-text-primary"
              >
                <option value="">All groups</option>
                {groups.map(g => (
                  <option key={g} value={g}>{g}</option>
                ))}
                {!groups.length && <option value="servers">servers</option>}
                {!groups.length && <option value="workstations">workstations</option>}
                {!groups.length && <option value="default">default</option>}
              </select>
            </div>
            {/* Risk slider */}
            <div className="min-w-[160px]">
              <label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Risk min: {filters.riskMin}</label>
              <input
                type="range"
                min={0}
                max={100}
                value={filters.riskMin}
                onChange={e => setFilters(s => ({ ...s, riskMin: parseInt(e.target.value, 10) }))}
                className="w-full accent-accent"
              />
              <div className="flex justify-between mono text-2xs text-text-muted"><span>0</span><span>100</span></div>
            </div>
            {/* KEV toggle */}
            <div className="flex flex-col gap-1">
              <label className="block text-2xs font-mono uppercase tracking-wide text-text-muted">KEV only</label>
              <button
                onClick={() => setFilters(s => ({ ...s, kev: !s.kev }))}
                role="switch"
                aria-checked={filters.kev}
                className={`relative inline-flex h-5 w-9 items-center rounded-full transition-colors ${filters.kev ? "bg-accent" : "bg-[var(--border-strong)]"}`}
              >
                <span className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white transition-transform ${filters.kev ? "translate-x-[18px]" : "translate-x-[3px]"}`} />
              </button>
            </div>
            {/* Status tabs */}
            <div className="flex flex-col gap-1">
              <label className="block text-2xs font-mono uppercase tracking-wide text-text-muted">Status</label>
              <div className="flex rounded-md border border-[var(--border-default)] overflow-hidden">
                {["All", "open", "dismissed", "verified"].map(tab => {
                  const active = filters.status === tab || (tab === "All" && filters.status === "All");
                  return (
                    <button
                      key={tab}
                      onClick={() => setFilters(s => ({ ...s, status: tab }))}
                      className={`px-3 py-1.5 mono text-xs capitalize ${active ? "bg-accent text-white" : "bg-surface text-text-secondary hover:bg-surface-hover"}`}
                    >
                      {tab}
                    </button>
                  );
                })}
              </div>
            </div>
          </div>
        </Card>

        {/* Findings table */}
        <Card padding="p-0">
          {loading ? (
            <div className="p-4 space-y-2">{[...Array(5)].map((_, i) => <Skeleton key={i} />)}</div>
          ) : findings.length === 0 ? (
            <EmptyState
              icon="M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z"
              title="No findings"
              description="No findings match current filters. Try adjusting KEV, risk, group, or search."
            />
          ) : (
            <div className="overflow-auto">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>CVE</th>
                    <th>CVSS</th>
                    <th>Risk</th>
                    <th>KEV</th>
                    <th>Device</th>
                    <th>Group</th>
                    <th>SLA due</th>
                    <th>Status</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {findings.map((f: any) => {
                    const slaDue = f.slaDue ? new Date(f.slaDue) : null;
                    const overdue = slaDue ? slaDue.getTime() < Date.now() : false;
                    const riskColor = f.riskScore >= 90 ? "text-vermilion" : f.riskScore >= 70 ? "text-amber-600 dark:text-amber-400" : "text-teal-600 dark:text-teal-400";
                    return (
                      <tr key={f.id}>
                        <td className="mono font-medium text-text-primary">{f.vulnerability?.cveId ?? "—"}</td>
                        <td className="mono">{f.vulnerability?.cvss ?? "—"}</td>
                        <td className={`mono font-bold ${riskColor}`}>{f.riskScore}</td>
                        <td>{f.vulnerability?.kev ? <Badge variant="danger">KEV</Badge> : <span className="mono text-2xs text-text-muted">—</span>}</td>
                        <td className="mono text-text-secondary text-2xs">{f.device?.hostname || f.deviceId?.slice(-8)}</td>
                        <td><Badge variant="neutral">{f.device?.group || "—"}</Badge></td>
                        <td>
                          {slaDue ? (
                            <span className={`mono text-2xs px-1.5 py-0.5 rounded border ${overdue ? "bg-vermilion text-white border-vermilion" : "bg-[var(--bg-code)] text-text-muted border-[var(--border-default)]"}`}>
                              {slaDue.toLocaleDateString()} {overdue && "OVERDUE"}
                            </span>
                          ) : (
                            <span className="mono text-2xs text-text-muted">—</span>
                          )}
                        </td>
                        <td><Badge variant={f.status === "verified" || f.status === "verified_fixed" ? "success" : f.status === "dismissed" ? "neutral" : f.status === "failed" ? "danger" : "neutral"}>{f.status}</Badge></td>
                        <td>
                          <div className="flex gap-1">
                            {canTriage ? (
                              <Button variant="ghost" onClick={() => { setTriageTarget(f); setTriageStatus(f.status === "dismissed" ? "open" : "dismissed"); setTriageReason(f.dismissedReason || ""); }}>
                                Triage
                              </Button>
                            ) : (
                              <span title="Requires Analyst+" className="inline-flex"><Button variant="ghost" disabled>Triage</Button></span>
                            )}
                            <Link href={`/devices/${f.deviceId}`} className="text-xs text-accent hover:underline px-2 py-1">Evidence</Link>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </Card>

        {/* Triage modal */}
        {triageTarget && (
          <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4">
            <div className="bg-surface border border-[var(--border-default)] rounded-lg w-full max-w-md p-4 space-y-3">
              <div className="flex justify-between items-center">
                <h3 className="font-semibold text-text-primary">Triage {triageTarget.vulnerability?.cveId ?? "—"}</h3>
                <button onClick={() => setTriageTarget(null)} className="text-text-muted hover:text-text-primary">✕</button>
              </div>
              <div className="text-xs text-text-secondary">Device {triageTarget.deviceId} • risk {triageTarget.riskScore} • {triageTarget.vulnerability?.description?.slice(0,80) ?? ""}</div>
              <div>
                <label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Status</label>
                <select value={triageStatus} onChange={e => setTriageStatus(e.target.value)} className="w-full bg-[var(--bg-input)] border border-[var(--border-default)] rounded-md px-2.5 py-1.5 mono text-xs">
                  <option value="triaged">triaged</option>
                  <option value="dismissed">dismissed</option>
                  <option value="open">open</option>
                  <option value="verified">verified</option>
                </select>
              </div>
              {triageStatus === "dismissed" && (
                <div>
                  <label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Dismissed reason *</label>
                  <textarea
                    value={triageReason}
                    onChange={e => setTriageReason(e.target.value)}
                    rows={3}
                    placeholder="false positive per vendor — required"
                    className="w-full bg-[var(--bg-input)] border border-[var(--border-default)] rounded-md px-2.5 py-1.5 mono text-xs"
                  />
                  <div className="mono text-2xs text-text-muted mt-1">{triageReason.trim().length}/5 min</div>
                </div>
              )}
              {triageMsg && <div className={`text-xs ${triageMsg.includes("Requires") || triageMsg.includes("required") ? "text-vermilion" : "text-accent"}`}>{triageMsg}</div>}
              <div className="flex justify-end gap-2">
                <Button variant="secondary" onClick={() => setTriageTarget(null)}>Cancel</Button>
                <Button variant="primary" loading={triageLoading} onClick={handleTriage} disabled={triageStatus === "dismissed" && triageReason.trim().length < 5}>
                  Confirm
                </Button>
              </div>
              <div className="mono text-2xs text-text-muted">Audit: finding.triage will be written with hash-chain</div>
            </div>
          </div>
        )}

        {/* Footer */}
        <div className="flex items-center justify-between text-2xs text-text-muted mono">
          <span>Sorted KEV-first via server ORDER is_kev DESC, risk DESC, sla_due ASC</span>
          <span>{findings.length} shown</span>
        </div>
      </Content>
    </Shell>
  );
}
