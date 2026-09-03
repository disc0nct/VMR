"use client";
import { useEffect, useState } from "react";
import Link from "next/link";
import { Shell, PageHeader, Content } from "../../components/shell";
import { Card, Badge, Button, Skeleton, EmptyState } from "../../components/ui";
import { useRole } from "../../components/rbac";
import MaintenanceCalendar from "../../components/maintenance-calendar";

const API = process.env.NEXT_PUBLIC_API_URL || "http://localhost:3001/api/v1";

export default function PoliciesPage() {
  const [policies, setPolicies] = useState<any[]>([]);
  const [msg, setMsg] = useState("");
  const [type, setType] = useState("maintenance_window");
  const [name, setName] = useState("");
  const [config, setConfig] = useState('{\n  "group": "servers",\n  "cron": "0 2 * * 6",\n  "timezone": "UTC",\n  "durationHours": 4,\n  "blackouts": []\n}');
  const [creating, setCreating] = useState(false);
  const [configError, setConfigError] = useState<string | null>(null);
  const [autoRem, setAutoRem] = useState(false);
  const [autoRemLoading, setAutoRemLoading] = useState(true);
  const [autoRemMsg, setAutoRemMsg] = useState("");
  // auto_remediate granular controls
  const [kevTwoApprovals, setKevTwoApprovals] = useState(true);
  const [riskThreshold, setRiskThreshold] = useState(90);
  const { can } = useRole();
  const canCreate = can("create_policy");
  const canDelete = can("delete_policy");

  function load() {
    fetch(`${API}/policies`).then(r => r.json()).then(d => setPolicies(d.policies || [])).catch(() => setMsg("Cannot reach API"));
    fetch(`${API}/settings`, { headers: { Authorization: `Bearer ${localStorage.getItem("vmr_token")}` } }).then(r => r.json()).then(d => { if (d.settings) setAutoRem(d.settings.auto_remediation_enabled === "true"); setAutoRemLoading(false); }).catch(() => setAutoRemLoading(false));
  }
  useEffect(load, []);

  // Sync granular controls to JSON when type is auto_remediate
  useEffect(() => {
    if (type !== "auto_remediate") return;
    try {
      const cfg = JSON.parse(config);
      // if controls differ from cfg, patch cfg
      let changed = false;
      if (cfg.kevRequiresTwoApprovals !== kevTwoApprovals) { cfg.kevRequiresTwoApprovals = kevTwoApprovals; changed = true; }
      if (cfg.riskThreshold !== riskThreshold) { cfg.riskThreshold = riskThreshold; changed = true; }
      if (changed) setConfig(JSON.stringify(cfg, null, 2));
    } catch {}
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [kevTwoApprovals, riskThreshold]);

  // When switching types, init controls from defaults
  function handleTypeChange(newType: string) {
    setType(newType);
    if (newType === "auto_remediate") {
      setConfig('{\n  "riskThreshold": 90,\n  "allowActions": ["pkg_update"],\n  "requireApproval": true,\n  "kevRequiresTwoApprovals": true\n}');
      setKevTwoApprovals(true);
      setRiskThreshold(90);
    } else if (newType === "sla") setConfig('{\n  "kev": "24h", "critical": "7d", "high": "14d"\n}');
    else setConfig('{\n  "group": "servers",\n  "cron": "0 2 * * 6",\n  "timezone": "UTC",\n  "durationHours": 4,\n  "blackouts": ["2026-08-15", "2026-12-25"]\n}');
  }

  // When user edits raw JSON manually, sync controls back
  useEffect(() => {
    if (type !== "auto_remediate") return;
    try {
      const cfg = JSON.parse(config);
      if (typeof cfg.kevRequiresTwoApprovals === 'boolean' && cfg.kevRequiresTwoApprovals !== kevTwoApprovals) setKevTwoApprovals(cfg.kevRequiresTwoApprovals);
      if (typeof cfg.riskThreshold === 'number' && cfg.riskThreshold !== riskThreshold) setRiskThreshold(cfg.riskThreshold);
    } catch {}
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [config]);

  async function toggleAutoRem() {
    const newVal = !autoRem;
    setAutoRem(newVal);
    const t = localStorage.getItem("vmr_token");
    const r = await fetch(`${API}/settings`, { method: "PUT", headers: { "Content-Type": "application/json", ...(t ? { Authorization: `Bearer ${t}` } : {}) }, body: JSON.stringify({ key: "auto_remediation_enabled", value: newVal ? "true" : "false" }) });
    if (!r.ok) { setAutoRem(!newVal); setAutoRemMsg("Failed — requires SuperAdmin"); }
    else setAutoRemMsg(`Auto-remediation ${newVal ? "ENABLED" : "DISABLED"}`);
    setTimeout(() => setAutoRemMsg(""), 3000);
  }

  useEffect(() => { try { JSON.parse(config); setConfigError(null); } catch (e: any) { setConfigError(e.message); } }, [config]);

  async function create(e: React.FormEvent) {
    e.preventDefault(); setMsg("");
    if (!canCreate) { setMsg("Requires Operator"); return; }
    let cfg; try { cfg = JSON.parse(config); } catch { setMsg("Invalid JSON"); return; }
    setCreating(true);
    const t = localStorage.getItem("vmr_token");
    const r = await fetch(`${API}/policies`, { method: "POST", headers: { "Content-Type": "application/json", ...(t ? { Authorization: `Bearer ${t}` } : {}) }, body: JSON.stringify({ type, name, configJson: cfg }) });
    const j = await r.json();
    if (r.ok) { setMsg(`Created ${j.policy.name}`); setName(""); load(); } else setMsg(`Failed: ${JSON.stringify(j.error).slice(0, 100)}`);
    setCreating(false);
  }
  async function toggle(p: any) {
    const t = localStorage.getItem("vmr_token");
    const r = await fetch(`${API}/policies/${p.id}`, { method: "PATCH", headers: { "Content-Type": "application/json", ...(t ? { Authorization: `Bearer ${t}` } : {}) }, body: JSON.stringify({ enabled: !p.enabled }) });
    if (r.ok) load();
  }
  async function del(id: string, name: string) {
    if (!confirm(`Delete policy "${name}"?`)) return;
    const t = localStorage.getItem("vmr_token");
    const r = await fetch(`${API}/policies/${id}`, { method: "DELETE", headers: t ? { Authorization: `Bearer ${t}` } : {} });
    if (r.ok) { setMsg(`Deleted "${name}"`); load(); }
  }

  return (
    <Shell active="/policies">
      <PageHeader title="Policies" subtitle="Scan frequency, SLA, maintenance windows, auto-remediation" />
      <Content>
        {/* Auto-remediation toggle */}
        <Card title="Auto-remediation" subtitle="Global switch — controls whether vulnerable packages are automatically patched">
          <div className="flex items-center justify-between gap-4 flex-wrap">
            <p className="text-xs text-text-secondary max-w-lg">When <b>ON</b>, agents execute package updates automatically based on the <span className="mono text-accent">auto_remediate</span> policy threshold. When <b>OFF</b>, findings are stored and you approve each remediation manually in the <Link href="/remediations" className="text-accent hover:underline font-medium">Remediations queue</Link>.</p>
            <div className="flex items-center gap-3">
              <Badge variant={autoRem ? "success" : "neutral"}>{autoRemLoading ? "…" : autoRem ? "ON" : "OFF"}</Badge>
              <button onClick={toggleAutoRem} disabled={autoRemLoading} role="switch" aria-checked={autoRem}
                className={`relative inline-flex h-5 w-9 items-center rounded-full transition-colors ${autoRem ? "bg-accent" : "bg-[var(--border-strong)]"}`}>
                <span className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white transition-transform ${autoRem ? "translate-x-[18px]" : "translate-x-[3px]"}`} />
              </button>
            </div>
          </div>
          {autoRem && <div className="text-2xs text-amber-600 dark:text-amber-400 bg-amber-500/10 border border-amber-500/20 rounded px-2 py-1 mt-2">⚠ Active — agents will execute package updates. Ensure maintenance windows and rollback are configured.</div>}
          {autoRemMsg && <div className="text-2xs text-text-secondary mt-2">{autoRemMsg}</div>}
        </Card>

        {/* Create */}
        <Card title="Create policy">
          <form onSubmit={create} className="space-y-3">
            <div className="flex flex-wrap gap-3 items-end">
              <div><label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Type</label>
                <select value={type} onChange={e => handleTypeChange(e.target.value)}
                  className="bg-[var(--bg-input)] border border-[var(--border-default)] rounded-md px-2.5 py-1.5 mono text-xs text-text-primary">
                  {["scan_freq", "sla", "auto_remediate", "maintenance_window", "exclusion"].map(t => <option key={t}>{t}</option>)}
                </select></div>
              <div><label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Name</label>
                <input value={name} onChange={e => setName(e.target.value)} required className="bg-[var(--bg-input)] border border-[var(--border-default)] rounded-md px-2.5 py-1.5 mono text-xs w-48 text-text-primary" /></div>
            </div>
            {/* Auto-remediate granular controls */}
            {type === "auto_remediate" && (
              <div className="bg-[var(--bg-code)]/50 border border-[var(--border-default)] rounded-md p-3 space-y-3">
                <div className="flex items-center justify-between gap-3">
                  <div>
                    <div className="text-xs font-medium text-text-primary">KEV requires two approvals</div>
                    <div className="text-2xs text-text-secondary">When ON, KEV + risk ≥ threshold needs 2 distinct approvers (pending_approval → scheduled after 2nd)</div>
                  </div>
                  <label className="flex items-center gap-2 cursor-pointer">
                    <input type="checkbox" checked={kevTwoApprovals} onChange={e=> setKevTwoApprovals(e.target.checked)} className="rounded border-[var(--border-default)] text-accent focus:ring-accent" />
                    <span className="text-xs mono text-text-primary">{kevTwoApprovals ? "ON" : "OFF"}</span>
                  </label>
                </div>
                <div>
                  <div className="flex items-center justify-between">
                    <label className="text-xs font-medium text-text-primary">Risk threshold <span className="mono text-accent ml-1">{riskThreshold}</span></label>
                    <span className="text-2xs text-text-muted">Auto-remediate only when risk ≥ threshold; KEV double-approval uses same threshold</span>
                  </div>
                  <input type="range" min={0} max={100} value={riskThreshold} onChange={e=> setRiskThreshold(parseInt(e.target.value,10))} className="w-full mt-1 accent-teal-600" />
                  <div className="flex justify-between mono text-2xs text-text-muted"><span>0</span><span>50</span><span>100 (critical)</span></div>
                </div>
                <div className="mono text-2xs text-text-muted">JSON below syncs automatically — checkbox & slider are the source of truth for these two fields.</div>
              </div>
            )}
            {type === "maintenance_window" && (
              <div className="text-2xs text-text-muted bg-amber-500/10 border border-amber-500/20 rounded px-2 py-1">Supports <span className="mono">cron</span> &ldquo;0 2 * * 6&rdquo; + <span className="mono">timezone</span> (Intl) + <span className="mono">durationHours</span> spanning midnight + <span className="mono">blackouts: [&ldquo;YYYY-MM-DD&rdquo;]</span> holidays highlighted amber in calendar.</div>
            )}
            <textarea value={config} onChange={e => setConfig(e.target.value)} rows={6}
              className={`w-full bg-[var(--bg-input)] border rounded-md px-3 py-2 mono text-xs text-text-primary focus:border-accent outline-none ${configError ? "border-danger" : "border-[var(--border-default)]"}`} />
            {configError && <div className="text-xs text-danger">JSON error: {configError}</div>}
            <Button variant="primary" loading={creating} disabled={!!configError} type="submit">Create policy</Button>
            {msg && <span className="text-xs text-accent ml-2">{msg}</span>}
          </form>
        </Card>

        {/* List */}
        <Card title="Policies" subtitle={`${policies.length} configured`} padding="p-0">
          {policies.length === 0 ? <EmptyState title="No policies" description="Create one above to control scanning, SLA, and auto-remediation behavior." />
          : (
            <div className="overflow-auto">
              <table className="data-table">
                <thead><tr><th>Type</th><th>Name</th><th>Config</th><th>Status</th><th></th></tr></thead>
                <tbody>
                  {policies.map((p: any) => (
                    <tr key={p.id}>
                      <td className="mono text-text-secondary">{p.type}</td>
                      <td className="text-text-primary font-medium">{p.name}</td>
                      <td className="mono text-2xs text-text-muted max-w-[250px] truncate" title={JSON.stringify(p.configJson)}>{JSON.stringify(p.configJson)}</td>
                      <td>{canCreate ? <button onClick={() => toggle(p)} className={`px-2 py-0.5 rounded text-2xs font-mono ${p.enabled ? "bg-accent/10 text-accent" : "bg-[var(--bg-code)] text-text-muted"}`}>{p.enabled ? "ON" : "OFF"}</button> : <Badge variant="neutral">{p.enabled ? "ON" : "OFF"}</Badge>}</td>
                      <td>{canDelete ? <Button variant="ghost" onClick={() => del(p.id, p.name)} className="!text-danger">Delete</Button> : <span className="text-text-muted text-2xs">—</span>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>

        {/* Maintenance Calendar */}
        <MaintenanceCalendar policies={policies} />

        {/* Scans */}
        <Card title="Scan history" subtitle="Agent marks completed on next heartbeat" padding="p-0">
          <div className="overflow-auto max-h-[300px]">
            <table className="data-table">
              <thead><tr><th>ID</th><th>Device</th><th>Status</th><th>Hash</th><th>Started</th></tr></thead>
              <tbody>
                {[...(policies.length ? [] : [])].map(() => null)}
              </tbody>
            </table>
            <div className="p-4 text-2xs text-text-muted">Scan history appears here after agents complete their first scan cycle.</div>
          </div>
        </Card>
      </Content>
    </Shell>
  );
}
