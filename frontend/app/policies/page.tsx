"use client";
import { useEffect, useState } from "react";
import Link from "next/link";
import { Shell, PageHeader, Content } from "../../components/shell";
import { Card, Button, Skeleton, EmptyState } from "../../components/ui";
import { useRole } from "../../components/rbac";
import MaintenanceCalendar from "../../components/maintenance-calendar";
import {
  Chip,
  Input,
  Label,
  ListBox,
  Modal,
  Select,
  Switch,
  Table,
  TextArea,
  TextField,
} from "@heroui/react";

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
  const [policiesLoading, setPoliciesLoading] = useState(true);
  const [policiesError, setPoliciesError] = useState("");
  const [pendingDelete, setPendingDelete] = useState<{ id: string; name: string } | null>(null);
  const [deleting, setDeleting] = useState(false);
  const { can, is, role } = useRole();
  const canCreate = can("create_policy");
  const canDelete = can("delete_policy");
  // PUT /settings is SuperAdmin-only server-side (settings/routes.ts) — gate the
  // global auto-remediation switch in UI too, not just via the 403 message.
  const canAutoRem = is("SuperAdmin");
  const roleLabel = role || "not signed in";

  function load() {
    setPoliciesLoading(true);
    setPoliciesError("");
    // r.ok check: a 401/500 body must not resolve as an empty policy list.
    // Conditional-spread auth header: GET /policies is auth-gated server-side
    // (PUBLIC_READ defaults closed) — without it every load 401s.
    const t = localStorage.getItem("vmr_token");
    fetch(`${API}/policies`, { headers: t ? { Authorization: `Bearer ${t}` } : {} })
      .then(r => { if (!r.ok) throw new Error(`HTTP ${r.status}`); return r.json(); })
      .then(d => setPolicies(d.policies || []))
      .catch(() => setPoliciesError("Failed to load policies — check the API and retry."))
      .finally(() => setPoliciesLoading(false));
    fetch(`${API}/settings`, { headers: t ? { Authorization: `Bearer ${t}` } : {} })
      .then(r => { if (!r.ok) throw new Error(`HTTP ${r.status}`); return r.json(); })
      .then(d => { if (d.settings) setAutoRem(d.settings.auto_remediation_enabled === "true"); })
      .catch(() => { })
      .finally(() => setAutoRemLoading(false));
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
    if (!canAutoRem) { setAutoRemMsg(`Requires SuperAdmin — you are ${roleLabel}`); setTimeout(() => setAutoRemMsg(""), 3000); return; }
    const newVal = !autoRem;
    setAutoRem(newVal);
    const t = localStorage.getItem("vmr_token");
    let r: Response | null = null;
    try {
      r = await fetch(`${API}/settings`, { method: "PUT", headers: { "Content-Type": "application/json", ...(t ? { Authorization: `Bearer ${t}` } : {}) }, body: JSON.stringify({ key: "auto_remediation_enabled", value: newVal ? "true" : "false" }) });
    } catch { r = null; }
    if (!r) { setAutoRem(!newVal); setAutoRemMsg("Network error — cannot reach API"); }
    else if (!r.ok) {
      setAutoRem(!newVal);
      let detail = "";
      try { const j = await r.json(); detail = typeof j.error === "string" ? j.error : JSON.stringify(j.error).slice(0, 100); } catch {}
      setAutoRemMsg(r.status === 401 || r.status === 403 ? `Failed (${r.status}) — requires SuperAdmin${detail ? `: ${detail}` : ""}` : `Failed (${r.status})${detail ? `: ${detail}` : ""}`);
    }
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
    if (!canCreate) { setMsg(`Requires Operator role to toggle policies — you are ${roleLabel}`); return; }
    const t = localStorage.getItem("vmr_token");
    let r: Response | null = null;
    try {
      r = await fetch(`${API}/policies/${p.id}`, { method: "PATCH", headers: { "Content-Type": "application/json", ...(t ? { Authorization: `Bearer ${t}` } : {}) }, body: JSON.stringify({ enabled: !p.enabled }) });
    } catch { r = null; }
    if (!r) { setMsg("Network error — cannot reach API"); return; }
    if (r.ok) load();
    else {
      let detail = "";
      try { const j = await r.json(); detail = typeof j.error === "string" ? j.error : JSON.stringify(j.error).slice(0, 100); } catch {}
      setMsg(`Toggle failed (${r.status})${detail ? `: ${detail}` : ""}`);
    }
  }
  async function confirmDelete() {
    if (!pendingDelete) return;
    if (!canDelete) { setMsg(`Requires SuperAdmin role to delete policies — you are ${roleLabel}`); setPendingDelete(null); return; }
    const { id, name } = pendingDelete;
    setDeleting(true);
    const t = localStorage.getItem("vmr_token");
    let r: Response | null = null;
    try {
      r = await fetch(`${API}/policies/${id}`, { method: "DELETE", headers: t ? { Authorization: `Bearer ${t}` } : {} });
    } catch { r = null; }
    setDeleting(false);
    setPendingDelete(null);
    if (!r) { setMsg("Network error — cannot reach API"); return; }
    if (r.ok) { setMsg(`Deleted "${name}"`); load(); }
    else {
      let detail = "";
      try { const j = await r.json(); detail = typeof j.error === "string" ? j.error : JSON.stringify(j.error).slice(0, 100); } catch {}
      setMsg(`Delete failed (${r.status})${detail ? `: ${detail}` : ""}`);
    }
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
              <Chip color={autoRem ? "success" : "default"} variant="soft" size="sm" className="font-mono text-2xs">{autoRemLoading ? "…" : autoRem ? "ON" : "OFF"}</Chip>
              <span title={canAutoRem ? "Toggle global auto-remediation" : `Requires SuperAdmin — you are ${roleLabel}`}>
                <Switch isSelected={autoRem} onChange={() => toggleAutoRem()} isDisabled={autoRemLoading || !canAutoRem} aria-label="Toggle global auto-remediation" size="sm">
                  <Switch.Content>
                    <Switch.Control>
                      <Switch.Thumb />
                    </Switch.Control>
                  </Switch.Content>
                </Switch>
              </span>
            </div>
          </div>
          {!canAutoRem && !autoRemLoading && <div className="text-2xs text-text-muted mt-2">Requires SuperAdmin to change — you are {roleLabel}.</div>}
          {autoRem && <div className="text-2xs text-amber-600 dark:text-amber-400 bg-amber-500/10 border border-amber-500/20 rounded px-2 py-1 mt-2">⚠ Active — agents will execute package updates. Ensure maintenance windows and rollback are configured.</div>}
          {autoRemMsg && <div className="text-2xs text-text-secondary mt-2">{autoRemMsg}</div>}
        </Card>

        {/* Create */}
        <Card title="Create policy">
          <form onSubmit={create} className="space-y-3">
            <div className="flex flex-wrap gap-3 items-end">
              <div>
                <Select value={type} onChange={(v) => { if (v != null) handleTypeChange(String(v)); }}>
                  <Label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Type</Label>
                  <Select.Trigger>
                    <Select.Value />
                    <Select.Indicator />
                  </Select.Trigger>
                  <Select.Popover>
                    <ListBox>
                      {[{ id: "scan_freq", label: "Scan frequency" }, { id: "sla", label: "SLA" }, { id: "auto_remediate", label: "Auto remediation" }, { id: "maintenance_window", label: "Maintenance window" }, { id: "exclusion", label: "Exclusion" }].map(t => (
                        <ListBox.Item key={t.id} id={t.id} textValue={t.id}>{t.label}<ListBox.ItemIndicator /></ListBox.Item>
                      ))}
                    </ListBox>
                  </Select.Popover>
                </Select>
              </div>
              <div>
                <TextField value={name} onChange={setName}>
                  <Label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Name</Label>
                  <Input required className="mono text-xs w-48" />
                </TextField>
              </div>
            </div>
            {/* Auto-remediate granular controls */}
            {type === "auto_remediate" && (
              <div className="bg-[var(--bg-code)]/50 border border-[var(--border-default)] rounded-md p-3 space-y-3">
                <div className="flex items-center justify-between gap-3">
                  <div>
                    <div className="text-xs font-medium text-text-primary">KEV requires two approvals</div>
                    <div className="text-2xs text-text-secondary">When ON, KEV + risk ≥ threshold needs 2 distinct approvers (pending_approval → scheduled after 2nd)</div>
                  </div>
                  <div className="flex items-center gap-2">
                    <Switch isSelected={kevTwoApprovals} onChange={(v) => setKevTwoApprovals(v)} aria-label="KEV requires two approvals" size="sm">
                      <Switch.Content>
                        <Switch.Control>
                          <Switch.Thumb />
                        </Switch.Control>
                      </Switch.Content>
                    </Switch>
                    <span className="text-xs mono text-text-primary">{kevTwoApprovals ? "ON" : "OFF"}</span>
                  </div>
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
            <TextField value={config} onChange={setConfig} aria-label="Policy config JSON">
              <TextArea rows={6} className={`w-full mono text-xs ${configError ? "border-danger" : ""}`} />
            </TextField>
            {configError && <div className="text-xs text-danger">JSON error: {configError}</div>}
            <span title={canCreate ? "Create a new policy" : `Requires Operator role — you are ${roleLabel}`}>
              <Button variant="primary" loading={creating} disabled={!!configError || !canCreate} type="submit">Create policy</Button>
            </span>
            {!canCreate && <span className="text-2xs text-text-muted ml-2">Requires Operator role — you are {roleLabel}.</span>}
            {msg && <span className="text-xs text-accent ml-2">{msg}</span>}
          </form>
        </Card>

        {/* List */}
        <Card title="Policies" subtitle={`${policies.length} configured`} padding="p-0">
          {policiesLoading ? <div className="p-4 space-y-2">{[...Array(4)].map((_, i) => <Skeleton key={i} />)}</div>
          : policiesError ? <EmptyState title="Could not load policies" description={policiesError} action={<Button variant="primary" onClick={load}>Retry</Button>} />
          : policies.length === 0 ? <EmptyState title="No policies" description="Create one above to control scanning, SLA, and auto-remediation behavior." />
          : (
            <Table variant="secondary">
              <Table.ScrollContainer className="overflow-auto">
                <Table.Content aria-label="Policies">
                  <Table.Header>
                    <Table.Column isRowHeader>Type</Table.Column>
                    <Table.Column>Name</Table.Column>
                    <Table.Column>Config</Table.Column>
                    <Table.Column>Status</Table.Column>
                    <Table.Column></Table.Column>
                  </Table.Header>
                  <Table.Body>
                    {policies.map((p: any) => (
                      <Table.Row key={p.id} id={p.id}>
                        <Table.Cell><span className="mono text-text-secondary">{p.type}</span></Table.Cell>
                        <Table.Cell><span className="text-text-primary font-medium">{p.name}</span></Table.Cell>
                        <Table.Cell>
                          <span className="block truncate mono text-2xs text-text-muted max-w-[250px]" title={JSON.stringify(p.configJson)}>{JSON.stringify(p.configJson)}</span>
                        </Table.Cell>
                        <Table.Cell>
                          {canCreate ? <button onClick={() => toggle(p)} className={`px-2 py-0.5 rounded text-2xs font-mono ${p.enabled ? "bg-accent/10 text-accent" : "bg-[var(--bg-code)] text-text-muted"}`}>{p.enabled ? "ON" : "OFF"}</button> : <span title={`Requires Operator role — you are ${roleLabel}`}><button disabled className={`px-2 py-0.5 rounded text-2xs font-mono cursor-not-allowed opacity-50 ${p.enabled ? "bg-accent/10 text-accent" : "bg-[var(--bg-code)] text-text-muted"}`}>{p.enabled ? "ON" : "OFF"}</button></span>}
                        </Table.Cell>
                        <Table.Cell>{canDelete ? <Button variant="ghost" onClick={() => setPendingDelete({ id: p.id, name: p.name })} className="!text-danger">Delete</Button> : <span title={`Requires SuperAdmin role — you are ${roleLabel}`}><Button variant="ghost" disabled className="!text-danger">Delete</Button></span>}</Table.Cell>
                      </Table.Row>
                    ))}
                  </Table.Body>
                </Table.Content>
              </Table.ScrollContainer>
            </Table>
          )}
        </Card>

        {/* Maintenance Calendar */}
        <MaintenanceCalendar policies={policies} />

        {/* Inline delete confirmation (no native confirm()) */}
        <Modal.Backdrop isOpen={!!pendingDelete} onOpenChange={(open) => { if (!open) setPendingDelete(null); }}>
          <Modal.Container>
            <Modal.Dialog aria-label="Delete policy" className="sm:max-w-sm">
              <Modal.CloseTrigger />
              <Modal.Header>
                <Modal.Heading>Delete policy?</Modal.Heading>
              </Modal.Header>
              <Modal.Body>
                <div className="text-xs text-text-secondary">Delete policy <span className="mono text-text-primary">&ldquo;{pendingDelete?.name}&rdquo;</span>? This cannot be undone.</div>
              </Modal.Body>
              <Modal.Footer>
                <Button variant="secondary" onClick={() => setPendingDelete(null)}>Cancel</Button>
                <Button variant="danger" loading={deleting} onClick={confirmDelete}>Delete</Button>
              </Modal.Footer>
            </Modal.Dialog>
          </Modal.Container>
        </Modal.Backdrop>
      </Content>
    </Shell>
  );
}
