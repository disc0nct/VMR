"use client";
import { useEffect, useState } from "react";
import { Plus, RotateCcw, Trash2 } from "lucide-react";
import { Shell, PageHeader, Content } from "../../components/shell";
import { Card, Button, Skeleton, EmptyState } from "../../components/ui";
import { PopupToast } from "../../components/toast";
import { useRole } from "../../components/rbac";
import MaintenanceCalendar from "../../components/maintenance-calendar";
import {
  Alert,
  AlertDialog,
  Chip,
  Input,
  Label,
  ListBox,
  Select,
  Slider,
  Switch,
  Table,
  TextArea,
  TextField,
  Tooltip,
} from "@heroui/react";
import type { SortDescriptor } from "@heroui/react";

const API = process.env.NEXT_PUBLIC_API_URL || "http://localhost:3001/api/v1";

// Persisted column widths (localStorage, per table). Loaded once at mount,
// never reset on data fetch.
const POLICIES_COLS_KEY = "vmr-cols:policies:list";
function loadColWidths(): Record<string, number> {
  try {
    const raw = typeof window !== "undefined" ? window.localStorage.getItem(POLICIES_COLS_KEY) : null;
    if (raw) {
      const parsed = JSON.parse(raw) as Record<string, unknown>;
      const out: Record<string, number> = {};
      for (const k of Object.keys(parsed)) {
        const v = parsed[k];
        if (typeof v === "number" && Number.isFinite(v)) out[k] = v;
      }
      return out;
    }
  } catch {}
  return {};
}
function saveColWidths(widths: ReadonlyMap<unknown, unknown>) {
  try {
    const out: Record<string, number> = {};
    widths.forEach((v, k) => {
      const n = typeof v === "number" ? v : Number(v);
      if (Number.isFinite(n)) out[String(k)] = n;
    });
    window.localStorage.setItem(POLICIES_COLS_KEY, JSON.stringify(out));
  } catch {}
}

// Numeric/date-aware cell comparator: numbers numerically, ISO dates by time,
// everything else with localeCompare.
function compareCells(a: unknown, b: unknown): number {
  if (a == null && b == null) return 0;
  if (a == null) return -1;
  if (b == null) return 1;
  if (typeof a === "number" && typeof b === "number") return a - b;
  const sa = String(a);
  const sb = String(b);
  const ta = Date.parse(sa);
  const tb = Date.parse(sb);
  if (!Number.isNaN(ta) && !Number.isNaN(tb)) return ta - tb;
  return sa.localeCompare(sb);
}

export default function PoliciesPage() {
  const [policies, setPolicies] = useState<any[]>([]);
  const [msg, setMsg] = useState("");
  const [type, setType] = useState("maintenance_window");
  const [name, setName] = useState("");
  const [config, setConfig] = useState('{\n  "group": "servers",\n  "cron": "0 2 * * 6",\n  "timezone": "UTC",\n  "durationHours": 4,\n  "blackouts": []\n}');
  const [creating, setCreating] = useState(false);
  const [configError, setConfigError] = useState<string | null>(null);
  // auto_remediate granular controls
  const [kevTwoApprovals, setKevTwoApprovals] = useState(true);
  const [riskThreshold, setRiskThreshold] = useState(90);
  const [policiesLoading, setPoliciesLoading] = useState(true);
  const [policiesError, setPoliciesError] = useState("");
  const [pendingDelete, setPendingDelete] = useState<{ id: string; name: string } | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [colWidths] = useState<Record<string, number>>(loadColWidths);
  const [sortDescriptor, setSortDescriptor] = useState<SortDescriptor | undefined>(undefined);
  function handleSortChange(d: SortDescriptor) {
    // Third click on the same column clears back to default order.
    setSortDescriptor((prev) => (prev && prev.column === d.column && prev.direction === "descending" ? undefined : d));
  }
  const { can, role } = useRole();
  const canCreate = can("create_policy");
  const canDelete = can("delete_policy");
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

  const policySortGetters: Record<string, (p: any) => unknown> = {
    type: (p: any) => p.type,
    name: (p: any) => p.name,
  };
  const policySortGetter = sortDescriptor ? policySortGetters[String(sortDescriptor.column)] : undefined;
  const policySortDir = sortDescriptor?.direction;
  const sortedPolicies = policySortGetter && policySortDir
    ? [...policies].sort((a, b) => {
        const c = compareCells(policySortGetter(a), policySortGetter(b));
        return policySortDir === "descending" ? -c : c;
      })
    : policies;

  return (
    <Shell active="/policies">
      <PageHeader title="Policies" subtitle="Scan frequency, SLA, maintenance windows, auto-remediation" />
      <Content>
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
              <div className="bg-[var(--bg-code)]/50 border border-[var(--border-default)] rounded p-3 space-y-3">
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
                  <Slider aria-label="Risk threshold" minValue={0} maxValue={100} step={1} value={riskThreshold}
                    onChange={(v) => setRiskThreshold(Array.isArray(v) ? v[0] : v)} className="w-full mt-1">
                    <Slider.Track>
                      <Slider.Fill />
                      <Slider.Thumb />
                    </Slider.Track>
                  </Slider>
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
            {configError && (
              <Alert status="danger">
                <Alert.Indicator />
                <Alert.Content>
                  <Alert.Description className="text-xs">JSON error: {configError}</Alert.Description>
                </Alert.Content>
              </Alert>
            )}
            <Tooltip>
              <Tooltip.Trigger>
                <span>
                  <Button variant="primary" loading={creating} disabled={!!configError || !canCreate} type="submit"><Plus size={14} className="shrink-0" />Create policy</Button>
                </span>
              </Tooltip.Trigger>
              <Tooltip.Content>{canCreate ? "Create a new policy" : `Requires Operator role — you are ${roleLabel}`}</Tooltip.Content>
            </Tooltip>
            {!canCreate && <span className="text-2xs text-text-muted ml-2">Requires Operator role — you are {roleLabel}.</span>}
          </form>
        </Card>
        <PopupToast message={msg} onClose={() => setMsg("")} />

        {/* List */}
        <Card title="Policies" subtitle={`${policies.length} configured`} padding="p-0">
          {policiesLoading ? <div className="p-4 space-y-2">{[...Array(4)].map((_, i) => <Skeleton key={i} />)}</div>
          : policiesError ? <EmptyState title="Could not load policies" description={policiesError} action={<Button variant="primary" onClick={load}><RotateCcw size={14} className="shrink-0" />Retry</Button>} />
          : policies.length === 0 ? <EmptyState title="No policies" description="Create one above to control scanning, SLA, and auto-remediation behavior." />
          : (
            <Table>
              <Table.ScrollContainer className="overflow-auto">
                <Table.ResizableContainer onResizeEnd={(widths) => saveColWidths(widths)}>
                <Table.Content aria-label="Policies" sortDescriptor={sortDescriptor} onSortChange={handleSortChange}>
                  <Table.Header>
                    <Table.Column isRowHeader id="type" allowsSorting defaultWidth={colWidths.type ?? 170} minWidth={120}>
                      {({sortDirection}) => (
                        <><Table.SortableColumnHeader sortDirection={sortDirection}>Type</Table.SortableColumnHeader><Table.ColumnResizer /></>
                      )}
                    </Table.Column>
                    <Table.Column id="name" allowsSorting defaultWidth={colWidths.name ?? 180} minWidth={120}>
                      {({sortDirection}) => (
                        <><Table.SortableColumnHeader sortDirection={sortDirection}>Name</Table.SortableColumnHeader><Table.ColumnResizer /></>
                      )}
                    </Table.Column>
                    <Table.Column id="config" defaultWidth={colWidths.config ?? 250} minWidth={150}>
                      Config
                      <Table.ColumnResizer />
                    </Table.Column>
                    <Table.Column id="status" defaultWidth={colWidths.status ?? 110} minWidth={80}>
                      Status
                      <Table.ColumnResizer />
                    </Table.Column>
                    <Table.Column></Table.Column>
                  </Table.Header>
                  <Table.Body>
                    {sortedPolicies.map((p: any) => (
                      <Table.Row key={p.id} id={p.id}>
                        <Table.Cell><span className="mono text-text-secondary whitespace-nowrap">{{ scan_freq: "Scan frequency", sla: "SLA", auto_remediate: "Auto remediation", maintenance_window: "Maintenance window", exclusion: "Exclusion" }[String(p.type)] || String(p.type).replace(/_/g, " ")}</span></Table.Cell>
                        <Table.Cell><span className="text-text-primary font-medium">{p.name}</span></Table.Cell>
                        <Table.Cell>
                          <span className="block truncate mono text-2xs text-text-muted max-w-[250px]">{JSON.stringify(p.configJson)}</span>
                        </Table.Cell>
                        <Table.Cell>
                          {canCreate ? <Switch isSelected={p.enabled} onChange={() => toggle(p)} isDisabled={!canCreate} aria-label={`Toggle policy ${p.name}`} size="sm">
                            <Switch.Content><Switch.Control><Switch.Thumb /></Switch.Control></Switch.Content>
                          </Switch> : <Tooltip><Tooltip.Trigger><span><Switch isSelected={p.enabled} onChange={() => toggle(p)} isDisabled={!canCreate} aria-label={`Toggle policy ${p.name}`} size="sm">
                            <Switch.Content><Switch.Control><Switch.Thumb /></Switch.Control></Switch.Content>
                          </Switch></span></Tooltip.Trigger><Tooltip.Content>{`Requires Operator role — you are ${roleLabel}`}</Tooltip.Content></Tooltip>}
                        </Table.Cell>
                        <Table.Cell>{canDelete ? <Button variant="ghost" aria-label="Delete" onClick={() => setPendingDelete({ id: p.id, name: p.name })} className="!text-danger"><Trash2 size={14} className="shrink-0" /></Button> : <Tooltip><Tooltip.Trigger><span><Button variant="ghost" aria-label="Delete" disabled className="!text-danger"><Trash2 size={14} className="shrink-0" /></Button></span></Tooltip.Trigger><Tooltip.Content>{`Requires SuperAdmin role — you are ${roleLabel}`}</Tooltip.Content></Tooltip>}</Table.Cell>
                      </Table.Row>
                    ))}
                  </Table.Body>
                </Table.Content>
                </Table.ResizableContainer>
              </Table.ScrollContainer>
            </Table>
          )}
        </Card>

        {/* Maintenance Calendar */}
        <MaintenanceCalendar policies={policies} />

        {/* Inline delete confirmation (no native confirm()) */}
        <AlertDialog.Backdrop isOpen={!!pendingDelete} onOpenChange={(open) => { if (!open) setPendingDelete(null); }} isDismissable={false}>
          <AlertDialog.Container>
            <AlertDialog.Dialog aria-label="Delete policy" className="sm:max-w-sm">
              <AlertDialog.Header>
                <AlertDialog.Icon status="danger" />
                <AlertDialog.Heading>Delete policy?</AlertDialog.Heading>
              </AlertDialog.Header>
              <AlertDialog.Body>
                <div className="text-xs text-text-secondary">Delete policy <span className="mono text-text-primary">&ldquo;{pendingDelete?.name}&rdquo;</span>? This cannot be undone.</div>
              </AlertDialog.Body>
              <AlertDialog.Footer>
                <Button variant="secondary" onPress={() => setPendingDelete(null)}>Cancel</Button>
                <Button variant="danger" loading={deleting} onPress={confirmDelete}><Trash2 size={14} className="shrink-0" />Delete</Button>
              </AlertDialog.Footer>
            </AlertDialog.Dialog>
          </AlertDialog.Container>
        </AlertDialog.Backdrop>
      </Content>
    </Shell>
  );
}
