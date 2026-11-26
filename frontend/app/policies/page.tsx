"use client";
import { useEffect, useState } from "react";
import { Plus, RotateCcw, Trash2 } from "lucide-react";
import { Shell, PageHeader, Content } from "../../components/shell";
import { Card, Button, Skeleton, EmptyState } from "../../components/ui";
import { PopupToast } from "../../components/toast";
import { useCapability, useRole, capabilityFor } from "../../components/rbac";
import { unavailableAction, unavailableReason } from "../../lib/unavailable-action";
import MaintenanceCalendar from "../../components/maintenance-calendar";
import {
  Alert,
  AlertDialog,
  Form,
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
import { fetchApi } from "../../components/api";
import { policySummary } from "../../lib/policy-summary";
import { patchPolicyConfig } from "../../lib/policy-config";


// Persisted column widths (localStorage, per table). Loaded once at mount,
// never reset on data fetch.
const POLICIES_COLS_KEY = "vmr-cols:policies:list:v2";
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
  // Per-control capability, from the ONE permission table (PERM_MAP, via
  // `useCapability`): the decision and the "Requires X role" sentence beside it
  // are the same answer, so they cannot drift. This page used to hold
  // `can("create_policy")` / `can("delete_policy")` for the gate and a separate
  // `minRoleFor(...)` for the copy — the same question asked twice, and before
  // that it hard-coded "Requires SuperAdmin role" for `delete_policy` while
  // `can("delete_policy")` is Operator+, so an Operator who COULD delete was
  // told they could not, and a SuperAdmin had no way to tell the copy from the
  // gate.
  //
  // PATCH (the enable/disable Switch) is deliberately gated on `createPolicy`,
  // not on a separate action: policy/routes.ts gives POST, PATCH and DELETE the
  // SAME `requireRole('SuperAdmin','TenantAdmin','Operator')`, so a distinct
  // action name would be a second role map answering a question the table
  // already answers once.
  /* FE-010: `useCapability` now composes the refusal sentence from
     ACTION_LABEL + a CONSEQUENCE, so it names the action and what the action
     would change instead of saying only "Requires Operator role". The
     per-subject consequences below are the part no table can know: enabling or
     deleting a policy affects that policy's scope, not "policies" in general. */
  const { role } = useRole();
  const createPolicy = useCapability("create_policy", "adds a policy that starts applying to every host in the fleet on the next evaluation");
  const deletePolicy = useCapability("delete_policy");
  const canCreate = createPolicy.allowed;
  const canDelete = deletePolicy.allowed;

  function load() {
    setPoliciesLoading(true);
    setPoliciesError("");
    // r.ok check: a 401/500 body must not resolve as an empty policy list.
    fetchApi("/policies")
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
    } else if (newType === "scan_freq") setConfig('{\n  "group": "servers",\n  "cron": "0 2 * * *",\n  "criticality": 3\n}');
    else if (newType === "sla") setConfig('{\n  "kev": "24h", "critical": "7d", "high": "14d", "medium": "30d"\n}');
    else if (newType === "exclusion") setConfig('{\n  "cve": "", "deviceId": "", "reason": "", "expiresAt": ""\n}');
    else setConfig('{\n  "group": "servers",\n  "cron": "0 2 * * 6",\n  "timezone": "UTC",\n  "durationHours": 4,\n  "blackouts": ["2026-08-15", "2026-12-25"]\n}');
  }

  // The config STRING is the single source of truth for the typed fields: they
  // read from it and merge one key back into it. That avoids a second state
  // copy that can disagree with the JSON the operator sees (the existing
  // auto-remediate controls use two-way effects; this is simpler and cannot
  // race). Invalid JSON renders empty fields, and editing is refused by the
  // same `configError` gate as Create.
  function cfgObject(): Record<string, any> {
    try {
      const v = JSON.parse(config);
      return v && typeof v === "object" && !Array.isArray(v) ? v : {};
    } catch { return {}; }
  }
  function patchCfg(patch: Record<string, any>) {
    if (configError) return;
    setConfig(patchPolicyConfig(config, patch));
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
    if (!canCreate) { setMsg(`${createPolicy.reason}.`); return; }
    let cfg; try { cfg = JSON.parse(config); } catch { setMsg("Invalid JSON"); return; }
    // try/catch/finally (users-page pattern): a rejected fetch must surface
    // as a message, never brick the form with creating stuck on.
    setCreating(true);
    try {
      const j = await fetchApi("/policies", { method: "POST", json: { type, name, configJson: cfg } });
      setMsg(`Created ${j.policy.name}`); setName(""); load();
    } catch (err) {
      setMsg(err instanceof Error ? err.message.slice(0, 100) : "Network error — cannot reach API");
    } finally {
      setCreating(false);
    }
  }
  async function toggle(p: any) {
    if (!canCreate) { setMsg(createPolicy.reason); return; }
    try {
      await fetchApi(`/policies/${p.id}`, { method: "PATCH", json: { enabled: !p.enabled } });
      load();
    } catch (err: any) {
      if (err?.status) setMsg(`Toggle failed (${err.status})${err.message ? `: ${String(err.message).slice(0, 100)}` : ""}`);
      else setMsg("Network error — cannot reach API");
    }
  }
  async function confirmDelete() {
    if (!pendingDelete) return;
    if (!canDelete) { setMsg(deletePolicy.reason); setPendingDelete(null); return; }
    const { id, name } = pendingDelete;
    setDeleting(true);
    try {
      await fetchApi(`/policies/${id}`, { method: "DELETE" });
      setMsg(`Deleted "${name}"`); load();
    } catch (err: any) {
      if (err?.status) setMsg(`Delete failed (${err.status})${err.message ? `: ${String(err.message).slice(0, 100)}` : ""}`);
      else setMsg("Network error — cannot reach API");
    } finally {
      setDeleting(false);
      setPendingDelete(null);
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
          <Form onSubmit={create} className="space-y-3">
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
                    <Label className="text-xs font-medium text-text-primary">Risk threshold <span className="mono text-accent ml-1">{riskThreshold}</span></Label>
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
            {type === "scan_freq" && (() => {
              const cfg = cfgObject();
              return (
                <div className="bg-[var(--bg-code)]/50 border border-[var(--border-default)] rounded p-3 space-y-3">
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                    <TextField value={String(cfg.group ?? "")} onChange={(v) => patchCfg({ group: String(v) })} isDisabled={!!configError}>
                      <Label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Group</Label>
                      <Input className="mono text-xs" placeholder="servers" />
                    </TextField>
                    <TextField value={String(cfg.cron ?? "")} onChange={(v) => patchCfg({ cron: String(v) })} isDisabled={!!configError}>
                      <Label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Cron (UTC)</Label>
                      <Input className="mono text-xs" placeholder="0 2 * * *" />
                    </TextField>
                    <TextField
                      value={cfg.criticality == null ? "" : String(cfg.criticality)}
                      onChange={(v) => patchCfg({ criticality: String(v).trim() === "" ? undefined : Number(v) })}
                      isDisabled={!!configError}
                    >
                      <Label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Minimum criticality (1-4)</Label>
                      <Input type="number" min={1} max={4} className="mono text-xs" placeholder="3" />
                    </TextField>
                  </div>
                  <div className="text-2xs text-text-muted">Scans run on this five-field cron; the criticality filter limits which hosts the policy covers. The JSON below stays in sync.</div>
                </div>
              );
            })()}
            {type === "sla" && (() => {
              const cfg = cfgObject();
              const fields: Array<[string, string, string]> = [
                ["kev", "KEV", "24h"],
                ["critical", "Critical", "7d"],
                ["high", "High", "14d"],
                ["medium", "Medium", "30d"],
              ];
              return (
                <div className="bg-[var(--bg-code)]/50 border border-[var(--border-default)] rounded p-3 space-y-3">
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                    {fields.map(([key, label, placeholder]) => (
                      <TextField key={key} value={String(cfg[key] ?? "")} onChange={(v) => patchCfg({ [key]: String(v) })} isDisabled={!!configError}>
                        <Label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">{label}</Label>
                        <Input className="mono text-xs" placeholder={placeholder} />
                      </TextField>
                    ))}
                  </div>
                  <div className="text-2xs text-text-muted">Durations like <span className="mono">24h</span> / <span className="mono">7d</span>. Empty levels fall back to the platform default.</div>
                </div>
              );
            })()}
            {type === "exclusion" && (() => {
              const cfg = cfgObject();
              return (
                <div className="bg-[var(--bg-code)]/50 border border-[var(--border-default)] rounded p-3 space-y-3">
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <TextField value={String(cfg.cve ?? "")} onChange={(v) => patchCfg({ cve: String(v) })} isDisabled={!!configError}>
                      <Label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">CVE</Label>
                      <Input className="mono text-xs" placeholder="CVE-2026-12345" />
                    </TextField>
                    <TextField value={String(cfg.deviceId ?? "")} onChange={(v) => patchCfg({ deviceId: String(v) })} isDisabled={!!configError}>
                      <Label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Device ID</Label>
                      <Input className="mono text-xs" placeholder="device id (blank = whole fleet)" />
                    </TextField>
                    <TextField value={String(cfg.reason ?? "")} onChange={(v) => patchCfg({ reason: String(v) })} isDisabled={!!configError}>
                      <Label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Reason</Label>
                      <Input className="mono text-xs" placeholder="compensating control / backport" />
                    </TextField>
                    <TextField value={String(cfg.expiresAt ?? "")} onChange={(v) => patchCfg({ expiresAt: String(v) })} isDisabled={!!configError}>
                      <Label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Expires (YYYY-MM-DD)</Label>
                      <Input className="mono text-xs" placeholder="2026-12-31" />
                    </TextField>
                  </div>
                  <div className="text-2xs text-text-muted">An exclusion suppresses matching findings until it expires; it is still audited.</div>
                </div>
              );
            })()}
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
            {/* FE-010, BOTH halves of the rule, and the second one is the
                half that only shows up in the rendered tree.

                It used to be `Tooltip.Trigger > span > Button`: a HeroUI
                role="button" div wrapped around a real button, so two focus
                stops and a phantom one that activated nothing.

                Making the Button the Tooltip's own trigger (rule 1) fixes the
                nesting and BREAKS the explanation the moment the button is
                disabled — a disabled <button> fires no pointer event and takes
                no focus, so HeroUI never opens the tooltip it is the trigger
                for. A reader who is refused Create policy was shown a greyed
                out button and a sentence on screen that no keyboard could
                reach. So the disabled branch is `unavailableAction`: a real
                disabled control beside ONE named, focusable reason target. */}
            {canCreate ? (
              <Tooltip>
                <Button variant="primary" loading={creating} disabled={!!configError} type="submit"><Plus size={14} className="shrink-0" />Create policy</Button>
                <Tooltip.Content>Create a new policy</Tooltip.Content>
              </Tooltip>
            ) : (
              unavailableAction({
                label: "Create policy",
                reason: createPolicy,
                variant: "primary",
                icon: <Plus size={14} className="shrink-0" />,
              })
            )}
            {configError && canCreate && <span className="text-2xs text-text-muted ml-2">Create policy: fix the JSON above — it does not parse, so there is nothing to save yet.</span>}
            {!canCreate && <span className="text-2xs text-text-muted ml-2">{createPolicy.reason}</span>}
          </Form>
        </Card>
        <PopupToast message={msg} onClose={() => setMsg("")} />

        {/* List */}
        <Card title="Policies" subtitle={`${policies.length} configured`} padding="p-0">
          {policiesLoading ? <div className="p-4 space-y-2">{[...Array(4)].map((_, i) => <Skeleton key={i} />)}</div>
          : policiesError ? <EmptyState title="Could not load policies" description={policiesError} action={<Button variant="primary" onClick={load}><RotateCcw size={14} className="shrink-0" />Retry</Button>} />
          : policies.length === 0 ? <EmptyState title="No policies" description="Create one above to control scanning, SLA, and auto-remediation behavior." />
          : (
            <Table>
                <Table.ResizableContainer onResizeEnd={(widths) => saveColWidths(widths)}>
                <Table.Content aria-label="Policies" sortDescriptor={sortDescriptor} onSortChange={handleSortChange}>
                  <Table.Header>
                    <Table.Column isRowHeader id="type" allowsSorting defaultWidth={colWidths.type ?? "1fr"} minWidth={120}>
                      {({sortDirection}) => (
                        <><Table.SortableColumnHeader sortDirection={sortDirection}>Type</Table.SortableColumnHeader><Table.ColumnResizer /></>
                      )}
                    </Table.Column>
                    <Table.Column id="name" allowsSorting defaultWidth={colWidths.name ?? "1fr"} minWidth={120}>
                      {({sortDirection}) => (
                        <><Table.SortableColumnHeader sortDirection={sortDirection}>Name</Table.SortableColumnHeader><Table.ColumnResizer /></>
                      )}
                    </Table.Column>
                    <Table.Column id="config" defaultWidth={colWidths.config ?? "2fr"} minWidth={150}>
                      Config
                      <Table.ColumnResizer />
                    </Table.Column>
                    <Table.Column id="status" defaultWidth={colWidths.status ?? "1fr"} minWidth={80}>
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
                          {/* Human summary; the raw config is one hover away.
                              The old cell printed JSON.stringify(config) and
                              cut it at 250px, so the tail that made the row
                              specific was exactly what was hidden. */}
                          <Tooltip>
                            <Tooltip.Trigger>
                              <span className="block truncate text-xs text-text-secondary max-w-[250px]">
                                {policySummary(String(p.type), p.configJson)}
                              </span>
                            </Tooltip.Trigger>
                            <Tooltip.Content>
                              <pre className="mono text-2xs whitespace-pre-wrap max-w-[420px]">{JSON.stringify(p.configJson, null, 2)}</pre>
                            </Tooltip.Content>
                          </Tooltip>
                        </Table.Cell>
                        <Table.Cell>
                          {canCreate ? <Switch isSelected={p.enabled} onChange={() => toggle(p)} isDisabled={!canCreate} aria-label={`Toggle policy ${p.name}`} size="sm">
                            <Switch.Content><Switch.Control><Switch.Thumb /></Switch.Control></Switch.Content>
                          </Switch> : (
                            /* A disabled Switch leaves the tab order entirely, so
                               the explanation needs a target of its own. It is a
                               SIBLING of the switch (never an ancestor), and
                               `unavailableReason` is the one place that
                               "tell me more" affordance is built. The reason
                               names the POLICY, which the switch's own
                               aria-label already says and this no longer
                               repeats. */
                            <span className="inline-flex items-center gap-1.5">
                              <Switch isSelected={p.enabled} onChange={() => toggle(p)} isDisabled aria-label={`Toggle policy ${p.name}`} size="sm">
                                <Switch.Content><Switch.Control><Switch.Thumb /></Switch.Control></Switch.Content>
                              </Switch>
                              {unavailableReason(`Enable or disable policy ${p.name}`, createPolicy.reason)}
                            </span>
                          )}
                        </Table.Cell>
                        <Table.Cell>{canDelete
                          ? <Button variant="ghost" aria-label={`Delete policy ${p.name}`} onClick={() => setPendingDelete({ id: p.id, name: p.name })} className="!text-danger"><Trash2 size={14} className="shrink-0" /></Button>
                          : unavailableAction({
                              label: "Delete policy",
                              subject: p.name,
                              reason: capabilityFor(role, "delete_policy", `removes "${p.name}", so the fleet stops obeying it on the next evaluation`),
                              variant: "ghost",
                              iconOnly: true,
                              icon: <Trash2 size={14} className="shrink-0" />,
                            })}</Table.Cell>
                      </Table.Row>
                    ))}
                  </Table.Body>
                </Table.Content>
                </Table.ResizableContainer>
            </Table>
          )}
        </Card>

        {/* Maintenance Calendar */}
        <MaintenanceCalendar policies={policies} />

        {/* Inline delete confirmation (no native confirm()) */}
        <AlertDialog.Backdrop isOpen={!!pendingDelete} onOpenChange={(open) => { if (!open) setPendingDelete(null); }} isDismissable={false}>
          <AlertDialog.Container>
            <AlertDialog.Dialog aria-label="Delete policy" className="sm:max-w-sm">
              <AlertDialog.Header className="items-center text-center">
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
