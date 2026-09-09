"use client";
import { useCallback, useEffect, useMemo, useState, Suspense } from "react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Download, FilePlus2, RefreshCw, RotateCcw } from "lucide-react";
import { Alert, Chip, ListBox, Select, Skeleton, Table, Tooltip } from "@heroui/react";
import type { SortDescriptor } from "@heroui/react";
import { Shell, PageHeader, Content } from "../../components/shell";
import { Button, Card, EmptyState, Meter, Stat, RefreshButton } from "../../components/ui";
import { useAuth, authHeaders } from "../../components/auth";
import { useRole } from "../../components/rbac";
import { timeAgo, prettyOs } from "../../components/format";
import {
  EolExceptionModal,
  EOL_STATES,
  EOL_STATE_META,
  EOL_DATE_STATES,
  exceptionStateLabel,
  eolDateFromDaysSince,
} from "../../components/eol-exception-modal";

const API = (process.env.NEXT_PUBLIC_API_URL || "http://localhost:3001/api/v1").replace(/\/$/, "");

// Default inventory scope: hosts past or near end of life. ?state= can narrow
// to any of the 6 lifecycle states (deep links like /eol?state=eol).
const INVENTORY_STATES = ["eol", "approaching_eol", "eol_grace"];

// Lifecycle-state chip colors (HeroUI semantic palette): the same 6-state
// vocabulary EOL_STATE_META covers, mapped to Chip colors for the table.
const EOL_STATE_CHIP_COLOR: Record<string, "success" | "warning" | "danger" | "accent" | "default"> = {
  eol: "danger",
  approaching_eol: "warning",
  eol_grace: "warning",
  extended_support: "accent",
  supported: "success",
  unknown: "default",
};

// Module-level (stable identity), same shape as findings/page.tsx: applies
// ?state= on mount AND on same-route query changes. Must live outside the page
// component — a nested component would remount every render.
function QueryReader({ onParams }: { onParams: (p: URLSearchParams) => void }) {
  const sp = useSearchParams();
  useEffect(() => { onParams(sp); }, [sp, onParams]);
  return null;
}

function ErrorState({ message, onRetry }: { message: string; onRetry: () => void }) {
  return (
    <div role="alert" className="border border-vermilion/30 bg-vermilion/5 rounded-lg p-6 my-2 flex flex-col items-center justify-center text-center gap-2">
      <span className="w-9 h-9 rounded-full bg-vermilion/10 border border-vermilion/30 flex items-center justify-center text-vermilion text-lg leading-none" aria-hidden>!</span>
      <p className="mono text-xs text-text-secondary max-w-sm">{message}</p>
      <div className="pt-1"><Button variant="secondary" onPress={onRetry}><RotateCcw size={14} className="shrink-0" />Retry</Button></div>
    </div>
  );
}

// Persisted column widths (localStorage, per table). Loaded once at mount,
// never reset on data fetch.
const EOL_COLS_KEY = "vmr-cols:eol:inventory:v2";
function loadColWidths(): Record<string, number> {
  try {
    const raw = typeof window !== "undefined" ? window.localStorage.getItem(EOL_COLS_KEY) : null;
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
    window.localStorage.setItem(EOL_COLS_KEY, JSON.stringify(out));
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

/* Lifecycle-state badge → HeroUI Chip. Same label vocabulary as
   EolStateBadge/EOL_STATE_META (shared component, not edited here); the
   unknown-state fallback keeps identical wording. */
function EolStateChip({ state }: { state: string | null | undefined }) {
  const meta = (state && EOL_STATE_META[state]) || EOL_STATE_META.unknown;
  return (
    <Chip color={EOL_STATE_CHIP_COLOR[state || "unknown"] || "default"} variant="soft" size="sm" className="font-mono text-2xs">
      {meta.label}
    </Chip>
  );
}

export default function EolPage() {
  const auth = useAuth();
  const { can } = useRole();
  const canApprove = can("approve"); // Operator+ — matches backend WRITE_ROLES for exceptions

  const [summary, setSummary] = useState<any>(null);
  const [devices, setDevices] = useState<any[]>([]);
  const [exceptions, setExceptions] = useState<any[]>([]);
  const [feed, setFeed] = useState<any>(null);
  const [horizons, setHorizons] = useState<{ d90: any[]; d180: any[]; d365: any[] }>({ d90: [], d180: [], d365: [] });
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState("");
  const [refreshing, setRefreshing] = useState(false);
  const [stateFilter, setStateFilter] = useState("");
  const [modalDevice, setModalDevice] = useState<any | null>(null);
  const [toast, setToast] = useState("");
  const [approvePendingId, setApprovePendingId] = useState<string | null>(null);
  const [colWidths] = useState<Record<string, number>>(loadColWidths);
  const [sortDescriptor, setSortDescriptor] = useState<SortDescriptor | undefined>(undefined);
  function handleSortChange(d: SortDescriptor) {
    // Third click on the same column clears back to default order.
    setSortDescriptor((prev) => (prev && prev.column === d.column && prev.direction === "descending" ? undefined : d));
  }

  // ?state= deep link (nav + device cards + reports): whitelist the 6 lifecycle
  // states, anything else is ignored rather than guessing.
  const applyParams = useCallback((p: URLSearchParams) => {
    const st = p.get("state");
    if (st && EOL_STATES.includes(st)) setStateFilter((cur) => (cur === st ? cur : st));
  }, []);

  const loadAll = useCallback((manual = false) => {
    if (auth.loaded && !auth.user) return;
    setLoadError("");
    if (manual) setRefreshing(true);
    let done = 0;
    const finish = () => { done++; if (done >= 7) { setLoading(false); setRefreshing(false); } };
    const markFail = () => setLoadError("Failed to load lifecycle data. Check the API and retry.");
    const H = authHeaders();
    // Exceptions 403 for Auditor/Viewer (backend: Analyst+ read) — auxiliary
    // data, so its failure clears the strip silently instead of failing the page.
    fetch(`${API}/lifecycle/summary`, { headers: H }).then(r => { if (!r.ok) throw new Error(String(r.status)); return r.json(); }).then(setSummary).catch(markFail).finally(finish);
    fetch(`${API}/devices`, { headers: H }).then(r => { if (!r.ok) throw new Error(String(r.status)); return r.json(); }).then(d => setDevices(d.devices || [])).catch(markFail).finally(finish);
    fetch(`${API}/lifecycle/horizons?within=90`, { headers: H }).then(r => { if (!r.ok) throw new Error(String(r.status)); return r.json(); }).then(d => setHorizons(s => ({ ...s, d90: Array.isArray(d) ? d : [] }))).catch(markFail).finally(finish);
    fetch(`${API}/lifecycle/horizons?within=180`, { headers: H }).then(r => { if (!r.ok) throw new Error(String(r.status)); return r.json(); }).then(d => setHorizons(s => ({ ...s, d180: Array.isArray(d) ? d : [] }))).catch(markFail).finally(finish);
    fetch(`${API}/lifecycle/horizons?within=365`, { headers: H }).then(r => { if (!r.ok) throw new Error(String(r.status)); return r.json(); }).then(d => setHorizons(s => ({ ...s, d365: Array.isArray(d) ? d : [] }))).catch(markFail).finally(finish);
    fetch(`${API}/lifecycle/exceptions`, { headers: H }).then(r => { if (!r.ok) throw new Error(String(r.status)); return r.json(); }).then(d => setExceptions(d.exceptions || [])).catch(() => setExceptions([])).finally(finish);
    // Feed freshness is auxiliary: a 503 (DB down) clears the strip silently.
    fetch(`${API}/lifecycle/feed`, { headers: H }).then(r => { if (!r.ok) throw new Error(String(r.status)); return r.json(); }).then(setFeed).catch(() => setFeed(null)).finally(finish);
  }, [auth.loaded, auth.user]);

  useEffect(() => {
    if (!auth.loaded) return;
    if (!auth.user) return;
    loadAll();
  }, [auth.loaded, auth.user, loadAll]);

  // id -> hostname map (pending strip + exception rows show host names)
  const hostById: Record<string, string> = {};
  for (const d of devices) hostById[d.id] = d.hostname;

  // deviceId -> real EOL date from the horizons windows (approaching_eol hosts
  // have daysSinceEol 0, so the derived date would be a false "EOL <today>";
  // horizons rows carry the true release eolDate instead).
  const eolDateByDevice = useMemo(() => {
    const m: Record<string, string> = {};
    for (const band of [horizons.d90, horizons.d180, horizons.d365]) {
      for (const r of band || []) m[r.deviceId] = r.eolDate;
    }
    return m;
  }, [horizons]);

  // The single display rule for the EOL date column/cell: post-EOL states use
  // the derived date; approaching_eol joins the horizons data; anything else
  // (supported/unknown) has no meaningful date and shows empty.
  function eolDateCell(d: any): string | null {
    const st = d.lifecycle?.state;
    if (EOL_DATE_STATES.includes(st)) return eolDateFromDaysSince(d.lifecycle?.daysSinceEol);
    if (st === "approaching_eol") return eolDateByDevice[d.id] || null;
    return null;
  }

  // Active exception per device (exceptionView rows carry an `active` flag)
  const activeExcByDevice = useMemo(() => {
    const m: Record<string, any> = {};
    for (const e of exceptions) { if (e.active) m[e.deviceId] = e; }
    return m;
  }, [exceptions]);

  // Pending approvals: accepted-risk recorded but quorum not met (a second
  // distinct approver must confirm). Expired rows are history, never pending.
  const pendingApprovals = useMemo(
    () => exceptions.filter(e => e.state === "accepted-risk" && !e.active && !e.expired),
    [exceptions]
  );

  const rows = useMemo(() => {
    const base = stateFilter
      ? devices.filter((d: any) => d.lifecycle?.state === stateFilter)
      : devices.filter((d: any) => INVENTORY_STATES.includes(d.lifecycle?.state));
    // worst first: most days past EOL on top
    return [...base].sort((a: any, b: any) => (b.lifecycle?.daysSinceEol ?? -1) - (a.lifecycle?.daysSinceEol ?? -1));
  }, [devices, stateFilter]);

  // Client-side sorting over the full filtered array (default order above is
  // worst-first; clearing the sort restores it).
  const eolSortGetters: Record<string, (d: any) => unknown> = {
    host: (d: any) => d.hostname,
    state: (d: any) => d.lifecycle?.state,
    eolDate: (d: any) => eolDateCell(d),
  };
  const eolSortGetter = sortDescriptor ? eolSortGetters[String(sortDescriptor.column)] : undefined;
  const eolSortDir = sortDescriptor?.direction;
  const sortedRows = eolSortGetter && eolSortDir
    ? [...rows].sort((a, b) => {
        const c = compareCells(eolSortGetter(a), eolSortGetter(b));
        return eolSortDir === "descending" ? -c : c;
      })
    : rows;

  function showToast(msg: string) {
    setToast(msg);
    setTimeout(() => setToast(""), 6000);
  }

  async function handleApprove(exc: any) {
    if (approvePendingId) return;
    setApprovePendingId(exc.id);
    const t = typeof window !== "undefined" ? localStorage.getItem("vmr_token") : null;
    try {
      const res = await fetch(`${API}/lifecycle/exceptions/${exc.id}/approve`, {
        method: "POST",
        headers: { "Content-Type": "application/json", ...(t ? { Authorization: `Bearer ${t}` } : {}) },
      });
      const j = await res.json().catch(() => ({}));
      if (!res.ok) {
        if (res.status === 403 && String(j.error || "").includes("quorum")) {
          showToast("A second approver must confirm this exception — the person who recorded it cannot approve it alone.");
        } else if (res.status === 409) {
          showToast("Failed: this exception has expired — request a new one for the device.");
        } else {
          showToast(`Failed: ${typeof j.error === "string" ? j.error : JSON.stringify(j.error || res.status).slice(0, 120)}`);
        }
      } else {
        const host = hostById[exc.deviceId] || exc.deviceId;
        showToast(j.exception?.active
          ? `Exception for ${host} approved — it is now active and covers the device.`
          : `Exception for ${host} approved — recorded, still waiting on quorum.`);
        loadAll();
      }
    } catch (e: any) {
      showToast(`Failed: ${String(e?.message || e).slice(0, 120)}`);
    } finally {
      setApprovePendingId(null);
    }
  }

  function handleExceptionDone(exception: any) {
    const host = modalDevice ? (modalDevice.hostname || modalDevice.id) : "";
    setModalDevice(null);
    if (exception && exception.active) {
      showToast(`Exception recorded for ${host} — it is active until ${new Date(exception.expiresAt).toLocaleDateString()}.`);
    } else {
      showToast(`Exception recorded for ${host} — a second approver must confirm it before it takes effect.`);
    }
    loadAll();
  }

  // The audit artifact: what the table shows is exactly what gets exported.
  // KEV tallies come from a lazy findings fetch at export time (the dashboard
  // fetches /findings wholesale too — rows carry vulnerability.kev and
  // deviceId, per vuln/routes.ts GET / include). If the fetch fails the cell
  // is an honest empty string, never a fabricated 0.
  async function exportCsv() {
    const esc = (v: any) => { const s = v == null ? "" : String(v); return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s; };
    const header = "host,os,osBuild,state,eolDate,daysPastEol,kevCount,exceptionState,exceptionExpiry,owner";
    let kevByDevice: Record<string, number> | null = null;
    try {
      const res = await fetch(`${API}/findings`, { headers: authHeaders() });
      if (res.ok) {
        const j = await res.json();
        const tally: Record<string, number> = {};
        for (const f of j.findings || []) {
          if (f?.vulnerability?.kev !== true) continue;
          const id = String(f.deviceId ?? "");
          tally[id] = (tally[id] || 0) + 1;
        }
        kevByDevice = tally;
      }
    } catch {}
    const lines = sortedRows.map((d: any) => {
      const exc = activeExcByDevice[d.id];
      const kevCount = kevByDevice ? (kevByDevice[d.id] || 0) : "";
      return [
        d.hostname, d.os, d.lifecycle?.osBuild ?? "", d.lifecycle?.state ?? "unknown",
        eolDateCell(d) ?? "", d.lifecycle?.daysSinceEol ?? "",
        kevCount,
        exc ? exc.state : "", exc ? exc.expiresAt : "", exc?.owner ?? "",
      ].map(esc).join(",");
    });
    const blob = new Blob([[header, ...lines].join("\n")], { type: "text/csv" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `eol-inventory-${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  }

  const byState = summary?.byState || {};
  const fleetPctEol = Number(summary?.fleetPctEol ?? 0);
  const coverage = Number(summary?.exceptionCoverage ?? 0);

  // Horizon bands from the three parallel window calls, de-duplicated across
  // bands so a host appears once (windows are cumulative server-side).
  const bands = [
    { title: "Next 90 days", rows: horizons.d90, tone: "danger" as const },
    { title: "91–180 days", rows: horizons.d180.filter((r: any) => r.daysLeft > 90), tone: "warning" as const },
    { title: "181–365 days", rows: horizons.d365.filter((r: any) => r.daysLeft > 180), tone: "neutral" as const },
  ];

  return (
    <Shell active="/eol">
      <PageHeader
        title="Lifecycle"
        subtitle="OS end-of-life posture — which hosts are past vendor support, what expires next, and which exceptions cover the gap"
      />
      <Content>
        {/* Feed freshness: null-safe — a 503/failed fetch renders nothing. */}
        {feed && (
          <div className="mono text-xs text-text-muted">
            Lifecycle data as of {feed.updatedAt ? new Date(feed.updatedAt).toLocaleDateString() : "never synced"} · {feed.rows ?? 0} releases
          </div>
        )}
        {feed && (!feed.updatedAt || Number.isNaN(new Date(feed.updatedAt).getTime()) || Date.now() - new Date(feed.updatedAt).getTime() > 14 * 86400000) && (
          <div className="mono text-xs text-amber-600 dark:text-amber-400" role="status">
            Lifecycle dates may be stale — last successful sync {feed.updatedAt && !Number.isNaN(new Date(feed.updatedAt).getTime()) ? new Date(feed.updatedAt).toLocaleDateString() : "never"}.
          </div>
        )}
        <Suspense fallback={null}>
          <QueryReader onParams={applyParams} />
        </Suspense>

        {loadError && !loading && <ErrorState message={loadError} onRetry={() => { setLoading(true); loadAll(); }} />}

        {/* Summary stat row */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
          {loading ? (<><Skeleton className="h-[76px]" /><Skeleton className="h-[76px]" /><Skeleton className="h-[76px]" /><Skeleton className="h-[76px]" /></>) : (
            <>
              <Stat label="Fleet % EOL" value={`${fleetPctEol}%`} accent={fleetPctEol > 0 ? "danger" : "default"}
                sub={`${byState.eol ?? 0} of ${devices.length} hosts past end of life`}
                meter={<Meter pct={fleetPctEol} color="#ef4444" label={`${fleetPctEol}% of the fleet is past end of life`} />} />
              <Stat label="Mean days past EOL" value={Number(summary?.meanDaysPastEol ?? 0)} accent={(summary?.meanDaysPastEol ?? 0) > 0 ? "warning" : "default"}
                sub="average time beyond vendor support for EOL hosts" />
              <Stat label="KEV on EOL" value={summary?.kevOnEol ?? 0} accent={(summary?.kevOnEol ?? 0) > 0 ? "danger" : "accent"}
                sub={(summary?.kevOnEol ?? 0) > 0 ? "open known-exploited findings on EOL hosts" : "no known-exploited findings on EOL hosts"} />
              <Stat label="Exception coverage" value={`${Math.round(coverage * 100)}%`} accent="accent"
                sub="EOL hosts with an active, unexpired exception"
                meter={<Meter pct={coverage * 100} color="#14b8a6" label={`${Math.round(coverage * 100)}% of EOL hosts covered by an active exception`} />} />
            </>
          )}
        </div>

        {/* Pending approvals — accepted-risk requests waiting on a second approver */}
        {pendingApprovals.length > 0 && (
          <Card title="Pending approvals" subtitle="Accepted-risk exceptions need a second, different approver before they take effect" padding="p-3">
            <div className="space-y-1.5">
              {pendingApprovals.map((e: any) => (
                <div key={e.id} className="flex items-center justify-between gap-2 text-xs py-1.5 border-b border-[var(--border-default)] last:border-0">
                  <div className="min-w-0">
                    <Link href={`/devices/${e.deviceId}`} className="mono text-text-primary font-medium hover:text-accent">{hostById[e.deviceId] || e.deviceId}</Link>
                    <span className="text-text-muted"> • {exceptionStateLabel(e.state)} • owner {e.owner || "—"} • expires {e.expiresAt ? new Date(e.expiresAt).toLocaleDateString() : "—"} ({e.daysLeft}d left)</span>
                  </div>
                  {canApprove ? (
                    <Button variant="primary" loading={approvePendingId === e.id} disabled={approvePendingId !== null} onClick={() => handleApprove(e)}>Approve</Button>
                  ) : (
                    <Tooltip>
                      <Tooltip.Trigger>
                        <span><Button variant="ghost" disabled>Approve</Button></span>
                      </Tooltip.Trigger>
                      <Tooltip.Content>Requires Operator+ to approve</Tooltip.Content>
                    </Tooltip>
                  )}
                </div>
              ))}
            </div>
          </Card>
        )}

        {/* Inventory table — EOL + approaching hosts (or one ?state= slice) */}
        <Card
          title="Lifecycle inventory"
          subtitle={loading ? "…" : stateFilter
            ? `Hosts in state: ${EOL_STATE_META[stateFilter]?.label || stateFilter}`
            : "Hosts at or near end of life, worst first"}
          padding="p-0"
          actions={
            <>
            <Select
              value={stateFilter || "__all"}
              onChange={(v) => {
                const key = v == null ? "" : String(v);
                setStateFilter(key === "__all" ? "" : key);
              }}
              placeholder="All at-risk states"
              aria-label="Filter by lifecycle state"
            >
              <Select.Trigger>
                <Select.Value />
                <Select.Indicator />
              </Select.Trigger>
              <Select.Popover>
                <ListBox>
                  <ListBox.Item id="__all" textValue="All at-risk states">
                    All at-risk states
                    <ListBox.ItemIndicator />
                  </ListBox.Item>
                  {EOL_STATES.map(s => (
                    <ListBox.Item key={s} id={s} textValue={EOL_STATE_META[s].label}>
                      {EOL_STATE_META[s].label}
                      <ListBox.ItemIndicator />
                    </ListBox.Item>
                  ))}
                </ListBox>
              </Select.Popover>
            </Select>
            <Tooltip>
              <Tooltip.Trigger>
                <span>
                  <Button variant="secondary" size="sm" onClick={exportCsv} disabled={loading || rows.length === 0}><Download size={14} className="shrink-0" />Export CSV</Button>
                </span>
              </Tooltip.Trigger>
              <Tooltip.Content>Download the inventory table as CSV</Tooltip.Content>
            </Tooltip>
            <RefreshButton loading={refreshing} onClick={() => loadAll(true)} />
            </>
          }
        >
          {loading ? (
            <div className="p-4 space-y-2">{[...Array(4)].map((_, i) => <Skeleton key={i} className="h-4 w-full" />)}</div>
          ) : rows.length === 0 ? (
            <EmptyState
              icon="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z"
              title={stateFilter ? `No hosts in "${EOL_STATE_META[stateFilter]?.label || stateFilter}"` : "No end-of-life hosts"}
              description={stateFilter
                ? "No host currently reports this lifecycle state — clear the filter to see hosts at or near end of life."
                : "Every host runs an OS release still inside its vendor support window. Horizon bands below show what expires next."}
            />
          ) : (
            <Table>
                <Table.ResizableContainer onResizeEnd={(widths) => saveColWidths(widths)}>
                <Table.Content aria-label="Lifecycle inventory" className="min-w-[900px]" sortDescriptor={sortDescriptor} onSortChange={handleSortChange}>
                  <Table.Header className="sticky top-0 z-10">
                    <Table.Column isRowHeader id="host" allowsSorting defaultWidth={colWidths.host ?? "1fr"} minWidth={120}>
                      {({sortDirection}) => (
                        <><Table.SortableColumnHeader sortDirection={sortDirection}>Host</Table.SortableColumnHeader><Table.ColumnResizer /></>
                      )}
                    </Table.Column>
                    <Table.Column id="osbuild" defaultWidth={colWidths.osbuild ?? "1fr"} minWidth={130}>
                      OS + build
                      <Table.ColumnResizer />
                    </Table.Column>
                    <Table.Column id="state" allowsSorting defaultWidth={colWidths.state ?? "1fr"} minWidth={110}>
                      {({sortDirection}) => (
                        <><Table.SortableColumnHeader sortDirection={sortDirection}>State</Table.SortableColumnHeader><Table.ColumnResizer /></>
                      )}
                    </Table.Column>
                    <Table.Column id="eolDate" allowsSorting defaultWidth={colWidths.eolDate ?? "1fr"} minWidth={130}>
                      {({sortDirection}) => (
                        <><Table.SortableColumnHeader sortDirection={sortDirection}>EOL date</Table.SortableColumnHeader><Table.ColumnResizer /></>
                      )}
                    </Table.Column>
                    <Table.Column id="daysPast" defaultWidth={colWidths.daysPast ?? "1fr"} minWidth={90}>
                      Days past EOL
                      <Table.ColumnResizer />
                    </Table.Column>
                    <Table.Column id="kev" defaultWidth={colWidths.kev ?? "1fr"} minWidth={110}>
                      KEV
                      <Table.ColumnResizer />
                    </Table.Column>
                    <Table.Column id="exception" defaultWidth={colWidths.exception ?? "1fr"} minWidth={120}>
                      Exception
                      <Table.ColumnResizer />
                    </Table.Column>
                    <Table.Column>Actions</Table.Column>
                  </Table.Header>
                  <Table.Body>
                    {sortedRows.map((d: any) => {
                      const lc = d.lifecycle || {};
                      const eolDate = eolDateCell(d);
                      const exc = lc.exception || activeExcByDevice[d.id] || null;
                      return (
                        <Table.Row key={d.id} id={d.id}>
                          <Table.Cell>
                            <Link href={`/devices/${d.id}`} className="text-accent hover:underline mono whitespace-nowrap">{d.hostname}</Link>
                          </Table.Cell>
                          <Table.Cell className="text-text-secondary text-xs">
                            {prettyOs(d.os, d.osVersion)}
                            {lc.osBuild && <span className="mono text-2xs text-text-muted block">build {lc.osBuild}</span>}
                          </Table.Cell>
                          <Table.Cell><EolStateChip state={lc.state} /></Table.Cell>
                          <Table.Cell className="mono text-xs text-text-secondary whitespace-nowrap">
                            {eolDate ? <>{eolDate} <span className="text-2xs text-text-muted">({timeAgo(eolDate)})</span></> : "—"}
                          </Table.Cell>
                          <Table.Cell className={`mono text-xs font-bold ${typeof lc.daysSinceEol === "number" && EOL_DATE_STATES.includes(lc.state) ? "text-danger" : "text-text-muted"}`}>
                            {typeof lc.daysSinceEol === "number" && EOL_DATE_STATES.includes(lc.state) ? lc.daysSinceEol : "—"}
                          </Table.Cell>
                          <Table.Cell>
                            <Tooltip>
                              <Tooltip.Trigger>
                                <Link href={`/findings?deviceId=${d.id}&kev=true`} className="text-xs text-accent hover:underline whitespace-nowrap">
                                  View KEV findings
                                </Link>
                              </Tooltip.Trigger>
                              <Tooltip.Content>Open this host&apos;s known-exploited findings</Tooltip.Content>
                            </Tooltip>
                          </Table.Cell>
                          <Table.Cell>
                            {exc ? (
                              <span className="inline-flex items-center gap-1.5">
                                <Chip color={exc.active ? "accent" : "default"} variant="soft" size="sm" className="font-mono text-2xs">{exceptionStateLabel(exc.state)}</Chip>
                                <span className="mono text-2xs text-text-muted">{exc.daysLeft}d left</span>
                              </span>
                            ) : canApprove ? (
                              <Button variant="ghost" aria-label="Request" onClick={() => setModalDevice(d)}><FilePlus2 size={14} className="shrink-0" /></Button>
                            ) : (
                              <Tooltip>
                                <Tooltip.Trigger>
                                  <span><Button variant="ghost" aria-label="Request" disabled><FilePlus2 size={14} className="shrink-0" /></Button></span>
                                </Tooltip.Trigger>
                                <Tooltip.Content>Requires Operator+ to request an exception</Tooltip.Content>
                              </Tooltip>
                            )}
                          </Table.Cell>
                          <Table.Cell><Link href={`/findings?deviceId=${d.id}`} className="text-xs text-accent hover:underline whitespace-nowrap">Findings</Link></Table.Cell>
                        </Table.Row>
                      );
                    })}
                  </Table.Body>
                </Table.Content>
                </Table.ResizableContainer>
            </Table>
          )}
        </Card>

        {/* Horizon bands — replacement planning windows from GET /horizons */}
        <div>
          <div className="text-2xs font-mono uppercase tracking-[0.08em] text-text-muted mb-2">Replacement horizons — releases approaching end of life</div>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            {bands.map(band => (
              <Card key={band.title} title={band.title} subtitle={band.rows.length ? `${band.rows.length} host${band.rows.length === 1 ? "" : "s"} in window` : undefined} padding="p-0">
                <div className="divide-y divide-[var(--border-default)]">
                  {band.rows.map((r: any) => (
                    <Link key={r.deviceId} href={`/devices/${r.deviceId}`}
                      className="flex items-center justify-between gap-2 px-4 py-2.5 hover:bg-surface-hover">
                      <div className="min-w-0">
                        <div className="mono text-xs font-medium text-text-primary truncate">{r.hostname}</div>
                        <div className="text-2xs text-text-muted truncate">{r.os} {r.osVersion} • {r.cycle} • EOL {r.eolDate}</div>
                      </div>
                      <Chip color={band.tone === "danger" ? "danger" : band.tone === "warning" ? "warning" : "default"} variant="soft" size="sm" className="font-mono text-2xs">{r.daysLeft}d left</Chip>
                    </Link>
                  ))}
                  {band.rows.length === 0 && (
                    <div className="px-4 py-3 mono text-xs text-text-muted">No releases reach end of life in this window.</div>
                  )}
                </div>
              </Card>
            ))}
          </div>
        </div>

        {/* Footer */}
        <div className="flex items-center justify-between text-2xs text-text-muted mono">
          <span>Computed from vendor release EOL dates by the ingest lifecycle detector</span>
          <span>{summary?.generatedAt ? `summary generated ${timeAgo(summary.generatedAt)}` : ""}</span>
        </div>

        {/* Exception request modal (shared with the device detail page) */}
        {modalDevice && (
          <EolExceptionModal
            deviceId={modalDevice.id}
            hostname={modalDevice.hostname}
            onClose={() => setModalDevice(null)}
            onDone={handleExceptionDone}
          />
        )}

        {/* Row-action toast */}
        {toast && (
          <div className={`fixed bottom-4 right-4 z-50 max-w-sm px-4 py-2.5 rounded-lg border shadow-xl mono text-xs ${/fail|error/i.test(toast) ? "bg-vermilion text-white border-vermilion" : "bg-surface border-[var(--border-default)] text-text-primary"}`}>
            {toast}
          </div>
        )}
      </Content>
    </Shell>
  );
}
