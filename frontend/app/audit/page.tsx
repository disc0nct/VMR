"use client";
import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { Shell, PageHeader, Content } from "../../components/shell";
import { Card, Button, EmptyState } from "../../components/ui";
import { Pager } from "../../components/pager";
import { useRole } from "../../components/rbac";
import { humanAuditAction, fmtDateTime, timeAgo, shortHash, shouldShowAuditWindowNote } from "../../components/format";
import { Button as HeroButton, Calendar, Chip, DateField, DatePicker, Label, ScrollShadow, SearchField, Skeleton, Table, Tabs, Tooltip } from "@heroui/react";
import type { SortDescriptor } from "@heroui/react";
import { RotateCcw } from "lucide-react";
import { FaCheckCircle, FaUserPlus, FaSearch, FaCubes } from "react-icons/fa";
import { parseDate } from "@internationalized/date";
import { fetchApi } from "../../components/api";

const PAGE_SIZES = [10, 20, 50, 100];

function humanKeyLabel(key: string): string {
  const spaced = String(key)
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/[_.\-]+/g, " ")
    .trim();
  const words = spaced.split(/\s+/).filter(Boolean).map(w => w.toLowerCase());
  if (words.length === 0) return String(key);
  const ACRONYMS: Record<string, string> = { cve: "CVE", id: "ID", ip: "IP", os: "OS", api: "API", url: "URL", siem: "SIEM" };
  return words.map((w, i) => {
    if (ACRONYMS[w]) return ACRONYMS[w];
    if (i === 0) return w.charAt(0).toUpperCase() + w.slice(1);
    return w;
  }).join(" ");
}

function humanValueDisplay(v: any): string {
  if (v === null || v === undefined) return "—";
  if (typeof v === "object") {
    try { return JSON.stringify(v); } catch { return String(v); }
  }
  if (typeof v === "string") {
    const t = v.trim();
    if (!t) return "—";
    // Underscores only: they mark enum-style values (pending_approval →
    // pending approval). Dashes/dots are kept verbatim — hostnames and
    // package versions ("user-virtualbox", "0.6.1-2ubuntu0.20.04.3") must
    // never be re-spaced.
    return t.replace(/_+/g, " ") || "—";
  }
  return String(v);
}

function humanPayload(obj: any): string[] {
  if (obj === null || obj === undefined) return [];
  if (typeof obj !== "object") return [humanValueDisplay(obj)];
  const entries = Object.entries(obj).slice(0, 6);
  if (entries.length === 0) {
    try { return [JSON.stringify(obj)]; } catch { return [String(obj)]; }
  }
  return entries.map(([k, v]) => `${humanKeyLabel(k)}: ${humanValueDisplay(v)}`);
}

function humanTarget(e: any): string {
  const after = e?.afterJson ?? e?.after ?? null;
  const before = e?.beforeJson ?? e?.before ?? null;
  const action = String(e?.action || "");
  const lower = action.toLowerCase();
  const targetType = String(e?.targetType || "");
  const targetId = e?.targetId != null ? String(e.targetId) : "";
  const shortId = targetId ? shortHash(targetId, 8) : "—";
  const afterObj = after && typeof after === "object" ? after as any : null;
  const beforeObj = before && typeof before === "object" ? before as any : null;
  if (lower.startsWith("remediation")) {
    let verbRaw = "";
    if (action.includes(".")) verbRaw = action.split(".").slice(1).join(" ").trim();
    else if (action.includes(" ")) verbRaw = action.split(" ").slice(1).join(" ").trim();
    const verb = verbRaw.replace(/_/g, "-").toLowerCase().trim() || "update";
    const cve = afterObj?.cve || beforeObj?.cve || afterObj?.finding?.cve || beforeObj?.finding?.cve || "";
    const idPart = targetId ? `(task ${shortHash(targetId, 7)})` : "";
    if (cve) return `Remediation ${verb} — ${cve} ${idPart}`.trim();
    return `Remediation ${verb} ${idPart}`.trim();
  }
  if (lower.startsWith("finding")) {
    const cve = afterObj?.cve || beforeObj?.cve || afterObj?.finding?.cve || "";
    return `Finding ${cve || shortId}`;
  }
  if (lower.startsWith("device")) {
    const host = afterObj?.hostname || beforeObj?.hostname || afterObj?.device?.hostname || "";
    return `Host ${host || shortId}`;
  }
  if (lower.startsWith("scan")) {
    const dev = afterObj?.deviceId || beforeObj?.deviceId || afterObj?.device_id || beforeObj?.device_id || afterObj?.hostId || targetId;
    const short = dev ? shortHash(String(dev), 8) : "—";
    return `Scan on ${short}`;
  }
  if (["setting", "policy", "user"].includes(targetType.toLowerCase()) || lower.startsWith("setting") || lower.startsWith("policy") || lower.startsWith("user")) {
    const label = targetType ? targetType.charAt(0).toUpperCase() + targetType.slice(1).toLowerCase() : "Record";
    const name = afterObj?.name || afterObj?.key || afterObj?.title || beforeObj?.name || beforeObj?.key || shortId;
    return `${label} ${name}`;
  }
  return `${targetType}/${shortId}`;
}

// Persisted column widths (localStorage, per table). Loaded once at mount,
// never reset on data fetch.
const AUDIT_COLS_KEY = "vmr-cols:audit:events:v2";
function loadColWidths(): Record<string, number> {
  try {
    const raw = typeof window !== "undefined" ? window.localStorage.getItem(AUDIT_COLS_KEY) : null;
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
    window.localStorage.setItem(AUDIT_COLS_KEY, JSON.stringify(out));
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

export default function AuditPage() {
  const router = useRouter();
  const { can, loaded } = useRole() as { can: (a: string) => boolean; loaded: boolean };
  // Viewer (and signed-out) roles lack view_audit — send them back to /.
  // Wait for the auth context to load first so authorized users aren't bounced.
  const pageDenied = !!loaded && can("view_audit") === false;
  const [events, setEvents] = useState<any[]>([]);
  // null = unknown: the backend sometimes omits chainValid — never default-true.
  const [chainValid, setChainValid] = useState<boolean | null>(null);
  // Scope of that verdict: the list endpoint verifies the returned WINDOW
  // only (chainScope: "window") — the full-chain verdict comes from /verify.
  const [chainScope, setChainScope] = useState<string | null>(null);
  // Full-chain verification (recomputes the ENTIRE hash chain server-side,
  // not just the visible 500-row window). Separate state: it can take a while
  // on a long chain, and its result replaces the badge when it lands.
  const [fullVerify, setFullVerify] = useState<{ running: boolean; checkedAt?: string; events?: number; valid?: boolean; error?: string }>({ running: false });
  async function verifyFullChain() {
    setFullVerify({ running: true });
    try {
      const d = await fetchApi("/audit/verify");
      setFullVerify({ running: false, checkedAt: d.checkedAt, events: d.events, valid: !!d.chainValid });
      if (typeof d.chainValid === "boolean") setChainValid(d.chainValid);
    } catch (e: any) {
      setFullVerify({ running: false, error: String(e?.message || e).slice(0, 80) });
    }
  }
  const [filter, setFilter] = useState<string>("");
  const [query, setQuery] = useState<string>("");
  const [dateFrom, setDateFrom] = useState<string>("");
  const [dateTo, setDateTo] = useState<string>("");
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState(false);
  // The server's EXACT count of events matching its own (action) filter, over
  // all history — GET /audit already computes it (audit routes: `total` from a
  // parallel count, or `filtered.length` on the fallback path). The page
  // fetched ?limit=500 and threw it away, then searched/paged client-side
  // over that window: an auditor looking for an actor, host or CVE whose
  // events are older than the newest 500 got "No events match the current
  // search" — a false negative on the tamper-evident record, rendered right
  // next to a CHAIN VALID badge.
  const [serverTotal, setServerTotal] = useState<number | null>(null);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const [expanded, setExpanded] = useState<string | null>(null);
  const [colWidths] = useState<Record<string, number>>(loadColWidths);
  const [sortDescriptor, setSortDescriptor] = useState<SortDescriptor | undefined>(undefined);
  function handleSortChange(d: SortDescriptor) {
    // Third click on the same column clears back to default order.
    setSortDescriptor((prev) => (prev && prev.column === d.column && prev.direction === "descending" ? undefined : d));
  }

  async function load() {
    setLoading(true);
    setLoadError(false);
    // limit=500 = backend max: the audit list is server-paginated now; fetch the
    // largest window and keep filtering/paging client-side as before.
    // fetchApi always sends auth (header + cookie) — public GET still works
    // anon server-side when PUBLIC_READ is on.
    // r.ok check: a 401/500 body must not resolve "successfully" and mask the
    // error as "No audit events" — fetchApi throws so the catch sets the error state.
    const path = filter ? `/audit?${new URLSearchParams({ action: filter, limit: "500" })}` : `/audit?limit=500`;
    try {
      const d = await fetchApi(path);
      setEvents(d.events || []);
      setChainValid(typeof d.chainValid === "boolean" ? d.chainValid : null);
      setChainScope(typeof d.chainScope === "string" ? d.chainScope : null);
      setServerTotal(typeof d.total === "number" && Number.isFinite(d.total) ? d.total : null);
    } catch {
      setLoadError(true);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => { load(); }, [filter]);
  useEffect(() => {
    if (!pageDenied) return;
    try { sessionStorage.setItem("vmr_notice", "Audit trail requires view permission — you were sent back to the dashboard."); } catch {}
    const t = setTimeout(() => router.replace("/"), 1500);
    return () => clearTimeout(t);
  }, [pageDenied, router]);

  function changeFilter(v: string) {
    setFilter(v);
    setPage(1);
    setExpanded(null);
  }

  // Client-side text search (action / target / actor contains) + date-from/to.
  const q = query.trim().toLowerCase();
  const fromMs = dateFrom ? new Date(`${dateFrom}T00:00:00`).getTime() : NaN;
  const toMs = dateTo ? new Date(`${dateTo}T23:59:59.999`).getTime() : NaN;
  const searched = events.filter((e: any) => {
    if (q) {
      const afterH = e.afterJson ?? e.after ?? null;
      const beforeH = e.beforeJson ?? e.before ?? null;
      const afterCve = afterH && typeof afterH === "object" ? String((afterH as any).cve || "") : "";
      const afterHost = afterH && typeof afterH === "object" ? String((afterH as any).hostname || (afterH as any).deviceId || "") : "";
      const beforeCve = beforeH && typeof beforeH === "object" ? String((beforeH as any).cve || "") : "";
      const hay = `${e.action || ""} ${humanAuditAction(e.action || "")} ${e.targetType || ""}/${e.targetId || ""} ${humanTarget(e)} ${e.actorId || ""} ${afterCve} ${afterHost} ${beforeCve}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    if (!Number.isNaN(fromMs) || !Number.isNaN(toMs)) {
      const t = new Date(e.createdAt).getTime();
      if (Number.isNaN(t)) return false;
      if (!Number.isNaN(fromMs) && t < fromMs) return false;
      if (!Number.isNaN(toMs) && t > toMs) return false;
    }
    return true;
  });

  const auditSortGetters: Record<string, (e: any) => unknown> = {
    timestamp: (e: any) => e.createdAt,
    action: (e: any) => e.action,
  };
  const auditSortGetter = sortDescriptor ? auditSortGetters[String(sortDescriptor.column)] : undefined;
  const auditSortDir = sortDescriptor?.direction;
  const sorted = auditSortGetter && auditSortDir
    ? [...searched].sort((a, b) => {
        const c = compareCells(auditSortGetter(a), auditSortGetter(b));
        return auditSortDir === "descending" ? -c : c;
      })
    : searched;

  const total = sorted.length;
  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  const safePage = Math.min(Math.max(1, page), totalPages);
  const visible = sorted.slice((safePage - 1) * pageSize, safePage * pageSize);

  // Is the fetched window the whole log? When it is not, the client-side
  // search below is a search of the WINDOW, and the page has to say so rather
  // than let a filtered-to-empty result read as "this never happened".
  const windowTruncated = serverTotal !== null && events.length < serverTotal;
  const windowNote = windowTruncated
    ? `Showing the newest ${events.length} of ${serverTotal} events (page cap 500). Search, date filter and sort apply to this window only — ${serverTotal - events.length} older event(s) are not searched here. Use “Verify full chain” or the API for the complete log.`
    : "";

  const chainBadge = loading
    ? <Chip color="default" variant="soft" size="sm" className="font-mono text-2xs">VERIFYING…</Chip>
    : loadError
      ? <Chip color="danger" variant="soft" size="sm" className="font-mono text-2xs">UNVERIFIED (load failed)</Chip>
      : chainValid === null
        ? <Chip color="default" variant="soft" size="sm" className="font-mono text-2xs">CHAIN UNKNOWN</Chip>
        : <Chip color={chainValid ? "success" : "danger"} variant="soft" size="sm" className="font-mono text-2xs">{chainValid ? "CHAIN VALID" : "CHAIN BROKEN"}</Chip>;

  if (pageDenied) {
    return (
      <Shell active="/audit">
        <PageHeader title="Audit Trail" subtitle="Immutable hash-chained event log" />
        <Content>
          <Card title="Not authorized">
            <div className="text-xs text-text-secondary">The audit trail requires view permission (Auditor role or above) — redirecting to the dashboard…</div>
          </Card>
        </Content>
      </Shell>
    );
  }

  return (
    <Shell active="/audit">
      <PageHeader title="Audit Trail" subtitle="Immutable hash-chained event log — each entry seals the previous: hₙ = sha256(hₙ₋₁ ‖ event)" />
      <Content>
        <div className="w-fit max-w-full">
        <Tabs selectedKey={filter === "" ? "__all" : filter} onSelectionChange={(k) => changeFilter(String(k) === "__all" ? "" : String(k))}>
          <Tabs.ListContainer>
            <Tabs.List aria-label="Audit event filter">
              <Tabs.Tab key="__all" id="__all" className="text-xs font-medium whitespace-nowrap">
                <FaCubes className="shrink-0 mr-1 text-base" aria-hidden="true" /> All
                <Tabs.Indicator />
              </Tabs.Tab>
              <Tabs.Tab key="remediation.approved" id="remediation.approved" className="text-xs font-medium whitespace-nowrap">
                <FaCheckCircle className="shrink-0 mr-1 text-base" aria-hidden="true" /> Approvals
                <Tabs.Indicator />
              </Tabs.Tab>
              <Tabs.Tab key="device.enrolled" id="device.enrolled" className="text-xs font-medium whitespace-nowrap">
                <FaUserPlus className="shrink-0 mr-1 text-base" aria-hidden="true" /> Enrollment
                <Tabs.Indicator />
              </Tabs.Tab>
              <Tabs.Tab key="finding.discovered" id="finding.discovered" className="text-xs font-medium whitespace-nowrap">
                <FaSearch className="shrink-0 mr-1 text-base" aria-hidden="true" /> Discovery
                <Tabs.Indicator />
              </Tabs.Tab>
            </Tabs.List>
          </Tabs.ListContainer>
        </Tabs>
        </div>
        <div className="vmr-filter-row flex gap-2 flex-wrap items-end">
          <SearchField
            value={query}
            onChange={(v) => { setQuery(v); setPage(1); setExpanded(null); }}
            name="audit-search"
            className="w-64"
          >
            <Label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Search action / target / actor</Label>
            <SearchField.Group>
              <SearchField.SearchIcon />
              <SearchField.Input placeholder="e.g. approved, dev_001, u_admin…" className="text-xs" />
              <SearchField.ClearButton />
            </SearchField.Group>
          </SearchField>
          <div className="date-field-col">
            <Label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">From</Label>
            <DatePicker aria-label="From" className="w-full"
              value={dateFrom ? parseDate(dateFrom) : null}
              onChange={(v) => { setDateFrom(v ? v.toString() : ""); setPage(1); }}>
              <DateField.Group fullWidth className="rounded-md border border-[var(--border-default)] bg-[var(--bg-input)] px-2.5">
                <DateField.Input>{(segment) => <DateField.Segment segment={segment} />}</DateField.Input>
                <DateField.Suffix><DatePicker.Trigger><DatePicker.TriggerIndicator /></DatePicker.Trigger></DateField.Suffix>
              </DateField.Group>
              <DatePicker.Popover>
                <Calendar aria-label="From">
                  <Calendar.Header><Calendar.YearPickerTrigger><Calendar.YearPickerTriggerHeading /><Calendar.YearPickerTriggerIndicator /></Calendar.YearPickerTrigger><Calendar.NavButton slot="previous" /><Calendar.NavButton slot="next" /></Calendar.Header>
                  <Calendar.Grid><Calendar.GridHeader>{(day) => <Calendar.HeaderCell>{day}</Calendar.HeaderCell>}</Calendar.GridHeader><Calendar.GridBody>{(date) => <Calendar.Cell date={date} />}</Calendar.GridBody></Calendar.Grid>
                </Calendar>
              </DatePicker.Popover>
            </DatePicker>
          </div>
          <div className="date-field-col">
            <Label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">To</Label>
            <DatePicker aria-label="To" className="w-full"
              value={dateTo ? parseDate(dateTo) : null}
              onChange={(v) => { setDateTo(v ? v.toString() : ""); setPage(1); }}>
              <DateField.Group fullWidth className="rounded-md border border-[var(--border-default)] bg-[var(--bg-input)] px-2.5">
                <DateField.Input>{(segment) => <DateField.Segment segment={segment} />}</DateField.Input>
                <DateField.Suffix><DatePicker.Trigger><DatePicker.TriggerIndicator /></DatePicker.Trigger></DateField.Suffix>
              </DateField.Group>
              <DatePicker.Popover>
                <Calendar aria-label="To">
                  <Calendar.Header><Calendar.YearPickerTrigger><Calendar.YearPickerTriggerHeading /><Calendar.YearPickerTriggerIndicator /></Calendar.YearPickerTrigger><Calendar.NavButton slot="previous" /><Calendar.NavButton slot="next" /></Calendar.Header>
                  <Calendar.Grid><Calendar.GridHeader>{(day) => <Calendar.HeaderCell>{day}</Calendar.HeaderCell>}</Calendar.GridHeader><Calendar.GridBody>{(date) => <Calendar.Cell date={date} />}</Calendar.GridBody></Calendar.Grid>
                </Calendar>
              </DatePicker.Popover>
            </DatePicker>
          </div>
          {(query || dateFrom || dateTo) && <HeroButton variant="ghost" size="sm" onClick={() => { setQuery(""); setDateFrom(""); setDateTo(""); setPage(1); }}>Clear</HeroButton>}
        </div>
        {/* Window-scope clarifier: a filtered query's CHAIN VALID covers the
            shown window only, not the full chain — prevents tampering misreads. */}
        {shouldShowAuditWindowNote(chainScope, Boolean(filter || q || dateFrom || dateTo), chainValid) && (
          <div className="mono text-2xs text-text-muted border border-[var(--border-default)] rounded px-2.5 py-1.5 bg-[var(--bg-code)]">
            Window-scoped check — {chainValid ? "CHAIN VALID" : "CHAIN BROKEN"} covers the {searched.length} shown event{searched.length === 1 ? "" : "s"} in this filtered window, not the full chain. Use “Verify full chain” for the whole log.
          </div>
        )}

        {windowNote && (
          <div className="mono text-2xs text-amber-700 dark:text-amber-400 border border-[var(--border-default)] rounded px-2.5 py-1.5 bg-[var(--bg-code)]">
            {windowNote}
          </div>
        )}
        <Card padding="p-0" title="Events" actions={<div className="flex items-center gap-2 flex-wrap">{chainBadge}
          <HeroButton
            variant="outline"
            size="sm"
            onPress={verifyFullChain}
            isDisabled={fullVerify.running}
            aria-label="Recompute the entire hash chain server-side (not just the visible window)"
          >
            {fullVerify.running ? "Verifying full chain…" : "Verify full chain"}
          </HeroButton>
          {fullVerify.events != null && !fullVerify.running && !fullVerify.error && (
            <span className="mono text-2xs text-text-muted">{fullVerify.events} events{fullVerify.checkedAt ? ` · ${new Date(fullVerify.checkedAt).toLocaleTimeString()}` : ""}</span>
          )}
          {fullVerify.error && <span className="mono text-2xs text-text-muted">verify failed: {fullVerify.error}</span>}
        </div>}>
          {loading ? <div className="p-4 space-y-2">{[...Array(5)].map((_, i) => <Skeleton key={i} className="h-4 w-full" />)}</div>
          : loadError ? <EmptyState title="Could not load audit events" description="The request failed — this is a load error, not an empty log." action={<Button variant="primary" onClick={load}><RotateCcw size={14} className="shrink-0" />Retry</Button>} />
          : searched.length === 0 ? <EmptyState title="No audit events" description={
            events.length === 0
              ? "Actions will appear here as they occur — enrollment, triage, approvals, and more."
              : windowTruncated
                ? `No event in the newest ${events.length} of ${serverTotal} matches. ${serverTotal - events.length} older event(s) were never fetched, so this is NOT proof the action did not happen — clear the search, narrow the action filter, or query the API for the full log.`
                : "No events match the current search / date filters."
          } />
          : (
            <ScrollShadow className="max-h-[70vh]">
            <Table>
                <Table.ResizableContainer onResizeEnd={(widths) => saveColWidths(widths)}>
                <Table.Content aria-label="Audit events" className="min-w-[760px]" sortDescriptor={sortDescriptor} onSortChange={handleSortChange}>
                  <Table.Header className="sticky top-0 z-10">
                    <Table.Column isRowHeader id="timestamp" allowsSorting defaultWidth={colWidths.timestamp ?? "1fr"} minWidth={130}>
                      {({sortDirection}) => (
                        <><Table.SortableColumnHeader sortDirection={sortDirection}>Timestamp</Table.SortableColumnHeader><Table.ColumnResizer /></>
                      )}
                    </Table.Column>
                    <Table.Column id="action" allowsSorting defaultWidth={colWidths.action ?? "1fr"} minWidth={120}>
                      {({sortDirection}) => (
                        <><Table.SortableColumnHeader sortDirection={sortDirection}>Action</Table.SortableColumnHeader><Table.ColumnResizer /></>
                      )}
                    </Table.Column>
                    <Table.Column id="target" defaultWidth={colWidths.target ?? "1fr"} minWidth={130}>
                      Target
                      <Table.ColumnResizer />
                    </Table.Column>
                    <Table.Column id="actor" defaultWidth={colWidths.actor ?? "1fr"} minWidth={90}>
                      Actor
                      <Table.ColumnResizer />
                    </Table.Column>
                    <Table.Column id="hash" defaultWidth={colWidths.hash ?? "1fr"} minWidth={110}>
                      Hash
                      <Table.ColumnResizer />
                    </Table.Column>
                  </Table.Header>
                  <Table.Body>
                    {visible.flatMap((e: any) => {
                      const isOpen = expanded === String(e.id);
                      const before = e.beforeJson ?? e.before ?? null;
                      const after = e.afterJson ?? e.after ?? null;
                      const rows = [
                        <Table.Row key={e.id} id={String(e.id)} className="cursor-pointer hover:bg-surface-hover" onAction={() => setExpanded(isOpen ? null : String(e.id))}>
                          <Table.Cell className="text-text-muted whitespace-nowrap text-2xs">
                            <Tooltip>
                              <Tooltip.Trigger><span>{fmtDateTime(e.createdAt)}</span></Tooltip.Trigger>
                              <Tooltip.Content>{e.createdAt ? timeAgo(e.createdAt) : "—"}</Tooltip.Content>
                            </Tooltip>
                          </Table.Cell>
                          <Table.Cell>
                            <Chip color={String(e.action || "").includes("approved") ? "success" : String(e.action || "").includes("failed") ? "danger" : "default"} variant="soft" size="sm" className="font-mono text-2xs">
                              <Tooltip>
                                <Tooltip.Trigger><span>{humanAuditAction(e.action || "")}</span></Tooltip.Trigger>
                                <Tooltip.Content>{e.action}</Tooltip.Content>
                              </Tooltip>
                            </Chip>
                          </Table.Cell>
                          <Table.Cell className="text-text-secondary">
                            <Tooltip>
                              <Tooltip.Trigger><span>{humanTarget(e)}</span></Tooltip.Trigger>
                              <Tooltip.Content>{`${e.targetType || ""}/${e.targetId || ""}`}</Tooltip.Content>
                            </Tooltip>
                          </Table.Cell>
                          <Table.Cell className="text-text-muted text-2xs whitespace-nowrap">{e.actorId ? (String(e.actorId).includes("@") || String(e.actorId) === "system" ? e.actorId : shortHash(String(e.actorId), 8)) : "system"}</Table.Cell>
                          <Table.Cell className="mono text-2xs text-text-muted">
                            <Tooltip>
                              <Tooltip.Trigger><span className="block truncate max-w-[140px]">{shortHash(e.hashChain)}</span></Tooltip.Trigger>
                              <Tooltip.Content>{e.hashChain || ""}</Tooltip.Content>
                            </Tooltip>
                          </Table.Cell>
                        </Table.Row>,
                      ];
                      if (isOpen) {
                        rows.push(
                          <Table.Row key={`${e.id}-detail`} id={`${String(e.id)}-detail`}>
                            <Table.Cell colSpan={5} className="bg-[var(--bg-code)]">
                              {/* Expanded state is owned by the row onAction — the old
                                  native details/summary was disabled by preventDefault and
                                  is now a plain header (zero native controls). */}
                              <div className="text-xs font-medium text-text-primary">Event payload (before / after)</div>
                                <div className="grid grid-cols-1 md:grid-cols-2 gap-2 mt-2">
                                  <div>
                                    <div className="mono text-2xs text-text-muted mb-1">BEFORE</div>
                                    {before != null ? (
                                      <ScrollShadow className="mono text-2xs bg-[var(--bg-surface)] border border-[var(--border-default)] rounded p-2 max-h-[240px] space-y-0.5">
                                        {humanPayload(before).map((line, i) => (
                                          <Tooltip key={i}>
                                            <Tooltip.Trigger><div className="truncate">{line}</div></Tooltip.Trigger>
                                            <Tooltip.Content>{line}</Tooltip.Content>
                                          </Tooltip>
                                        ))}
                                      </ScrollShadow>
                                    ) : (
                                      <div className="mono text-2xs text-text-muted bg-[var(--bg-surface)] border border-[var(--border-default)] rounded p-2">No previous state</div>
                                    )}
                                  </div>
                                  <div>
                                    <div className="mono text-2xs text-text-muted mb-1">AFTER</div>
                                    {after != null ? (
                                      <ScrollShadow className="mono text-2xs bg-[var(--bg-surface)] border border-[var(--border-default)] rounded p-2 max-h-[240px] space-y-0.5">
                                        {humanPayload(after).map((line, i) => (
                                          <Tooltip key={i}>
                                            <Tooltip.Trigger><div className="truncate">{line}</div></Tooltip.Trigger>
                                            <Tooltip.Content>{line}</Tooltip.Content>
                                          </Tooltip>
                                        ))}
                                      </ScrollShadow>
                                    ) : (
                                      <div className="mono text-2xs text-text-muted bg-[var(--bg-surface)] border border-[var(--border-default)] rounded p-2">No resulting state</div>
                                    )}
                                  </div>
                                </div>
                              
                            </Table.Cell>
                          </Table.Row>
                        );
                      }
                      return rows;
                    })}
                  </Table.Body>
                </Table.Content>
                </Table.ResizableContainer>
            </Table>
            </ScrollShadow>
          )}
        </Card>
        {!loading && !loadError && searched.length > 0 && (
          <Pager page={safePage} totalPages={totalPages} pageSize={pageSize} pageSizes={PAGE_SIZES} total={total}
            onPage={(p) => { setPage(p); setExpanded(null); }}
            onPageSize={(s) => { setPageSize(s); setPage(1); setExpanded(null); }} />
        )}
        <div className="text-2xs text-text-muted">Append-only, tamper-evident. Every remediation transition emits before/after JSON. Export via <span className="mono">/api/v1/audit</span> for SIEM.</div>
      </Content>
    </Shell>
  );
}
