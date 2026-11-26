"use client";
import { useEffect, useRef, useState } from "react";
import { useRouter } from "next/navigation";
import { Shell, PageHeader, Content } from "../../components/shell";
import { Card, Button, EmptyState } from "../../components/ui";
import { Pager } from "../../components/pager";
import { useRole } from "../../components/rbac";
import { humanAuditAction, fmtDateTime, timeAgo, shortHash } from "../../components/format";
import { Button as HeroButton, Calendar, Chip, DateField, DatePicker, Label, ScrollShadow, SearchField, Skeleton, Table, Tabs, Tooltip } from "@heroui/react";
import type { SortDescriptor } from "@heroui/react";
import { RotateCcw } from "lucide-react";
import { FaCheckCircle, FaUserPlus, FaSearch, FaCubes } from "react-icons/fa";
import { parseDate } from "@internationalized/date";
import { fetchApi, fetchRaw } from "../../components/api";
import {
  AUDIT_PAGE_SIZES,
  auditFilterActive,
  auditPageRange,
  auditQueryString,
  auditTotalPages,
  buildAuditPageQuery,
  shouldShowAuditWindowNote,
} from "../../lib/audit-pagination";
import { createGenerationGuard, useDraftQuery } from "../../lib/filter-query";

/** The rows this page currently shows are ONE server page, never a window. */
type AuditPageResponse = {
  events: any[];
  total: number;
  limit: number;
  offset: number;
  asOf: string | null;
  searchFields?: string[] | null;
  chainValid: boolean | null;
  chainValidOf?: string | null;
  chainScope?: string | null;
  chainAnchor?: { rowId: string; prevHash: string | null } | null;
};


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
  // The server's answer for the current page. ONE page of the whole ledger -
  // never a window this page filtered itself (P2 Task 9 / FE-014).
  const [data, setData] = useState<AuditPageResponse | null>(null);
  // null = unknown: the backend sometimes omits chainValid — never default-true.
  const [chainValid, setChainValid] = useState<boolean | null>(null);
  // Scope of that verdict: the list endpoint verifies the PAGE it returned
  // only (chainScope: "window", chainValidOf: "page") — the full-chain verdict
  // comes from /verify.
  const [chainScope, setChainScope] = useState<string | null>(null);
  const [chainValidOf, setChainValidOf] = useState<string | null>(null);
  const [chainAnchor, setChainAnchor] = useState<{ rowId: string; prevHash: string | null } | null>(null);
  const [searchFields, setSearchFields] = useState<string[] | null>(null);
  // Full-chain verification (recomputes the ENTIRE hash chain server-side,
  // not just the visible page). Separate state: it can take a while
  // on a long chain, and its result replaces the badge when it lands.
  const [fullVerify, setFullVerify] = useState<{ running: boolean; checkedAt?: string; events?: number; valid?: boolean; error?: string }>({ running: false });
  // Whole-ledger export (LVM-039). The page used to say "Export via
  // /api/v1/audit for SIEM" with no control; a client-side export of the
  // visible 20 rows would be a silent truncation, so this asks the server for
  // the full filtered set and downloads it as JSONL.
  const [exporting, setExporting] = useState(false);
  const [exportError, setExportError] = useState("");
  async function exportAudit() {
    setExporting(true);
    setExportError("");
    try {
      const query = buildAuditPageQuery({ page: 1, pageSize: 1, q: draft.submitted, action: filter, from: dateFrom, to: dateTo, asOf: null });
      const params = new URLSearchParams(auditQueryString(query));
      // The export is the WHOLE filtered set; page/position parameters are
      // meaningless here and would suggest a truncation that does not happen.
      params.delete("limit");
      params.delete("offset");
      params.delete("asOf");
      params.set("format", "jsonl");
      const res = await fetchRaw(`/audit/export?${params.toString()}`);
      if (!res.ok) {
        const body: any = await res.json().catch(() => ({}));
        throw new Error(body?.error || `HTTP ${res.status}`);
      }
      const blob = await res.blob();
      const href = URL.createObjectURL(blob);
      const stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-");
      const a = document.createElement("a");
      a.href = href;
      a.download = `vmr-audit-${stamp}.jsonl`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(href), 1000);
    } catch (e: any) {
      setExportError(String(e?.message || e).slice(0, 100));
    } finally {
      setExporting(false);
    }
  }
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
  // Draft -> committed search, debounced: the search box is bound to
  // `draft.draft`, the request is driven by `draft.submitted`. Every keystroke
  // used to re-filter locally; now every keystroke would be a request, so the
  // ONE shared debounce contract (lib/filter-query) is reused rather than
  // writing a second one here.
  const draft = useDraftQuery();
  const [dateFrom, setDateFrom] = useState<string>("");
  const [dateTo, setDateTo] = useState<string>("");
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState(false);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const [expanded, setExpanded] = useState<string | null>(null);
  const [colWidths] = useState<Record<string, number>>(loadColWidths);
  const [sortDescriptor, setSortDescriptor] = useState<SortDescriptor | undefined>(undefined);
  function handleSortChange(d: SortDescriptor) {
    // Third click on the same column clears back to default order.
    setSortDescriptor((prev) => (prev && prev.column === d.column && prev.direction === "descending" ? undefined : d));
  }

  /**
   * The walk's pin, in a REF and not in state.
   *
   * `?offset` is a position in a newest-first ordering over an append-only
   * table, so an append between two page reads moves every position down by
   * one and page 1's last row comes back at the top of page 2. The server
   * answers each page with the instant the walk is pinned to; echoing it back
   * on the next page keeps the position addressing the same event.
   *
   * It is an INPUT to the next request and an OUTPUT of this one, so listing it
   * as an effect dependency would close a loop: the response would change it,
   * the effect would re-run, and every page change would cost two requests. The
   * six values in the dependency list are the operator's own controls - the
   * only things allowed to start a request. `restartWalk` clears the pin,
   * because a different filter is a different question and must not inherit
   * the previous answer's window.
   */
  const [pin, setPin] = useState<string | null>(null);
  const guardRef = useRef(createGenerationGuard());
  const guard = guardRef.current;

  async function load(asOf: string | null) {
    const generation = guard.claim();
    setLoading(true);
    setLoadError(false);
    const query = buildAuditPageQuery({
      page, pageSize, q: draft.submitted, action: filter, from: dateFrom, to: dateTo, asOf,
    });
    try {
      // fetchApi always sends auth (header + cookie) — public GET still works
      // anon server-side when PUBLIC_READ is on. It throws on a 401/500 body,
      // so a failure can never resolve "successfully" and mask itself as an
      // empty log.
      const d: any = await fetchApi(`/audit?${auditQueryString(query)}`);
      // A superseded response must not overwrite a newer page.
      if (!guard.alive(generation)) return;
      setData({
        events: Array.isArray(d.events) ? d.events : [],
        total: typeof d.total === "number" && Number.isFinite(d.total) ? d.total : 0,
        limit: typeof d.limit === "number" ? d.limit : query.limit,
        offset: typeof d.offset === "number" ? d.offset : query.offset,
        asOf: typeof d.asOf === "string" ? d.asOf : null,
        searchFields: Array.isArray(d.searchFields) ? d.searchFields : null,
        chainValid: typeof d.chainValid === "boolean" ? d.chainValid : null,
        chainValidOf: typeof d.chainValidOf === "string" ? d.chainValidOf : null,
        chainScope: typeof d.chainScope === "string" ? d.chainScope : null,
        chainAnchor: d.chainAnchor && typeof d.chainAnchor.rowId === "string" ? d.chainAnchor : null,
      });
      setChainValid(typeof d.chainValid === "boolean" ? d.chainValid : null);
      setChainScope(typeof d.chainScope === "string" ? d.chainScope : null);
      setChainValidOf(typeof d.chainValidOf === "string" ? d.chainValidOf : null);
      setChainAnchor(d.chainAnchor && typeof d.chainAnchor.rowId === "string" ? d.chainAnchor : null);
      setSearchFields(Array.isArray(d.searchFields) ? d.searchFields : null);
      if (typeof d.asOf === "string") setPin(d.asOf);
    } catch {
      if (!guard.alive(generation)) return;
      setLoadError(true);
    } finally {
      if (guard.alive(generation)) setLoading(false);
    }
  }

  // `pin` is read from the closure of the render these dependencies produced,
  // and is excluded on purpose: it is the previous response's answer, not an
  // operator control. See the note on its declaration.
  // eslint-disable-next-line react-hooks/exhaustive-deps
  useEffect(() => { load(pin); }, [filter, draft.submitted, dateFrom, dateTo, page, pageSize]);
  useEffect(() => {
    if (!pageDenied) return;
    try { sessionStorage.setItem("vmr_notice", "Audit trail requires view permission — you were sent back to the dashboard."); } catch {}
    const t = setTimeout(() => router.replace("/"), 1500);
    return () => clearTimeout(t);
  }, [pageDenied, router]);

  /** A filter change ends the walk: new pin, first page, collapsed rows. */
  function restartWalk() {
    setPin(null);
    setPage(1);
    setExpanded(null);
  }

  function changeFilter(v: string) {
    setFilter(v);
    restartWalk();
  }

  const events = data?.events ?? [];
  const serverTotal = data?.total ?? 0;
  const query = buildAuditPageQuery({
    page, pageSize, q: draft.submitted, action: filter, from: dateFrom, to: dateTo,
  });
  const filtersActive = auditFilterActive(query);
  const totalPages = auditTotalPages(serverTotal, pageSize);
  const safePage = Math.min(Math.max(1, page), totalPages);
  const range = auditPageRange(query.offset, events.length, serverTotal);

  const auditSortGetters: Record<string, (e: any) => unknown> = {
    timestamp: (e: any) => e.createdAt,
    action: (e: any) => e.action,
  };
  const auditSortGetter = sortDescriptor ? auditSortGetters[String(sortDescriptor.column)] : undefined;
  const auditSortDir = sortDescriptor?.direction;
  // Sorting is a WITHIN-PAGE operation now. The server owns the order of the
  // ledger and the page position; a local sort can only reorder the rows this
  // page holds, which the note under the filter row says out loud.
  const sorted = auditSortGetter && auditSortDir
    ? [...events].sort((a, b) => {
        const c = compareCells(auditSortGetter(a), auditSortGetter(b));
        return auditSortDir === "descending" ? -c : c;
      })
    : events;
  const visible = sorted;

  // What the chain verdict on this page actually covers. The server states its
  // own scope (`chainValidOf`), and a bare CHAIN VALID badge next to a 4,210
  // event ledger is exactly the misread this makes impossible: the note is
  // shown for ANY page verdict, filtered or not, and names the row the window
  // is anchored at.
  const windowVerdict = shouldShowAuditWindowNote(chainScope, chainValidOf, chainValid);
  const noVerdictScope = chainValidOf === "none" && chainScope && chainScope !== "window";
  const windowNote = windowVerdict
    ? `Window-scoped check — ${chainValid ? "CHAIN VALID" : "CHAIN BROKEN"} covers the ${range.last} event(s) on this page, not the whole ledger${chainAnchor ? ` (the window starts at row ${shortHash(chainAnchor.rowId, 8)})` : ""}. Use “Verify full chain” for the full log.`
    : "";
  const noVerdictNote = noVerdictScope
    ? chainScope === "filtered"
      ? "No chain verdict on a filtered page — a filtered set is not a chain, so its rows cannot seal each other. Use “Verify full chain” for the whole log."
      : chainScope === "empty-window"
        ? "No chain verdict on an empty page — there is nothing in the window to verify. Use “Verify full chain” for the whole log."
        : "No chain verdict on this page — the rows shown are one tenant's slice of the ledger, not the chain. Use “Verify full chain” for the whole log."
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
            value={draft.draft}
            onChange={(v) => { draft.setDraft(v); restartWalk(); }}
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
              onChange={(v) => { setDateFrom(v ? v.toString() : ""); restartWalk(); }}>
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
              onChange={(v) => { setDateTo(v ? v.toString() : ""); restartWalk(); }}>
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
          {(draft.draft || dateFrom || dateTo) && <HeroButton variant="ghost" size="sm" onClick={() => { draft.reset(""); setDateFrom(""); setDateTo(""); restartWalk(); }}>Clear</HeroButton>}
        </div>
        {/* The scope of this page's CHAIN verdict, stated for EVERY page
            verdict - the old note only appeared when a filter happened to be
            active, which is why an unfiltered page showed a bare CHAIN VALID
            badge that reads as a verdict on the whole ledger. */}
        {windowNote && (
          <div className="mono text-2xs text-text-muted border border-[var(--border-default)] rounded px-2.5 py-1.5 bg-[var(--bg-code)]">
            {windowNote}
          </div>
        )}
        {noVerdictNote && (
          <div className="mono text-2xs text-text-muted border border-[var(--border-default)] rounded px-2.5 py-1.5 bg-[var(--bg-code)]">
            {noVerdictNote}
          </div>
        )}
        {/* Where this page sits in the server's ledger, and what the filters
            did. The old page showed the WINDOW's length as a total and said
            nothing about which events had never been fetched. */}
        <div className="mono text-2xs text-text-muted">
          {range.label}
          {range.remaining > 0 && ` — ${range.remaining.toLocaleString("en-US")} more on later pages.`}
          {filtersActive ? " Filters run on the server over the whole log." : " No filters: every event the server holds is in this walk."}
          {searchFields?.length ? ` Search covers ${searchFields.join(", ")}.` : ""}
          {sortDescriptor && " Column sort applies to this page only."}
          {safePage > 1 && pin && ` This walk is pinned to the ledger as of ${new Date(pin).toLocaleString()}; events appended since are not shown — change a filter or reload to start a new walk.`}
        </div>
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
          <HeroButton
            variant="outline"
            size="sm"
            onPress={exportAudit}
            isDisabled={exporting}
            aria-label="Download the whole filtered audit ledger as JSONL (every matching event, not just this page)"
          >
            {exporting ? "Exporting…" : "Export JSONL"}
          </HeroButton>
          {exportError && <span className="mono text-2xs text-vermilion">export failed: {exportError}</span>}
          {fullVerify.events != null && !fullVerify.running && !fullVerify.error && (
            <span className="mono text-2xs text-text-muted">{fullVerify.events} events{fullVerify.checkedAt ? ` · ${new Date(fullVerify.checkedAt).toLocaleTimeString()}` : ""}</span>
          )}
          {fullVerify.error && <span className="mono text-2xs text-text-muted">verify failed: {fullVerify.error}</span>}
        </div>}>
          {loading ? <div className="p-4 space-y-2">{[...Array(5)].map((_, i) => <Skeleton key={i} className="h-4 w-full" />)}</div>
          : loadError ? <EmptyState title="Could not load audit events" description="The request failed — this is a load error, not an empty log." action={<Button variant="primary" onClick={() => load(pin)}><RotateCcw size={14} className="shrink-0" />Retry</Button>} />
          : events.length === 0 ? <EmptyState title="No audit events" description={
            data === null
              ? "Actions will appear here as they occur — enrollment, triage, approvals, and more."
              : query.q
                ? `No event matches “${query.q}” in ${searchFields?.length ? searchFields.join(", ") : "action, target type, target id or actor"}. The server searched the whole log for this filter, not a loaded window — but it does not read the event payload text, so an event that recorded that value only inside its before/after JSON will not match here. Export /api/v1/audit to search payloads.`
                : filtersActive
                  ? "No event matches the current action / date filter. The server filtered the whole ledger, so this is the log's answer for that scope — not a page that failed to load."
                  : "This page of the ledger is empty. Use “Verify full chain” or export /api/v1/audit for the complete log."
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
                            {/* FE-010: HeroUI's Tooltip.Trigger renders its own
                                div role="button" with a tabIndex whether or not
                                anyone named it, so an UNNAMED trigger here was a
                                blank stop in the tab order six times per audit
                                row. These wrap a non-interactive span, which is
                                the documented use for a trigger — they just have
                                to say which cell they explain. */}
                            <Tooltip>
                              <Tooltip.Trigger aria-label={`Event time ${fmtDateTime(e.createdAt)} — the relative time is in the tooltip`}><span>{fmtDateTime(e.createdAt)}</span></Tooltip.Trigger>
                              <Tooltip.Content>{e.createdAt ? timeAgo(e.createdAt) : "—"}</Tooltip.Content>
                            </Tooltip>
                          </Table.Cell>
                          <Table.Cell>
                            <Chip color={String(e.action || "").includes("approved") ? "success" : String(e.action || "").includes("failed") ? "danger" : "default"} variant="soft" size="sm" className="font-mono text-2xs">
                              <Tooltip>
                                <Tooltip.Trigger aria-label={`Action ${humanAuditAction(e.action || "")} — the raw event name is in the tooltip`}><span>{humanAuditAction(e.action || "")}</span></Tooltip.Trigger>
                                <Tooltip.Content>{e.action}</Tooltip.Content>
                              </Tooltip>
                            </Chip>
                          </Table.Cell>
                          <Table.Cell className="text-text-secondary">
                            <Tooltip>
                              <Tooltip.Trigger aria-label={`Target ${humanTarget(e)} — its type and id are in the tooltip`}><span>{humanTarget(e)}</span></Tooltip.Trigger>
                              <Tooltip.Content>{`${e.targetType || ""}/${e.targetId || ""}`}</Tooltip.Content>
                            </Tooltip>
                          </Table.Cell>
                          <Table.Cell className="text-text-muted text-2xs whitespace-nowrap">{e.actorId ? (String(e.actorId).includes("@") || String(e.actorId) === "system" ? e.actorId : shortHash(String(e.actorId), 8)) : "system"}</Table.Cell>
                          <Table.Cell className="mono text-2xs text-text-muted">
                            <Tooltip>
                              <Tooltip.Trigger aria-label={`Chain hash ${shortHash(e.hashChain)} — the full hash is in the tooltip`}><span className="block truncate max-w-[140px]">{shortHash(e.hashChain)}</span></Tooltip.Trigger>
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
                                            <Tooltip.Trigger aria-label={`Previous state: ${line}`}><div className="truncate">{line}</div></Tooltip.Trigger>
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
                                            <Tooltip.Trigger aria-label={`Resulting state: ${line}`}><div className="truncate">{line}</div></Tooltip.Trigger>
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
        {/* `total` is the SERVER's exact count for this filter and pin, and the
            page position is a request parameter — so this pager walks the
            ledger instead of slicing a window it happened to download. */}
        {!loading && !loadError && events.length > 0 && (
          <Pager page={safePage} totalPages={totalPages} pageSize={pageSize} pageSizes={[...AUDIT_PAGE_SIZES]} total={serverTotal}
            onPage={(p) => { setPage(p); setExpanded(null); }}
            onPageSize={(s) => { setPageSize(s); setPage(1); setExpanded(null); }} />
        )}
        <div className="text-2xs text-text-muted">Append-only, tamper-evident. Every remediation transition emits before/after JSON. Export via <span className="mono">/api/v1/audit</span> for SIEM.</div>
      </Content>
    </Shell>
  );
}
