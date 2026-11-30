"use client";
import { useEffect, useState, useCallback, useMemo, useRef, Suspense, Fragment, useLayoutEffect } from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { Shell, PageHeader, Content } from "../../components/shell";
import { EmptyState, ErrorState, RefreshButton } from "../../components/ui";
import { Pager } from "../../components/pager";
import { EvidenceDiff } from "../../components/evidence-diff";
import { FindingEvidenceModal } from "../../components/finding-evidence-modal";
import { hasEvidenceRecord } from "../../lib/evidence-view";
import { PopupToast } from "../../components/toast";
import { humanAction, humanStatus, isKbQuery, kbHintMessage, formatDeviceLifecycle, shouldShowVerifiedOpenNote, findingChipColor } from "../../components/format";
import { useRole } from "../../components/rbac";
import { capabilityFor } from "../../components/rbac";
import {
  Alert,
  Button,
  ButtonGroup,
  Calendar,
  Card,
  Checkbox,
  Chip,
  DatePicker,
  DateField,
  Drawer,
  Input,
  Label,
  Link as HeroUILink,
  ListBox,
  Modal,
  Pagination,
  ProgressBar,
  ScrollShadow,
  SearchField,
  Select,
  Skeleton,
  Slider,
  Spinner,
  Switch,
  Table,
  Tabs,
  TextArea,
  TextField,
  Tooltip,
} from "@heroui/react";
import type { SortDescriptor } from "@heroui/react";
import { parseDate } from "@internationalized/date";
import { ArrowUpCircle, Check, ChevronRight, EyeOff, FileText, LayoutGrid, Package, RotateCcw, Sparkles, Tag, Wrench, X } from "lucide-react";
import { FaCheckCircle, FaExclamationTriangle, FaTimesCircle, FaHourglassHalf, FaQuestionCircle, FaShieldAlt, FaBan } from "react-icons/fa";
import type { IconType } from "react-icons";
import { fetchApi, requireArrayField } from "../../components/api";
import { submitRemediationTask } from "../../components/remediation-actions";
import { RemediateKbModal } from "../../components/remediate-kb-modal";
import { deriveFindingPackage, pkgCell } from "../../lib/finding-package";
import {
  QueryParamsReader,
  applyRiskWindow,
  createGenerationGuard,
  effectiveRiskWindow,
  parseQueryState,
  queryEnum,
  queryFlag,
  queryNum,
  queryStr,
  useDraftQuery,
} from "../../lib/filter-query";
import { isOperatorClosedStatus, MIN_JUSTIFICATION_CHARS, triageBlocker, triageOpeningStatus, triageSubmitDisabled, type MitigationDraft } from "../../lib/findings-triage";
import { MITIGATION_CONTROL_TYPES } from "../../lib/finding-status";
import { unavailableAction } from "../../lib/unavailable-action";
import { useAiActionRegistry, useRegisterAiActions, useSetPageContext } from "../../components/page-context";
import { buildAiActions } from "../../lib/ai-actions";
import { AI_CONFIG_CHANGED_EVENT, isAiConfig, notifyAiOpen } from "../../lib/ai-types";
import {
  FINDING_STATUS_ALL,
  FINDING_STATUS_TABS,
  findingStatusRequestParam,
  findingStatusSelectionFrom,
  isOperatorClosedFindingStatus,
  isSettledFindingStatus,
} from "../../lib/finding-status";
import {
  canCreateRemediationForFinding,
  remediationTaskSource,
  type RemediationTaskSource,
} from "../../lib/remediation-eligibility";


type Filters = {
  kev: boolean;
  riskMin: number;
  group: string;
  /** A tab id from FINDING_STATUS_TABS, or FINDING_STATUS_ALL. Derived - see
   *  `lib/finding-status.ts`; this is NOT a place to spell out a status. */
  status: string;
};

/**
 * The status tab icons, keyed by the derived tab ids.
 *
 * Presentation only - which glyph reads best for "remediation approved" is a
 * judgement, not a vocabulary fact, and the KEYS are the derived ids rather
 * than a hand-typed list. A new server status renders with no icon until
 * somebody picks one, which is visible and harmless; the strip's id set is
 * pinned to the server's by `app/status-tabs.test.tsx`, so nothing can be
 * MISSING, and an un-iconed tab cannot be mistaken for an un-filtered one.
 */
const STATUS_TAB_ICONS: Record<string, IconType> = {
  open: FaHourglassHalf,
  triaged: FaQuestionCircle,
  remediation_approved: FaShieldAlt,
  in_progress: FaHourglassHalf,
  verified_fixed: FaCheckCircle,
  failed: FaBan,
  dismissed: FaTimesCircle,
  false_positive: FaExclamationTriangle,
  risk_accepted: FaShieldAlt,
};

/**
 * The columns the findings TABLE can draw a sort on - and therefore the only
 * `?sort=` values the URL parser honours.
 *
 * The SERVER whitelist is wider (`risk|sla|cve|status|firstSeen`) and
 * `buildParams` still forwards all of it, so a hand-written link may legitimately
 * ask for `firstSeen`. The console will not CLAIM an order it cannot show: a
 * `?sort=` with no matching column would leave the footer announcing a sort with
 * no header highlighted, which is the FE-022 shape wearing a label. So the URL is
 * parsed against the four the header actually renders, and a request for any other
 * key stays a plain default-order request.
 */
const SORTABLE_COLUMNS: readonly string[] = ["cve", "risk", "sla", "status"];

/** Identity compare for two RAC sort descriptors (both may be undefined). */
function sameSortDescriptor(a: SortDescriptor | undefined, b: SortDescriptor | undefined): boolean {
  if (!a || !b) return a === b;
  return a.column === b.column && a.direction === b.direction;
}

function pkgOf(f: any): string {
  // Canonical chain (mirror of backend/src/lib/finding-package.ts): software >
  // non-blank pkg/package > OS/EOL label > priorEvidence > scan target. The old
  // `e.pkg ?? ...` let a trivy pkg:"" render as a literally BLANK cell.
  return pkgCell(f, f?.device ? { os: f.device.os, osBuild: f.device.osBuild } : undefined);
}

/** Mirrors the server's `take: 500`; a full page may be incomplete. */
const ASSIGNEE_DIRECTORY_LIMIT = 500;

/**
 * The assignee directory is enabled-only. A preserved assignment to a disabled
 * user is therefore absent from a SUCCESSFUL, COMPLETE read and must read
 * "Disabled user", never as an unmatched select or a raw opaque id. A failed or
 * capped read is different: it proves nothing about the user's status, so it
 * says "Assignee unavailable".
 */
function assigneeLabel(assigneeId: string | null | undefined, assignees: any[], directoryComplete: boolean): string {
  if (!assigneeId) return "Unassigned";
  const match = assignees.find((u: any) => String(u.id) === String(assigneeId));
  if (match?.email) return String(match.email);
  return directoryComplete ? "Disabled user" : "Assignee unavailable";
}

// Evidence matched by alias rather than exact package evidence — a weak
// match the analyst should confirm before remediating. evidenceJson arrives
// as an object or a JSON string; anything else is not a weak match.
function isWeakMatch(f: any): boolean {
  let e: any = f?.evidenceJson;
  if (typeof e === "string") {
    try { e = JSON.parse(e); } catch { return false; }
  }
  return !!e && typeof e === "object" && (e as any).matchedAlias === true;
}

const WEAK_MATCH_TIP = "CVE matched by alias, not by exact package evidence — please confirm this finding applies to the host before remediating.";

function WeakMatchChip() {
  return (
    <Tooltip>
      {/* FE-010: this trigger wraps a NON-interactive chip, which is what
          HeroUI's Tooltip.Trigger is for - but HeroUI gives it role="button"
          and a tabIndex, so it reaches the tab order and has to say what it
          is. Unnamed, it was a blank stop in the queue. */}
      <Tooltip.Trigger aria-label="Weak match: this CVE matched by alias, not by exact package evidence"><span className="inline-flex"><Chip color="warning" variant="soft" size="sm" className="font-mono text-2xs">Weak match</Chip></span></Tooltip.Trigger>
      <Tooltip.Content>{WEAK_MATCH_TIP}</Tooltip.Content>
    </Tooltip>
  );
}

// kbSizeLine lives with the shared <RemediateKbModal>
// (components/remediate-kb-modal.tsx) — its only caller.

// ── Expandable package groups (shared by the fill loop + the table) ────
// Findings sharing a package on one host collapse into ONE group row
// (id "pkg:<deviceId>::<pkg>"); single-finding packages render flat.
type RowNode = {
  id: string;
  group: null | { pkg: string; host: string; deviceId: string; count: number; maxRisk: number; kev: boolean; openCount: number };
  finding: any | null;
  children: RowNode[];
};
function bucketKey(f: any): string {
  return `${String(f.deviceId)}::${pkgOf(f)}`;
}
function countCollapsedRows(list: any[]): number {
  const keys = new Set<string>();
  for (const f of list) keys.add(bucketKey(f));
  return keys.size;
}
function buildTree(list: any[], nameById: Record<string, string>): RowNode[] {
  const order: string[] = [];
  const buckets = new Map<string, any[]>();
  for (const f of list) {
    const key = bucketKey(f);
    if (!buckets.has(key)) { buckets.set(key, []); order.push(key); }
    buckets.get(key)!.push(f);
  }
  const out: RowNode[] = [];
  for (const key of order) {
    const members = buckets.get(key)!;
    if (members.length < 2) {
      const f = members[0];
      out.push({ id: String(f.id), group: null, finding: f, children: [] });
      continue;
    }
    const first = members[0];
    const risks = members.map((m: any) => (typeof m.riskScore === "number" ? m.riskScore : 0));
    out.push({
      id: `pkg:${key}`,
      group: {
        pkg: pkgOf(first),
        host: first.device?.hostname || nameById[String(first.deviceId)] || String(first.deviceId).slice(-8),
        deviceId: String(first.deviceId),
        count: members.length,
        maxRisk: Math.max(...risks),
        kev: members.some((m: any) => !!m.vulnerability?.kev),
        // DERIVED: `FINDING_SETTLED` is the server's own "this finding is done"
        // set. It was spelled out here as a sixth copy of a list the server
        // derives once, which is exactly how the evidence-verdict drift and the
        // attestation vocabulary happened.
        openCount: members.filter((m: any) => !isSettledFindingStatus(m.status)).length,
      },
      finding: null,
      children: members.map((m: any) => ({ id: String(m.id), group: null, finding: m, children: [] as RowNode[] })),
    });
  }
  return out;
}

// The route's query set is applied by the shared QueryParamsReader
// (lib/filter-query.ts) on mount AND on same-route query changes. It lives at
// module level in the shared module because a component defined inside the page
// would remount every render and stomp user edits.

// Page-window helper lives in the shared Pager (components/pager.tsx) —
// this page previously duplicated it line-for-line (fix #13). Re-exported
// here so any external importer keeps working.
export { pageWindow } from "../../components/pager";

export default function FindingsPage() {
  const { can, role } = useRole();
  const canUseAi = capabilityFor(role, "use_ai_assistant").allowed;
  const [assistantAvailable, setAssistantAvailable] = useState(false);
  const [aiConfigVersion, setAiConfigVersion] = useState(0);
  const pathname = usePathname();
  const router = useRouter();
  const [findings, setFindings] = useState<any[]>([]);
  const [stats, setStats] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [groups, setGroups] = useState<string[]>([]);
  const [devices, setDevices] = useState<any[]>([]);
  const [filters, setFilters] = useState<Filters>({ kev: false, riskMin: 0, group: "", status: FINDING_STATUS_ALL });
  // Search text is TWO values: `draft` tracks the input per keystroke and
  // `submitted` is what a request is allowed to use. Commits are debounced
  // (SEARCH_DEBOUNCE_MS) and carry a generation, so a burst of keystrokes
  // produces exactly one request carrying the final text.
  const search = useDraftQuery();
  // Search scroll lock: typing in any search bar must not move the page
  // scrollbar. The lock is captured BEFORE the state change (in onChange
  // handlers) and restored pre-paint on every search-driven render; it
  // unlocks after 800ms idle so manual scrolling always wins afterwards.
  const scrollLock = useRef({ y: 0, until: 0, mainH: 0, inners: [] as { el: HTMLElement; top: number }[] });
  const lockScroll = () => {
    const main = document.querySelector('main');
    scrollLock.current = {
      y: main ? main.scrollTop : window.scrollY,
      until: Date.now() + 2500,
      mainH: main ? main.scrollHeight : 0,
      inners: Array.from(document.querySelectorAll('.table__scroll-container, .scroll-shadow, [class*="scroll-container"]'))
        .map((el) => ({ el: el as HTMLElement, top: (el as HTMLElement).scrollTop }))
        .filter((s) => s.top > 0),
    };
  };
  const [deviceFilter, setDeviceFilter] = useState("");
  const [severityFilter, setSeverityFilter] = useState("All");
  const [dateFrom, setDateFrom] = useState("");
  const [dateTo, setDateTo] = useState("");
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(15);
  // Scroll lock restore v2: while a search is active (2.5s after the last
  // keystroke), EVERY render restores the exact pre-search scroll position
  // pre-paint - intermediate loading paints, data arrival, all of it. The
  // scrollbar physically cannot move until the window expires. The results
  // ScrollShadow also keeps a fixed height (min-h = max-h below) so the
  // document height - and the scrollbar thumb - never changes.
  useLayoutEffect(() => {
    const main = document.querySelector('main');
    if (!main) return;
    if (Date.now() > scrollLock.current.until) {
      if (main.style.minHeight) main.style.minHeight = '';
      return;
    }
    // Freeze the scrollable height so the browser cannot clamp the saved
    // scroll position when the filtered result set is shorter (the actual
    // cause of the scrollbar jumping during searches).
    if (scrollLock.current.mainH) main.style.minHeight = scrollLock.current.mainH + 'px';
    main.scrollTop = scrollLock.current.y;
    for (const s of scrollLock.current.inners) {
      if (s.el.isConnected) s.el.scrollTop = s.top;
    }
    const t = setTimeout(() => { main.style.minHeight = ''; }, 2600);
    return () => clearTimeout(t);
  });
  // Table view: "grouped" collapses same-package findings into expandable
  // group rows; "flat" lists every finding (the pre-grouping layout) — a big
  // expanded group can render thousands of rows and feel slow, so the user
  // picks. Persisted; does NOT change the result set, only the rendering.
  // NOTE: always renders "grouped" on first paint and applies the stored
  // choice in an effect — reading localStorage in the initializer would
  // render different footer text than the SSR HTML (React #418 hydration
  // mismatch) whenever "flat" was stored.
  type FindingsView = "grouped" | "flat";
  const [view, setView] = useState<FindingsView>("grouped");
  useEffect(() => {
    try { if (localStorage.getItem("vmr-findings-view") === "flat") setView("flat"); } catch {}
  }, []);
  function setViewPersisted(v: FindingsView) {
    setView(v);
    try { localStorage.setItem("vmr-findings-view", v); } catch {}
  }
  // True filtered count from the server (pre-pagination). Replaces the old
  // `findings.length` pager math, which was capped at the API's 500-row slice.
  // `null` = UNKNOWN: the last read either failed or did not carry a `total`, so
  // no count is being claimed. It is deliberately not 0 - a false zero is
  // indistinguishable from a clean queue, and the previous filter's number
  // printed beside the new filter's rows is the FE-022 shape in a number.
  const [serverTotal, setServerTotal] = useState<number | null>(0);
  // Internal page math needs a number; nothing PAINTS this one. It is only ever
  // read when rows are on screen, which means a read succeeded and the count is
  // known.
  const knownTotal = serverTotal ?? 0;
  // The SAME four numbers as `stats`, computed over the ACTIVE filters
  // (`scopedStats` on GET /findings). Two KINDS, never mixed in one run of
  // text: `stats` is a STOCK over every finding on record and does not move
  // when a filter narrows the table; `scopedStats` is a FLOW and is the only
  // one that may answer "how many of THESE". null = the server did not send it
  // (an older backend), in which case the page says nothing rather than
  // recomputing a number it cannot stand behind — see the header below.
  const [scopedStats, setScopedStats] = useState<{ total: number; kevCount: number; critical: number; overdue: number } | null>(null);
  // True once the server has no more rows for the current filters — only
  // then is the collapsed-row total (and page count) exact.
  const [exhausted, setExhausted] = useState(false);
  // Client accumulation cap: the fill loop below holds rows in memory, so an
  // unbounded queue (10k+ findings) would freeze the tab. Past the cap the
  // table stops accumulating and says so — refine filters to see the rest.
  // Server-side paging stays exact via serverTotal; only the client cache is capped.
  const [truncated, setTruncated] = useState(false);
  // KB reverse-search hint: GET /findings?q=KBnnnn returns `kbHint: {kb,cves}`
  // alongside (possibly zero) rows — drives the empty-state hint, never a table.
  const [kbHint, setKbHint] = useState<{ kb: string; cves: string[] } | null>(null);
  // Fill-loop cursors (refs: mutated across sequential fetches without
  // re-rendering mid-fill; mirrored into state once per ensurePage call).
  const nextOffsetRef = useRef(0);
  const exhaustedRef = useRef(false);
  const truncatedRef = useRef(false);
  const filterKeyRef = useRef("");
  // Response generation guard (lib/filter-query.ts): a slow response from a
  // superseded generation is dropped instead of painting over newer rows.
  // Lazy useState, not useRef: the guard is created once per page instance and
  // must keep a stable identity across renders (it is in ensurePage's deps).
  const [guard] = useState(createGenerationGuard);
  const findingsRef = useRef<any[]>([]);
  // Evidence-modal request id (adjacent linkedTasks `alive` pattern): rapid
  // row-hopping must never paint a stale finding's evidence.
  const evReqRef = useRef(0);
  // Server-side sorting (?sort=risk|sla|cve|status|firstSeen&dir=). Undefined
  // = the default KEV-first order. RAC cycles asc->desc->asc on repeat clicks;
  // the third click (arriving as ascending while descending is shown) clears.
  // The order is part of the ROUTE's query set (buildParams sends it, the
  // footer states it), so `applyParams` reads it back and resets it when the URL
  // omits it - see SORTABLE_COLUMNS and the applySortFromUrl block.
  const [sortDescriptor, setSortDescriptor] = useState<SortDescriptor | undefined>(undefined);
  const [prevSort, setPrevSort] = useState<{ column: string; direction: string } | null>(null);
  function handleSortChange(d: SortDescriptor) {
    const col = String(d.column);
    if (prevSort && prevSort.column === col && prevSort.direction === "descending") {
      setSortDescriptor(undefined);
      setPrevSort(null);
    } else {
      setSortDescriptor(d);
      setPrevSort({ column: col, direction: String(d.direction) });
    }
  }
  // Expandable package groups: expanded group ids ("pkg:<deviceId>:<pkg>").
  // Survives paging within the session; resets when filters change.
  const [expandedGroups, setExpandedGroups] = useState<Set<string>>(new Set());
  // Persisted column widths (localStorage) — resizing survives refresh and
  // refetch: widths load once at mount and are never reset by data loads.
  const [colWidths, setColWidths] = useState<Record<string, number>>(() => {
    try {
      const raw = typeof window !== "undefined" ? localStorage.getItem("vmr-cols:findings:main:v2") : null;
      return raw ? JSON.parse(raw) : {};
    } catch { return {}; }
  });
  function handleResizeEnd(widths: Map<any, any>) {
    try {
      const next: Record<string, number> = {};
      widths.forEach((w: any, k: any) => { next[String(k)] = Math.round(Number(w)); });
      setColWidths(next);
      localStorage.setItem("vmr-cols:findings:main:v2", JSON.stringify(next));
    } catch {}
  }
  const [selected, setSelected] = useState<any | null>(null);
  // The drawer's Ask AI action closes the drawer but keeps the selected record
  // available to the assistant until another finding is opened.
  const [pinnedFinding, setPinnedFinding] = useState<any | null>(null);
  const activeFinding = selected ?? pinnedFinding;
  // Gate the drawer handoff on the same server truth the floating assistant
  // uses. A drawer that closes and dispatches with no panel is a dead end.
  useEffect(() => {
    if (!canUseAi) {
      setAssistantAvailable(false);
      return;
    }
    let alive = true;
    fetchApi("/ai/config")
      .then((body: unknown) => {
        if (!alive) return;
        if (!isAiConfig(body)) { setAssistantAvailable(false); return; }
        setAssistantAvailable(body.enabled && !body.operatorDisabled && body.features.assistantEnabled);
      })
      .catch(() => { if (alive) setAssistantAvailable(false); });
    return () => { alive = false; };
  }, [canUseAi, aiConfigVersion]);
  useEffect(() => {
    const refresh = () => setAiConfigVersion((version) => version + 1);
    window.addEventListener(AI_CONFIG_CHANGED_EVENT, refresh);
    return () => window.removeEventListener(AI_CONFIG_CHANGED_EVENT, refresh);
  }, []);
  const [descExpanded, setDescExpanded] = useState(false);
  const [triageTarget, setTriageTarget] = useState<any | null>(null);
  const [bulkBusy, setBulkBusy] = useState(false);
  const [bulkDismissOpen, setBulkDismissOpen] = useState(false);
  const [bulkReason, setBulkReason] = useState("");
  // Bulk selection: ids of checked rows on this page (the drawer uses
  // `selected` for the open finding — different state, different name).
  // Stale ids are harmless — the server reports them per item (404).
  const [checked, setChecked] = useState<Set<string>>(new Set());
  const [triageStatus, setTriageStatus] = useState("triaged");
  const [triageReason, setTriageReason] = useState("");
  // F-04: optional expiry for a dismissal / risk acceptance (YYYY-MM-DD).
  const [triageUntil, setTriageUntil] = useState("");
  // F-05: compensating-control evidence for a `mitigated` finding.
  const [triageControlType, setTriageControlType] = useState("waf");
  const [triageReference, setTriageReference] = useState("");
  const [triageNotes, setTriageNotes] = useState("");
  // F-06: the tenant's assignable users, and the last assignment message.
  const [assignees, setAssignees] = useState<any[]>([]);
  const [assigneesLoaded, setAssigneesLoaded] = useState(false);
  const [assignMsg, setAssignMsg] = useState("");
  const [triageMsg, setTriageMsg] = useState("");
  const [triageLoading, setTriageLoading] = useState(false);
  // Sibling package-level decision affordance (round-5 B1): triaging one
  // proven-FP CVE of a package usually applies to its siblings - the backend
  // returns them so we can offer one-click inheritance instead of re-flagging.
  const [triageSiblings, setTriageSiblings] = useState<any[]>([]);
  const [fetchError, setFetchError] = useState("");

  const canTriage = can("triage");

  // F-06: the assignee picker's source. Viewer/Auditor get a 403, which is
  // ignored (they cannot assign anyway). One fetch per page load. Keep a failed
  // read distinct from a successful empty directory: only a complete read
  // justifies labelling a missing assignment "Disabled user".
  useEffect(() => {
    let alive = true;
    fetchApi("/findings/assignees")
      .then((j: any) => {
        if (!alive) return;
        setAssignees(requireArrayField(j, "users", "/findings/assignees"));
        setAssigneesLoaded(true);
      })
      .catch(() => { if (alive) { setAssignees([]); setAssigneesLoaded(false); } });
    return () => { alive = false; };
  }, []);
  /* MERGED (FE-038 x FE-010). Two facts about the same line:
   *
   *   1. FE-038: this is the ROLE half ONLY. Whether a given ROW may be
   *      remediated is the predicate's question (`eligibilityFor` below), and
   *      the old `canRemediate` was used as the whole answer, so every row in
   *      the queue offered an enabled Remediate regardless of its status —
   *      including `verified_fixed` and `in_progress`, which the server refuses
   *      by name (`FINDING_NOT_REMEDIABLE`). It is kept for the two surfaces
   *      that genuinely have no single finding in hand (the BULK toolbar and
   *      the KB modal), never for a row.
   *
   *   2. FE-010: the key is `dispatch`, not `approve`. The refusal sentence is
   *      derived from the same key the gate is (`refusalSentence` in
   *      components/rbac.tsx), and the button creates a task and hands it to
   *      the agent, which is what `dispatch` names. `PERM_MAP.dispatch` and
   *      `PERM_MAP.approve` hold the IDENTICAL role array, so not one role's
   *      permissions change; only the words moved, and the old words were wrong
   *      (they said "Operator+" for a gate that has been Analyst+ for a while). */
  const canRemediate = can("dispatch");
  const [remMsg, setRemMsg] = useState("");
  // Single-flight remediate (dashboard remPendingId / remediations busyId
  // pattern): double-clicks must not queue duplicate tasks.
  const [remBusyId, setRemBusyId] = useState<string | null>(null);
  const [kbPrompt, setKbPrompt] = useState<any | null>(null);
  // KB prompt internals (lookup, MSU fetch/upload, multi-select) live in the
  // shared <RemediateKbModal> (components/remediate-kb-modal.tsx) — the
  // dashboard opens the same modal, so both surfaces stay identical.

  async function handleRemediate(f: any, kbOverride?: string) {
    if (remBusyId) return;
    setRemBusyId(f.id);
    try {
      // Single routing contract shared with the dashboard
      // (components/remediation-actions.ts) — KB/OS/lang handling lives there.
      setRemMsg(await submitRemediationTask(f, kbOverride));
    } catch (e: any) {
      setRemMsg(e?.status ? `Couldn't create the remediation task: ${String(e.message || `error ${e.status}`).slice(0, 80)}.` : String(e?.message || "Network error — couldn't reach the API (is backend on :3001?)").slice(0, 140));
    } finally {
      setRemBusyId(null);
    }
    setTimeout(() => setRemMsg(""), 6000);
  }

  // Identity of the current result set: any change restarts accumulation
  // from server offset 0 (filter/sort/pageSize all reorder the queue).
  // The search text enters through `search.submitted`, NOT the per-keystroke
  // draft, so typing never changes this key.
  const filterKey = useMemo(() => JSON.stringify({
    f: filters, q: search.submitted, d: deviceFilter, s: severityFilter, df: dateFrom, dt: dateTo,
    ps: pageSize, sort: sortDescriptor,
  }), [filters, search.submitted, deviceFilter, severityFilter, dateFrom, dateTo, pageSize, sortDescriptor]);

  // ONE effective risk/severity window for every request. The stricter lower
  // bound wins (the severity band never overwrites the risk slider, and the
  // slider never widens the band) and an unsatisfiable pair is reported so the
  // page can say "this filter cannot match" instead of answering with rows
  // that ignore one of the two filters.
  const riskWindow = effectiveRiskWindow(filters.riskMin, severityFilter);

  // Query params shared by every fill fetch (server applies ALL filters +
  // sort; only limit/offset vary per fetch).
  function buildParams(limit: number, offset: number) {
    const params = new URLSearchParams();
    if (filters.kev) params.set("kev", "true");
    applyRiskWindow(params, riskWindow);
    if (filters.group) params.set("group", filters.group);
    const q = search.submitted.trim();
    if (q) params.set("q", q);
    if (deviceFilter) params.set("deviceId", deviceFilter);
    if (dateFrom) params.set("firstSeen_from", dateFrom);
    if (dateTo) params.set("firstSeen_to", dateTo);
    const statusParam = findingStatusRequestParam(filters.status);
    if (statusParam) params.set("status", statusParam);
    if (isOperatorClosedFindingStatus(filters.status)) params.set("includeDismissed", "true");
    // sorting (server-side; default KEV-first when unset)
    if (sortDescriptor) {
      const col = String(sortDescriptor.column);
      if (["risk", "sla", "cve", "status", "firstSeen"].includes(col)) {
        params.set("sort", col);
        params.set("dir", sortDescriptor.direction === "descending" ? "desc" : "asc");
      }
    }
    params.set("limit", String(limit));
    params.set("offset", String(offset));
    return params;
  }

  // The table renders COLLAPSED rows (a package group = one row) but the
  // server pages FINDINGS — 15 same-package findings would render as a
  // single row. So we accumulate wide server slices (FILL_LIMIT) until the
  // collapsed rows cover the requested UI page (uiPage*pageSize), bounded
  // per call, and the table slices a full pageSize window of rows.
  // UI page p = collapsed rows [(p-1)*pageSize, p*pageSize).
  const FILL_LIMIT = 500; // backend max is 1000; 500 rows ≈ 1 quick query
  const FILL_FETCH_CAP = 16; // worst case (7.7k one package) exhausts in a call
  const ACCUM_CAP = 2000; // max rows held in memory per filter set (see `truncated`)
  const ensurePage = useCallback(async (uiPage: number, reset: boolean, manual = false) => {
    const myReq = guard.claim();
    const alive = () => guard.alive(myReq);
    // A genuine RESULT-SET change (not a manual refresh, not a page click) is
    // the case where what is on screen stops being an answer to the request.
    const filterChanged = filterKeyRef.current !== filterKey;
    if (reset || filterChanged) {
      filterKeyRef.current = filterKey;
      nextOffsetRef.current = 0;
      exhaustedRef.current = false;
      truncatedRef.current = false;
      findingsRef.current = [];
      setExhausted(false);
      setTruncated(false);
      setKbHint(null);
      // The scoped numbers describe the PREVIOUS filter set until the new
      // response lands; clearing them stops the header from answering
      // "how many of these" with the last filter's count.
      setScopedStats(null);
      if (filterChanged) {
        // The rows on screen answer the PREVIOUS filter set. Keeping them makes
        // the failure banner ("Refresh failed - showing cached rows") describe a
        // queue that was never this request's answer - a control that changed
        // the request and left the derived state lying. A manual refresh keeps
        // its rows on purpose: there the cache IS the answer to this request.
        setFindings([]);
        setServerTotal(null);
      }
    }
    if (!riskWindow.satisfiable) {
      // The risk floor sits above the severity ceiling: no row can match, and
      // asking the server would answer with the severity band alone (ignoring
      // the floor) or with an empty list that reads like a real "no findings".
      // Issue no request; the filter bar states the contradiction instead.
      findingsRef.current = [];
      setFindings([]);
      // An unsatisfiable filter is a real zero, not an unknown: no row can match
      // it, and the page says so in the filter bar.
      setServerTotal(0);
      setScopedStats(null);
      setExhausted(true);
      setTruncated(false);
      setLoading(false);
      setRefreshing(false);
      setFetchError("");
      return;
    }
    if (manual) setRefreshing(true);
    setLoading(true);
    setFetchError("");
    try {
      let fetches = 0;
      // Fill target depends on the view: flat needs pageSize FINDINGS,
      // grouped needs pageSize COLLAPSED rows (a group counts as one).
      const covered = () => (view === "flat" ? findingsRef.current.length : countCollapsedRows(findingsRef.current));
      while (!exhaustedRef.current && fetches < FILL_FETCH_CAP &&
          covered() < uiPage * pageSize) {
        const params = buildParams(FILL_LIMIT, nextOffsetRef.current);
        const path = `/findings?${params.toString()}`;
        const j = await fetchApi(path);
        if (!alive()) return; // superseded by a newer reset/page — drop it
        // A MISSING `findings` list is a FAILED READ, not an empty queue. The
        // old `j.findings || []` answered "No findings" — a clean, healthy
        // fleet — for a body the transport never really delivered, which is the
        // one thing an empty queue is not allowed to mean.
        const rows: any[] = requireArrayField(j, "findings", path);
        // `total` drives the pager AND the footer's "N findings" line. A missing
        // one is UNKNOWN, not zero and not "the previous filter's value":
        // leaving the old number in place printed one filter's count beside
        // another filter's rows.
        if (typeof j.total !== "number" || !Number.isFinite(j.total) || j.total < 0) {
          throw new Error(`${path} did not carry a numeric total`);
        }
        findingsRef.current = [...findingsRef.current, ...rows];
        if (findingsRef.current.length >= ACCUM_CAP) {
          findingsRef.current = findingsRef.current.slice(0, ACCUM_CAP);
          truncatedRef.current = true;
          exhaustedRef.current = true; // stop paging: further rows are dropped, not shown
        }
        nextOffsetRef.current += rows.length;
        setServerTotal(j.total);
        if (j.stats) setStats(j.stats);
        if (j.scopedStats) setScopedStats(j.scopedStats);
        // KB reverse-search hint rides every slice identically — keep the latest.
        if (j.kbHint && typeof j.kbHint.kb === "string") {
          setKbHint({ kb: j.kbHint.kb, cves: Array.isArray(j.kbHint.cves) ? j.kbHint.cves.map((c: any) => String(c)) : [] });
        }
        if (rows.length < FILL_LIMIT) exhaustedRef.current = true;
        fetches++;
      }
      if (!alive()) return;
      setFindings([...findingsRef.current]);
      setExhausted(exhaustedRef.current);
      setTruncated(truncatedRef.current);
    } catch {
      if (alive()) setFetchError("Failed to load findings. Check the API and retry.");
    }
    if (alive()) { setLoading(false); setRefreshing(false); }
    // NOTE: buildParams intentionally reads render-scope filter state; the
    // useCallback dep list pins it to the same filterKey identity.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [filterKey, filters, deviceFilter, severityFilter, dateFrom, dateTo, pageSize, sortDescriptor, view, riskWindow.min, riskWindow.max, riskWindow.satisfiable, guard]);

  // The route's query set has been parsed at least once. Until then no request
  // is issued (see the filter effect below).
  const [urlApplied, setUrlApplied] = useState(false);
  const pagerPrimed = useRef(false);

  useEffect(() => {
    // Any result-set change restarts from UI page 1 with a fresh accumulation.
    // (view is deliberately NOT a dep — switching views keeps page + cache.)
    // Gated on urlApplied: the reader is a CHILD, so its effect commits after
    // this one. Without the gate a deep link (/findings?status=open) fired one
    // unfiltered request for the default filter set before the URL was ever
    // parsed — a full-table fetch whose rows were thrown away a tick later.
    if (!urlApplied) return;
    setPage(1);
    setExpandedGroups(new Set());
    void ensurePage(1, true);
  }, [filterKey, urlApplied]);

  useEffect(() => {
    // Pager navigation fills forward through the accumulation (Next clicks
    // fetch incrementally; already-loaded pages render instantly). A view
    // switch re-ensures too (flat may need more raw findings loaded).
    // ensurePage identity changes are owned by the filter effect above, whose
    // first run covers the initial page 1 - so this one primes on mount instead
    // of issuing a second, identical request for the same filter set.
    if (!urlApplied) return;
    if (!pagerPrimed.current) { pagerPrimed.current = true; return; }
    void ensurePage(page, false);
  }, [page, view, urlApplied]);

  // Deep link support (dashboard charts, device pages, remediations CVE links):
  // /findings?deviceId=x&severity=High&kev=true&status=open&q=CVE-... .
  // The shared reader reports every useSearchParams transition, and the parse
  // below REPLACES the whole filter set: a param the URL no longer carries is
  // reset to its default, so navigating to a bare /findings cannot leave a
  // status/severity/device/search filter applied.
  const applyParams = useCallback((p: URLSearchParams) => {
    const next = parseQueryState(p, {
      kev: queryFlag(),
      riskMin: queryNum(0, 100, 0),
      group: queryStr(),
      // Whitelist AND canonicalise in one step: `findingStatusSelectionFrom`
      // turns the verified alias class into the one tab that covers it and
      // drops junk, so `selectedKey` can never name a tab that is not rendered
      // (a raw parse left the strip showing NOTHING selected while the table
      // was filtered). See lib/finding-status.ts.
      status: (raw) => findingStatusSelectionFrom(raw),
      deviceId: queryStr(),
      severity: queryEnum(["All", "Critical", "High", "Medium", "Low"], "All"),
      q: queryStr(),
      dateFrom: queryStr(),
      dateTo: queryStr(),
      // `sort`/`dir` are part of the route's OWN request query set, so a
      // COMPLETE parser reads them back - and, like every other key, RESETS
      // them when the URL omits them. Before this, a column-header click
      // survived every later navigation: the URL said nothing about the order
      // while the footer kept announcing one, and a bookmarked
      // `?sort=sla&dir=asc` was silently dropped on arrival. That is FE-022 in a
      // label: a control the operator can set by URL that the page ignores.
      sort: queryEnum<string>(SORTABLE_COLUMNS, ""),
      dir: queryEnum(["asc", "desc"], "asc"),
    });
    setFilters({ kev: next.kev, riskMin: next.riskMin, group: next.group, status: next.status });
    setDeviceFilter(next.deviceId);
    setSeverityFilter(next.severity);
    setDateFrom(next.dateFrom);
    setDateTo(next.dateTo);
    // The URL is the order's source of truth, and the order is one of the
    // things this page shows. Functional updates so an unchanged sort keeps its
    // identity (a fresh descriptor object on every reader pass would re-render
    // the table for nothing).
    const nextSort: SortDescriptor | undefined = next.sort
      ? { column: next.sort, direction: next.dir === "asc" ? "ascending" : "descending" }
      : undefined;
    setSortDescriptor((prev) => (sameSortDescriptor(prev, nextSort) ? prev : nextSort));
    setPrevSort((prev) => {
      const nextPrev = nextSort ? { column: String(nextSort.column), direction: String(nextSort.direction) } : null;
      if (prev === null && nextPrev === null) return prev;
      if (prev && nextPrev && prev.column === nextPrev.column && prev.direction === nextPrev.direction) return prev;
      return nextPrev;
    });
    // A query that came from the URL applies immediately - there is no burst to
    // debounce, and the user did not type it. `search.reset` is stable, so the
    // reader's effect identity does not change on every render.
    search.reset(next.q);
    setUrlApplied(true);
  }, [search.reset]);
  // (QueryParamsReader below, module-level, applies URL params incl. same-route navs.)

  const reloadDevices = useCallback(() => {
    fetchApi("/devices")
      .then(d => {
        // The device dropdown and the group list ARE filter controls. A body
        // without `devices` used to leave both silently empty, so "All devices"
        // offered no options and the operator had no way to tell a broken read
        // from a fleet with one device. A missing key is a failure, not an
        // empty fleet; the catch below turns it into the page's error state.
        const devs: any[] = requireArrayField(d, "devices", "/devices");
        setDevices(devs);
        const gs = [...new Set(devs.map((x: any) => x.group).filter(Boolean))] as string[];
        setGroups(gs);
      })
      .catch(() => { setFetchError("Failed to load findings. Check the API and retry."); });
  }, []);

  useEffect(() => {
    // load groups from devices
    reloadDevices();
  }, [reloadDevices]);

  // id -> hostname map for the device filter + table fallback
  const deviceNameById = useMemo(() => {
    const m: Record<string, string> = {};
    for (const d of devices) {
      if (d && d.id) m[String(d.id)] = d.hostname || String(d.id);
    }
    return m;
  }, [devices]);

  // The ONE host label for a finding row, in the order this page has always
  // used it: the joined device row, then the fleet map, then the id tail. It
  // was restated at three call sites; the row action's aria-labels need the
  // same string, and an action named "Remediate" on a 400-row queue tells a
  // screen-reader user nothing about WHICH row they are on.
  const hostOf = (f: any): string =>
    f?.device?.hostname || deviceNameById[String(f?.deviceId)] || (f?.deviceId ? String(f.deviceId).slice(-8) : "");

  // What a row action acts ON. The host alone is not enough: a host routinely
  // carries dozens of open findings, so two rows on HOST-1 would still announce
  // the same "Triage HOST-1". The CVE is what makes one row's control
  // distinguishable from the next, and a queue is read one control at a time.
  const actionSubject = (f: any): string => {
    const cve = f?.vulnerability?.cveId;
    return cve ? `${cve} on ${hostOf(f)}` : hostOf(f);
  };

  /* ── FE-010: the OTHER kind of refusal, and the one this helper keeps
     separate from the role refusal above. The reader's role is irrelevant here
     — the SUBJECT is the cause — so there is no role clause at all. It still
     has to name the action, because the sentence beside a greyed-out "OS
     upgrade" icon is the only thing that says WHY the greyed-out icon is there
     at all. Written once, because it was written three times (dashboard, row,
     drawer) and the three had drifted apart. */
  const noPatchFor = (f: any): string =>
    `OS upgrade: no patch exists for ${f?.vulnerability?.cveId || "this CVE"} — this host runs ${f?.device?.os || "an OS"} build ${f?.device?.osBuild || "?"}, which is end of life, so Windows Update cannot deliver the fix. Replace the OS or apply a compensating control.`;

  /* ── FE-010: the role-shaped refusals this page still owns directly. Only
     the Remediate actions go through the eligibility predicate; Triage, Reopen
     and Bulk-dismiss have no finding-state half, so they stay on `capabilityFor`
     with a per-subject consequence clause. The SENTENCE is still composed in
     exactly one place (`refusalSentence` in components/rbac.tsx) — these pass a
     CLAUSE, never a hand-written sentence. */
  const triageRefusal = (subject: string) =>
    capabilityFor(role, "triage", `records your triage decision on ${subject}, which is what starts its remediation clock and its SLA`);
  const reopenRefusal = (subject: string) =>
    capabilityFor(role, "reopen", `clears the dismissal on ${subject} and returns it to the open queue, where it counts against its SLA again`);
  const dismissRefusal = (n: number) =>
    capabilityFor(role, "dismiss_finding", `closes ${n} selected finding${n === 1 ? "" : "s"} and writes ${n === 1 ? "the dismissal" : "each dismissal"} with your justification to the audit trail`);

  // ── Remediation eligibility ────────────────────────────────────────────
  //
  // The queue asks ONE predicate for every row action, so a row, the detail
  // drawer and the dashboard cannot answer "may this be remediated?" three
  // different ways (lib/remediation-eligibility.ts).
  //
  // The queue itself holds NO task list, so it passes no source and the
  // predicate reports the live-task question as `unknown` — which is the truth
  // and is deliberately NOT a clearance: `GET /findings` carries no task state
  // at all, so "no open task" is not a fact this page could read. The server
  // answers it authoritatively and names the task in its refusal.
  //
  // The DRAWER is different, and honestly so: `GET /findings/:id` returns
  // `linkedTasks` from an UNBOUNCED read of that one finding's tasks — no
  // limit, no offset — so the list it returns is the finding's whole task
  // history, and `total === length` is a fact rather than an assumption. That
  // is the one place on this page where the open-task rule can actually be
  // evaluated, and it is built from what the server sent. The memo itself lives
  // next to the `linkedTasks` state it reads, below.
  //
  // MERGED (FE-038 x FE-010): `does` is the per-row consequence — which build,
  // which host — folded into the ONE composed sentence by the predicate, so the
  // role half of every refusal below is DERIVED and still names this row.
  const eligibilityFor = (f: any, source: RemediationTaskSource | null = null, does?: string) =>
    canCreateRemediationForFinding(f, role, source, does);
  /** The consequence clause for a row: the build it would install, here. */
  const kbConsequence = (f: any) =>
    `queues a Windows update to install build ${f?.evidenceJson?.os?.fixedBuild} on ${hostOf(f)}, fixing ${f?.vulnerability?.cveId || "this finding"}`;
  /** The consequence clause for a row: the task it would queue, here. */
  const packageConsequence = (f: any) =>
    `dispatches a ${humanAction(f?.evidenceKind || "package_update")} task to ${hostOf(f)} so its agent applies the fix for ${f?.vulnerability?.cveId || "this finding"}`;
  /** Whichever of the two applies to this row. */
  const consequenceFor = (f: any) => (f?.evidenceJson?.os ? kbConsequence(f) : packageConsequence(f));

  /**
   * The drawer's Remediate control for the SELECTED finding.
   *
   * Same predicate as the row, and the ONE place on this page that can also ask
   * the live-task question: `linkedTaskSource` is built from the per-finding
   * read (unbounded, so complete) rather than from the queue's own paginated
   * list. That is why a finding with a task already waiting for approval is
   * refused HERE with the task named, while the same finding's queue row — which
   * has no task list to read — offers the control and lets the server refuse.
   * Both are honest; only one of them had the evidence.
   */
  const selectedDrawerRemediationAction = () => {
    const f = selected;
    if (!f) return null;
    const osRow = !!f?.evidenceJson?.os;
    const osPatchable = !!(f?.evidenceJson?.os?.fixedBuild && f?.evidenceJson?.os?.fixedBuild !== "*");
    if (osRow && !osPatchable) {
      return unavailableAction({
        label: "OS upgrade for",
        subject: actionSubject(f),
        reason: noPatchFor(f),
        icon: <ArrowUpCircle size={14} className="shrink-0" />,
      });
    }
    const elig = eligibilityFor(f, linkedTaskSource, consequenceFor(f));
    if (!elig.allowed) {
      return unavailableAction({
        label: osRow ? "Remediate knowledge base for" : "Remediate",
        subject: actionSubject(f),
        reason: elig.reason,
        icon: osRow ? <ArrowUpCircle size={14} className="shrink-0" /> : <Wrench size={14} className="shrink-0" />,
      });
    }
    if (osRow) {
      return (
        <Tooltip>
          <Button variant="secondary" size="sm" onPress={() => { setKbPrompt(f); }}><Package size={14} className="shrink-0" />Remediate KB…</Button>
          <Tooltip.Content>{`Remediate this OS CVE via a Windows update (KB) — installed build ${f?.evidenceJson?.os?.fullBuild || "?"}, fixed in ${f?.evidenceJson?.os?.fixedBuild || "?"}`}</Tooltip.Content>
        </Tooltip>
      );
    }
    return (
      <Button variant="secondary" size="sm" onPress={() => handleRemediate(f)} isPending={remBusyId === f.id} isDisabled={remBusyId !== null}>
        <Wrench size={14} className="shrink-0" />Remediate
      </Button>
    );
  };

  /**
   * The row's Remediate cell, in one renderer.
   *
   * It used to be an inline four-way ternary whose gate was `canRemediate` for
   * the whole thing, which is why an `in_progress` or `verified_fixed` row in a
   * 400-row queue carried a live Remediate button: the gate only ever asked
   * whether the READER was allowed, never whether the ROW could be worked.
   *
   * Order inside the cell, and it is not arbitrary: an end-of-life OS is
   * unpatchable by any Windows update, which is a fact about the CVE's fix and
   * the most useful thing to tell an operator, so it is stated before the
   * eligibility gate rather than after it. Everything else asks the predicate.
   */
  const remediationRowAction = (f: any) => {
    const subject = actionSubject(f);
    const osRow = !!f?.evidenceJson?.os;
    const osPatchable = !!(f?.evidenceJson?.os?.fixedBuild && f?.evidenceJson?.os?.fixedBuild !== "*");
    if (osRow && !osPatchable) {
      return unavailableAction({
        label: "OS upgrade for",
        subject,
        reason: noPatchFor(f),
        variant: "ghost",
        iconOnly: true,
        icon: <ArrowUpCircle size={14} />,
      });
    }
    const elig = eligibilityFor(f, null, consequenceFor(f));
    if (!elig.allowed) {
      return unavailableAction({
        label: osRow ? "Remediate knowledge base for" : "Remediate",
        subject,
        reason: elig.reason,
        variant: "ghost",
        iconOnly: true,
        icon: osRow ? <ArrowUpCircle size={14} /> : <Wrench size={14} />,
      });
    }
    if (osRow) {
      return (
        <Tooltip>
          <Button isIconOnly variant="ghost" size="sm" aria-label={`Remediate knowledge base for ${subject}`} onPress={() => { setKbPrompt(f); }}>
            <Package size={14} />
          </Button>
          <Tooltip.Content>{`Installs Windows build ${f?.evidenceJson?.os?.fixedBuild} on ${hostOf(f)}, fixing ${f?.vulnerability?.cveId || "this finding"}.`}</Tooltip.Content>
        </Tooltip>
      );
    }
    return (
      <Tooltip>
        <Button isIconOnly variant="ghost" size="sm" aria-label={`Remediate ${subject}`} onPress={() => handleRemediate(f)} isPending={remBusyId === f.id} isDisabled={remBusyId !== null}>
          <Wrench size={14} />
        </Button>
        <Tooltip.Content>{`Dispatches a ${humanAction(f?.evidenceKind || "package_update")} task to ${hostOf(f)} so its agent applies the fix for ${f?.vulnerability?.cveId || "this finding"}.`}</Tooltip.Content>
      </Tooltip>
    );
  };

  // Grouping runs over the WHOLE accumulation (not one server page), so a
  // package split across fetch boundaries still collapses into one group.
  // Flat view skips grouping entirely (tree still built — countCollapsedRows
  // in the fill loop needs the same buckets — but is not rendered).
  const tree: RowNode[] = useMemo(() => buildTree(findings, deviceNameById), [findings, deviceNameById]);

  // UI pages are windows over DISPLAYED rows: collapsed rows in grouped view
  // (a group = one row), raw findings in flat view. serverTotal counts
  // FINDINGS, so in grouped view it is only an upper bound until exhausted —
  // then the pager clamps to the exact rows. `knownTotal` is `serverTotal` with
  // its unknown case resolved to 0: it only sizes the page window, and the
  // window is only reachable once a read landed rows (and a count).
  const serverPages = Math.max(1, Math.ceil(knownTotal / pageSize));
  const groupedTotalPages = exhausted ? Math.max(1, Math.ceil(tree.length / pageSize)) : serverPages;
  const flatLoadedTotal = exhausted ? findings.length : knownTotal;
  const flatTotalPages = Math.max(1, Math.ceil(flatLoadedTotal / pageSize));
  const totalPages = view === "flat" ? flatTotalPages : groupedTotalPages;
  const safePage = Math.min(Math.max(1, page), totalPages);
  const dataLen = view === "flat" ? findings.length : tree.length;
  let sliceStart = (safePage - 1) * pageSize;
  // Far jump past what is loaded (not yet exhausted): show the last loaded
  // window instead of an empty page; Next clicks keep filling forward.
  if (sliceStart >= dataLen && dataLen > 0) sliceStart = Math.max(0, dataLen - pageSize);
  const pageNodes = view === "flat" ? [] : tree.slice(sliceStart, sliceStart + pageSize);
  const flatPageFindings = view === "flat" ? findings.slice(sliceStart, sliceStart + pageSize) : [];
  const shownCount = view === "flat" ? flatPageFindings.length : pageNodes.length;
  const rowStart = dataLen === 0 ? 0 : sliceStart + 1;
  const rowEnd = sliceStart + shownCount;
  // Exact total for the pager once fully loaded (else findings approx).
  const pagerTotal = view === "flat" ? flatLoadedTotal : (exhausted ? tree.length : knownTotal);
  // Member findings of the DISPLAYED rows (drives the selection bridge).
  const displayedFindings = view === "flat"
    ? flatPageFindings
    : pageNodes.flatMap((n) => (n.group ? n.children.map((c) => c.finding) : [n.finding]));
  const groupMembers = useMemo(() => {
    const m = new Map<string, string[]>();
    for (const n of tree) {
      if (n.group) m.set(n.id, n.children.map((c) => c.id));
    }
    return m;
  }, [tree]);
  // Flattened render list. Grouped: the DISPLAYED page window of group
  // headers interleaved with visible members (expanding adds member rows
  // below the header, so the page may exceed pageSize while expanded).
  // Flat: every finding renders as its own row, no headers.
  const flatRows = useMemo(() => {
    if (view === "flat") return flatPageFindings.map((f: any) => ({ kind: "finding" as const, f }));
    const out: { kind: "group" | "finding"; node?: RowNode; f?: any; indented?: boolean }[] = [];
    for (const n of pageNodes) {
      if (!n.group) { out.push({ kind: "finding", f: n.finding }); continue; }
      out.push({ kind: "group", node: n });
      if (expandedGroups.has(n.id)) {
        for (const c of n.children) out.push({ kind: "finding", f: c.finding, indented: true });
      }
    }
    return out;
  }, [view, flatPageFindings, pageNodes, expandedGroups]);
  function toggleGroup(id: string) {
    setExpandedGroups((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  // (Page-1 reset + expanded-group reset on result-set change live in the
  // filterKey effect above, next to ensurePage.)

  // No window keydown Esc closer: the detail Drawer + triage/bulk-dismiss
  // Modals below are HeroUI overlays with onOpenChange — RAC already
  // dismisses on Esc. A second closer double-handles (one Esc closing three
  // layers at once, and stealing Esc from nested popovers).

  // ── Evidence modal ──────────────────────────────────────────────────────
  // Per-row action: fetches THIS finding's before/after attestation payload
  // and shows it in place. The old row button NAVIGATED to
  // /devices/:id#evidence, losing the finding context entirely (the device
  // page auto-picked some other finding) — that was the "Evidence shows the
  // wrong thing / nothing" bug.
  const [evTarget, setEvTarget] = useState<any>(null);
  const [evData, setEvData] = useState<any>(null);
  const [evLoading, setEvLoading] = useState(false);
  const [evMsg, setEvMsg] = useState("");
  async function openEvidence(f: any) {
    const myReq = ++evReqRef.current;
    const aliveEv = () => evReqRef.current === myReq;
    setEvTarget(f); setEvData(null); setEvLoading(true); setEvMsg("");
    try {
      const j = await fetchApi(`/reports/evidence/${f.deviceId}/${f.id}/diff`);
      if (!aliveEv()) return; // superseded by a newer open — drop it
      const ev = j.evidence || null;
      // FE-001: "is there a record" is the shared predicate, not an inline
      // content-only expression. The old expression counted only pre/post
      // content, so a stored record that carried a VERDICT and provenance
      // but no comparable payload was reported as "no evidence recorded
      // yet" — telling the operator to re-run a remediation that had
      // already run and already verified.
      if (hasEvidenceRecord(ev)) setEvData(ev);
      else setEvMsg("No evidence recorded yet for this finding — run a remediation and verify to generate a before/after attestation.");
    } catch (e: any) {
      if (!aliveEv()) return;
      setEvMsg(e?.status ? `Failed to load evidence: ${String(e.message || `error ${e.status}`).slice(0, 80)}` : `Failed to load evidence: ${String(e?.message || e).slice(0, 80)}`);
    }
    if (aliveEv()) setEvLoading(false);
  }

  // ── Linked tasks ──────────────────────────────────────────────────────
  // The finding-detail API (GET /findings/:id) may carry `linkedTasks`
  // [{id,status,action,updatedAt}]. The backend hasn't necessarily shipped
  // it yet — an absent/non-array field hides the drawer section entirely
  // instead of breaking.
  const [linkedTasks, setLinkedTasks] = useState<any[] | null>(null);
  const [linkedLoading, setLinkedLoading] = useState(false);
  // The active finding's id, as a plain value. "Active" means the open drawer
  // selection OR the finding pinned by the drawer's Ask AI handoff.
  const selectedId: string | null = activeFinding?.id ? String(activeFinding.id) : null;
  // Re-run the linked-task read when the SAME id changes source (selected →
  // pinned), because the drawer selection effect's cleanup would otherwise
  // leave an in-flight read retired after the pin.
  const activeFindingKey = selectedId ? `${selected ? "selected" : "pinned"}:${selectedId}` : null;
  // The drawer's task source. `total` is this list's OWN length because the
  // server read every task for this one finding with no limit — so the coverage
  // check the predicate applies is satisfied by a fact, not by an assumption.
  // `null` while the read is in flight or failed, which the predicate reports
  // as `openTask: "unknown"` rather than as a clearance.
  //
  // Deliberately NOT wrapped in `useMemo`. It is a map over ONE finding's task
  // history (a handful of rows) and it is read once, inside the drawer's
  // render; a manual memo here drew a `react-hooks/preserve-manual-memoization`
  // ERROR from the React Compiler lint ("existing memoization could not be
  // preserved") because the value is a conditional. The compiler memoizes it
  // on its own, so the manual wrapper was cost without benefit.
  const linkedTaskSource = remediationTaskSource(
    linkedTasks === null || !selectedId
      ? null
      : {
          // Rows carry {id,status,action,updatedAt}; the predicate matches on
          // findingId, which this per-finding read already scopes for us, so it
          // is stamped from the request that fetched them rather than restated
          // from each row.
          tasks: linkedTasks.map((t: any) => ({ id: t?.id, status: t?.status, findingId: selectedId })),
          total: linkedTasks.length,
        },
  );
  useEffect(() => {
    if (!activeFinding?.id) { setLinkedTasks(null); setLinkedLoading(false); return; }
    const embedded = (activeFinding as any).linkedTasks;
    if (Array.isArray(embedded)) { setLinkedTasks(embedded); setLinkedLoading(false); return; }
    let alive = true;
    setLinkedLoading(true);
    fetchApi(`/findings/${encodeURIComponent(String(activeFinding.id))}`)
      .then(j => { if (!alive) return; const lt = j?.finding?.linkedTasks; setLinkedTasks(Array.isArray(lt) ? lt : null); })
      .catch(() => { if (alive) setLinkedTasks(null); })
      .finally(() => { if (alive) setLinkedLoading(false); });
    return () => { alive = false; };
    // `activeFinding` is a state-owned object (selected or pinned), stable
    // until one of those states changes. Including it re-reads tasks when a
    // refreshed row replaces the pinned snapshot.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activeFindingKey, activeFinding]);

  // Keep the pinned snapshot current with refreshed rows and mutations without
  // stealing the drawer selection.
  useEffect(() => {
    if (!pinnedFinding) return;
    const fresh = findings.find((finding) => String(finding.id) === String(pinnedFinding.id));
    if (fresh && fresh !== pinnedFinding) setPinnedFinding(fresh);
  }, [findings, pinnedFinding]);

  // Optimized batch triage: ONE request for the whole selection (single HTTP
  // round-trip; server applies per-item rules and reports each outcome).
  async function bulkTriage(action: "dismiss" | "reopen", reason?: string) {
    const ids = [...checked];
    if (!ids.length) return;
    setBulkBusy(true);
    try {
      const j = await fetchApi("/findings/bulk", {
        method: "POST",
        json: { ids, action, reason },
      });
      const errs = (j.results || []).filter((r: any) => !r.ok);
      setRemMsg(
        j.failed
          ? `${j.ok} finding${j.ok === 1 ? "" : "s"} ${action === "dismiss" ? "dismissed" : "reopened"}, ${j.failed} refused${errs.length ? ` (${errs.slice(0, 2).map((r: any) => String(r.error || "no reason given")).join("; ")})` : ""}.`
          : `${action === "dismiss" ? "Dismissed" : "Reopened"} ${j.ok} finding${j.ok === 1 ? "" : "s"}.`
      );
      setChecked(new Set());
      void ensurePage(page, true);
    } catch (e: any) {
      setRemMsg(e?.status ? `Couldn't ${action === "dismiss" ? "dismiss" : "reopen"} the selected findings: ${String(e.message || `error ${e.status}`).slice(0, 80)}.` : "Network error — couldn't reach the API (is backend on :3001?)");
    }
    setBulkBusy(false);
    setTimeout(() => setRemMsg(""), 6000);
  }

  function confirmBulkDismiss() {
    const reason = bulkReason.trim();
    if (reason.length < MIN_JUSTIFICATION_CHARS || !can("approve")) return;
    setBulkDismissOpen(false);
    bulkTriage("dismiss", reason);
  }

  // Bulk findings -> tasks (GAP3): one call creates pending_approval tasks
  // for every actionable selection row; OS-level/package-less rows come back
  // in skipped[] with the server's reason.
  async function bulkRemediate() {
    const ids = [...checked].map(String).filter((i) => !i.startsWith("pkg:"));
    if (!ids.length) return;
    setBulkBusy(true);
    try {
      const j = await fetchApi("/remediations/bulk-create", {
        method: "POST",
        json: { findingIds: ids },
      });
      const sk = (j.skipped || []).length;
      setRemMsg(j.created?.length
        ? `${j.created.length} task${j.created.length === 1 ? "" : "s"} queued for approval${sk ? ` — ${sk} skipped (first reason: ${String(j.skipped[0]?.reason || "").slice(0, 60)})` : ""}.`
        : `Nothing to queue (${sk} skipped — see remediation flows for OS-level findings).`);
      setChecked(new Set());
      void ensurePage(page, true);
    } catch (e: any) {
      setRemMsg(e?.status ? `Bulk remediation failed: ${String(e.message || `error ${e.status}`).slice(0, 80)}.` : "Network error — couldn't reach the API (is backend on :3001?)");
    }
    setBulkBusy(false);
    setTimeout(() => setRemMsg(""), 8000);
  }

  async function handleTriage() {
    if (!triageTarget) return;
    const mitigationDraft: MitigationDraft = {
      controlType: triageControlType,
      reference: triageReference,
      notes: triageNotes,
      expiresAt: triageUntil || undefined,
    };
    // One guard, one source (lib/findings-triage): the justification rule, the
    // control-evidence rule and the RBAC gate used to be inline here AND inline
    // in the modal's disabled expression, with a spec that tested a private
    // copy of neither.
    const blocker = triageBlocker(role, triageStatus, triageReason, mitigationDraft);
    if (blocker) {
      setTriageMsg(blocker);
      return;
    }
    setTriageLoading(true);
    setTriageMsg("");
    try {
      const j = await fetchApi(`/findings/${triageTarget.id}/triage`, {
        method: "POST",
        json: {
          status: triageStatus,
          dismissedReason: triageReason,
          // A date input is a whole day: the exception must stay active until
          // the END of that day, not 00:00 (which would expire it immediately).
          dismissedUntil: triageUntil ? `${triageUntil}T23:59:59.999Z` : undefined,
          // F-05: the control claim travels WITH the status; the backend
          // refuses a mitigated write without it.
          mitigation: triageStatus === "mitigated" ? mitigationDraft : undefined,
          // F-12: compare-and-set on the status the operator opened the dialog
          // with, so a second tab cannot silently overwrite a decision.
          expectedStatus: triageTarget.status,
        },
      });
      const sibs = Array.isArray(j.siblings) ? j.siblings : [];
      if (sibs.length && isOperatorClosedStatus(triageStatus)) {
        setTriageSiblings(sibs);
        setTriageMsg(`Finding marked. This package has ${sibs.length} more open finding${sibs.length === 1 ? "" : "s"} on this device - apply the same decision to all?`);
        void ensurePage(page, true);
      } else {
        setTriageMsg(`Finding marked as ${triageStatus === "dismissed" ? "dismissed" : triageStatus}.`);
        setTriageTarget(null);
        setTriageReason(""); setTriageUntil("");
        setTriageControlType("waf"); setTriageReference(""); setTriageNotes("");
        void ensurePage(page, true);
        setTimeout(() => setTriageMsg(""), 3000);
      }
    } catch (e: any) {
      setTriageMsg(e?.status ? (e.message || `Couldn't save the triage status (error ${e.status}).`) : "Network error — cannot reach API (is backend on :3001?)");
      // A stale decision is not a failure to hide: reload the row so the
      // operator sees the state their write was refused against.
      if (e?.status === 409) {
        setTriageTarget(null);
        setTriageSiblings([]);
        void ensurePage(page, true);
      }
    } finally {
      setTriageLoading(false);
    }
  }

  async function applyTriageToSiblings() {
    if (!triageSiblings.length) return;
    setTriageLoading(true);
    try {
      const j = await fetchApi("/findings/bulk", {
        method: "POST",
        json: { ids: triageSiblings.map((s: any) => s.id), action: triageStatus === "dismissed" ? "dismiss" : triageStatus, reason: triageReason || "inherited package-level operator decision", dismissedUntil: triageUntil ? `${triageUntil}T23:59:59.999Z` : undefined },
      });
      setTriageMsg(`Package decision applied to ${j.ok}/${triageSiblings.length} sibling finding${triageSiblings.length === 1 ? "" : "s"}.`);
    } catch (e: any) {
      setTriageMsg(e?.status ? (e.message || `Couldn't apply the package decision (error ${e.status}).`) : "Network error — cannot reach API (is backend on :3001?)");
    } finally {
      setTriageSiblings([]);
      setTriageTarget(null);
      setTriageLoading(false);
      void ensurePage(page, true);
      setTimeout(() => setTriageMsg(""), 5000);
    }
  }

  // The header carries numbers in TWO KINDS, and it must never print them as
  // one:
  //   - `stats` is a STOCK: the server's count over every finding on record.
  //     Scoping a stock to a shorter window would UNDERSTATE the risk an operator
  //     is accountable for, so it does not move when a filter narrows the table.
  //   - `scopedStats` is a FLOW: the same four numbers over the ACTIVE filters.
  //     It is the only one of the two that may answer "how many of THESE", and it
  //     appears only while something is actually filtered.
  //
  // The trailing "N overdue now" this replaces was neither. It was recomputed on
  // the client from whatever rows the fill loop happened to hold - a filtered,
  // paged and ACCUM_CAP-capped window - and printed inside the same run of text
  // as the global totals, so it read as a fleet number. Select a settled status
  // and the clause vanished entirely, which an operator cannot tell from a fleet
  // with nothing overdue. That is FE-022's defect in stock form: a number that
  // moves with a control while the numbers beside it do not.
  const isScoped = !!(
    filters.kev || filters.riskMin > 0 || filters.group ||
    filters.status !== FINDING_STATUS_ALL || deviceFilter ||
    severityFilter !== "All" || dateFrom || dateTo ||
    search.submitted.trim() || sortDescriptor
  );
  const statsLine = stats
    ? `${stats.total} total · ${stats.kevCount} KEV · ${stats.critical} critical · ${stats.overdue} overdue`
    : "loading";
  const scopedLine = isScoped && scopedStats
    ? ` · matching these filters: ${scopedStats.total} finding${scopedStats.total === 1 ? "" : "s"} · ${scopedStats.kevCount} KEV · ${scopedStats.critical} critical · ${scopedStats.overdue} overdue`
    : "";

  const selSlaDue = selected?.slaDue ? new Date(selected.slaDue) : null;
  const selKevDue = selected?.vulnerability?.kev && selected?.vulnerability?.kevDueDate ? new Date(selected.vulnerability.kevDueDate) : null;
  const selKevOverdue = selected?.overdue === true && (selected?.overdueSource === "kev" || selected?.overdueSource === "both");
  const selShownDue = selKevOverdue ? selKevDue : selSlaDue;
  const selOverdue = typeof selected?.overdue === "boolean" ? selected.overdue : (selSlaDue ? selSlaDue.getTime() < Date.now() : false);
  const selDesc = selected ? (selected.description || selected.vulnerability?.description || "—") : "";
  const selHostname = selected ? (selected.hostname || selected.device?.hostname || deviceNameById[String(selected.deviceId)] || (selected.deviceId ? String(selected.deviceId).slice(-8) : "—")) : "—";
  const assigneeDirectoryComplete = assigneesLoaded && assignees.length < ASSIGNEE_DIRECTORY_LIMIT;
  const selAssigneeLabel = assigneeLabel(selected?.assigneeId, assignees, assigneeDirectoryComplete);
  const selAssigneeMissing = !!selected?.assigneeId && !assignees.some((u: any) => String(u.id) === String(selected.assigneeId));
  const selSw = selected?.evidenceJson?.software || null;
  const selSwName = deriveFindingPackage(selected?.evidenceJson, selected?.device ? { os: selected.device.os, osBuild: selected.device.osBuild } : undefined) || "—";
  const selSwVersion = selSw?.version || selected?.evidenceJson?.version || "—";
  const selSwInstalled = selSw?.installed || selSwVersion;
  const selSwFixed = selSw?.fixed || selSw?.fixedVersion || selected?.vulnerability?.fixedVersion || "—";
  const selOs = selected?.evidenceJson?.os || null;
  // Lifecycle state for the OS-evidence drawer row: device-relation fields
  // first (lifecycleState/daysSinceEol ride the findings payload), detector
  // evidenceJson.lifecycle ({state,daysSinceEol,eolDate}) as fallback.
  const selEvLifecycle = (() => {
    try {
      const e = typeof selected?.evidenceJson === "string" ? JSON.parse(selected.evidenceJson) : (selected?.evidenceJson || {});
      return e?.lifecycle && typeof e.lifecycle === "object" ? e.lifecycle : null;
    } catch { return null; }
  })();
  const selLifecycleText = formatDeviceLifecycle({
    state: (selected as any)?.device?.lifecycleState ?? selEvLifecycle?.state,
    daysSinceEol: (selected as any)?.device?.daysSinceEol ?? selEvLifecycle?.daysSinceEol,
    eolDate: selEvLifecycle?.eolDate,
  });
  const selRiskColor = selected
    ? (selected.riskScore >= 90 ? "text-vermilion" : selected.riskScore >= 70 ? "text-amber-600 dark:text-amber-400" : "text-teal-600 dark:text-teal-400")
    : "";

  function openTriageFor(f: any) {
    setTriageSiblings([]);
    setTriageTarget(f);
    // ONE opening rule for every entry point (row icon AND drawer button).
    // These two drifted once already: the row got the new rule while the
    // drawer kept `dismissed`, so the same dialog opened on a closure from the
    // drawer and on a triage from the table.
    setTriageStatus(triageOpeningStatus(f.status));
    setTriageReason(f.dismissedReason || "");
    setTriageUntil(f.mitigationExpiresAt ? String(f.mitigationExpiresAt).slice(0, 10) : f.dismissedUntil ? String(f.dismissedUntil).slice(0, 10) : "");
    setTriageControlType(f.mitigation?.controlType || "waf");
    setTriageReference(f.mitigation?.reference || "");
    setTriageNotes(f.mitigation?.notes || "");
  }

  /** F-06: assign or unassign a finding. Empty string = unassigned. */
  async function assignTo(f: any, assigneeId: string) {
    if (!f) return;
    const requestedAssigneeId = assigneeId.trim() || null;
    setAssignMsg("");
    try {
      const j = await fetchApi(`/findings/${f.id}/assign`, {
        method: "PATCH",
        json: { assigneeId: requestedAssigneeId, expectedStatus: f.status },
      });
      const updated = j?.finding;
      const valid = updated &&
        String(updated.id) === String(f.id) &&
        Object.prototype.hasOwnProperty.call(updated, "assigneeId") &&
        (updated.assigneeId === null || (typeof updated.assigneeId === "string" && updated.assigneeId.length > 0)) &&
        updated.assigneeId === requestedAssigneeId;
      if (!valid) {
        setAssignMsg("Assignment could not be confirmed. Refresh and try again.");
        return;
      }
      // ensurePage republishes this accumulation cache on cached paging/view
      // changes. Update it in the same confirmed-write path as React state, or
      // the next cache hit restores the assignee from before this request.
      findingsRef.current = findingsRef.current.map((x: any) => (x.id === updated.id ? { ...x, ...updated } : x));
      setFindings((prev) => prev.map((x: any) => (x.id === updated.id ? { ...x, ...updated } : x)));
      setSelected((prev: any) => (prev && prev.id === updated.id ? { ...prev, ...updated } : prev));
      setAssignMsg(updated.assigneeId ? "Assigned." : "Unassigned.");
      setTimeout(() => setAssignMsg(""), 3000);
    } catch (e: any) {
      setAssignMsg(e?.status ? (e.message || `Couldn't assign (error ${e.status}).`) : "Network error — cannot reach API (is backend on :3001?)");
    }
  }

  // ── Ask AI page context + deterministic action chips ──────────────────
  // Only the pointer crosses the assistant boundary. The selected record and
  // every handler stay page-local; the registry receives descriptors only.
  const aiPointer = activeFinding?.id
    ? {
        type: "finding" as const,
        id: String(activeFinding.id),
        label: String(activeFinding.vulnerability?.cveId || activeFinding.id),
      }
    : null;
  const aiOsRow = !!activeFinding?.evidenceJson?.os;
  const aiOsPatchable = !aiOsRow || (!!activeFinding.evidenceJson.os.fixedBuild && activeFinding.evidenceJson.os.fixedBuild !== "*");
  const aiRemediationAllowed = !!activeFinding && aiOsPatchable &&
    canCreateRemediationForFinding(activeFinding, role, linkedTaskSource).allowed;
  const aiActions = buildAiActions({
    pointer: aiPointer,
    role,
    available: {
      triage: canTriage,
      remediation: activeFinding && aiRemediationAllowed
        ? (activeFinding.evidenceJson?.os ? "kb" : "package")
        : null,
      evidence: !!activeFinding,
      device: !!activeFinding?.deviceId,
    },
  });
  // A click can land before the registration effect has replaced closures.
  // Read the current render's subject/role/task scope from this ref so a stale
  // descriptor can never act on the previously selected (or pinned) finding.
  const aiFindingRef = useRef<{ finding: any; role: string | null; taskSource: RemediationTaskSource | null } | null>(null);
  useLayoutEffect(() => {
    aiFindingRef.current = activeFinding ? { finding: activeFinding, role, taskSource: linkedTaskSource } : null;
    return () => { aiFindingRef.current = null; };
  });
  const aiHandlers: Record<string, () => void> = {};
  if (aiActions.some((action) => action.id === "finding-triage")) {
    aiHandlers["finding-triage"] = () => {
      const current = aiFindingRef.current;
      if (!current || !capabilityFor(current.role, "triage").allowed) return;
      openTriageFor(current.finding);
    };
  }
  if (aiActions.some((action) => action.id === "finding-remediate")) {
    aiHandlers["finding-remediate"] = () => {
      const current = aiFindingRef.current;
      if (!current || !capabilityFor(current.role, "dispatch").allowed) return;
      const finding = current.finding;
      const osRow = !!finding?.evidenceJson?.os;
      if (osRow && (!finding.evidenceJson.os.fixedBuild || finding.evidenceJson.os.fixedBuild === "*")) return;
      if (!canCreateRemediationForFinding(finding, current.role, current.taskSource).allowed) return;
      if (osRow) setKbPrompt(finding);
      else void handleRemediate(finding);
    };
  }
  if (aiActions.some((action) => action.id === "finding-evidence")) {
    aiHandlers["finding-evidence"] = () => {
      const current = aiFindingRef.current;
      if (!current || !capabilityFor(current.role, "use_ai_assistant").allowed) return;
      void openEvidence(current.finding);
    };
  }
  if (aiActions.some((action) => action.id === "finding-device")) {
    aiHandlers["finding-device"] = () => {
      const current = aiFindingRef.current;
      if (!current?.finding.deviceId || !capabilityFor(current.role, "use_ai_assistant").allowed) return;
      router.push(`/devices/${current.finding.deviceId}`);
    };
  }
  useSetPageContext(aiPointer);
  useRegisterAiActions(pathname, aiActions, aiHandlers);
  const { actions: registeredAiActions, run: runRegisteredAiAction } = useAiActionRegistry();

  function askAiAboutSelected(): void {
    if (!selected || !canUseAi || !assistantAvailable) return;
    // Pin before clearing the drawer selection so the page-context layout
    // effect publishes the same finding on the very next render.
    setPinnedFinding(selected);
    setSelected(null);
    setDescExpanded(false);
    notifyAiOpen();
  }

  return (
    <Shell active="/findings">
      <PageHeader
        title="Findings"
        subtitle={`Global queue — ${statsLine}${scopedLine}`}
      />
      <Content>
        <Suspense fallback={null}>
          <QueryParamsReader onParams={applyParams} />
        </Suspense>
        {/* An unsatisfiable risk/severity pair is a filter mistake, not an
            empty queue. Say so instead of rendering "no findings". */}
        {!riskWindow.satisfiable && (
          <div
            role="status"
            data-testid="findings-impossible-risk"
            className="mb-3 border border-vermilion/40 rounded p-2.5 bg-vermilion/10 mono text-2xs text-vermilion"
          >
            Impossible filter: risk min {riskWindow.min} and severity {severityFilter} (max {Math.floor(riskWindow.max ?? 0)}) cannot both
            match - no request was sent. Lower the risk minimum or widen the severity.
          </div>
        )}
        {/* Filters bar */}
        <Card>
          <Card.Header className="flex flex-row flex-wrap items-center justify-between gap-3 px-4 pt-3 pb-2">
            <Card.Title className="text-xs font-semibold text-text-primary uppercase tracking-wide">Filters</Card.Title>
            <div className="flex items-center gap-2">
              <span className="mono text-2xs text-text-muted">KEV first · risk desc · SLA asc</span>
              <RefreshButton loading={refreshing} onPress={() => ensurePage(page, true, true)} />
            </div>
          </Card.Header>
          <Card.Content className="p-3">
          <div className="vmr-filter-row flex flex-wrap gap-x-4 gap-y-3 items-start">
            {/* Search CVE */}
            <div className="flex-1 min-w-[180px]">
              <SearchField
                value={search.draft}
                onChange={(v) => { lockScroll(); search.setDraft(v); }}
                name="q"
              >
                <Label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Search CVE</Label>
                <SearchField.Group>
                  <SearchField.SearchIcon />
                  <SearchField.Input placeholder="CVE ID, keyword, or pkg:<name>" className="mono text-xs" />
                  <SearchField.ClearButton />
                </SearchField.Group>
              </SearchField>
            </div>
            {/* Group dropdown */}
            <div className="min-w-[140px]">
              <Select
                value={filters.group || "__all"}
                onChange={(v) => {
                  const key = v == null ? "" : String(v);
                  setFilters(s => ({ ...s, group: key === "__all" ? "" : key }));
                }}
                placeholder="All groups"
              >
                <Label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Group</Label>
                <Select.Trigger>
                  <Select.Value />
                  <Select.Indicator />
                </Select.Trigger>
                <Select.Popover>
                  <ListBox>
                    <ListBox.Item id="__all" textValue="All groups">
                      All groups
                      <ListBox.ItemIndicator />
                    </ListBox.Item>
                    {groups.map(g => (
                      <ListBox.Item key={g} id={g} textValue={g}>
                        {g}
                        <ListBox.ItemIndicator />
                      </ListBox.Item>
                    ))}
                    {!groups.length && <ListBox.Item id="servers" textValue="servers">servers<ListBox.ItemIndicator /></ListBox.Item>}
                    {!groups.length && <ListBox.Item id="workstations" textValue="workstations">workstations<ListBox.ItemIndicator /></ListBox.Item>}
                    {!groups.length && <ListBox.Item id="default" textValue="default">default<ListBox.ItemIndicator /></ListBox.Item>}
                  </ListBox>
                </Select.Popover>
              </Select>
            </div>
            {/* Device dropdown */}
            <div className="min-w-[160px]">
              <Select
                value={deviceFilter || "__all"}
                onChange={(v) => {
                  const key = v == null ? "" : String(v);
                  setDeviceFilter(key === "__all" ? "" : key);
                }}
                placeholder="All devices"
              >
                <Label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Device</Label>
                <Select.Trigger>
                  <Select.Value />
                  <Select.Indicator />
                </Select.Trigger>
                <Select.Popover>
                  <ListBox>
                    <ListBox.Item id="__all" textValue="All devices">
                      All devices
                      <ListBox.ItemIndicator />
                    </ListBox.Item>
                    {devices.map((d: any) => (
                      <ListBox.Item key={d.id} id={String(d.id)} textValue={d.hostname || d.id}>
                        {d.hostname || d.id}
                        <ListBox.ItemIndicator />
                      </ListBox.Item>
                    ))}
                  </ListBox>
                </Select.Popover>
              </Select>
            </div>
            {/* Severity dropdown */}
            <div className="min-w-[140px]">
              <Select
                value={severityFilter}
                onChange={(v) => setSeverityFilter(v == null ? "All" : String(v))}
                placeholder="All"
              >
                <Label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Severity</Label>
                <Select.Trigger>
                  <Select.Value />
                  <Select.Indicator />
                </Select.Trigger>
                <Select.Popover>
                  <ListBox>
                    <ListBox.Item id="All" textValue="All">All<ListBox.ItemIndicator /></ListBox.Item>
                    <ListBox.Item id="Critical" textValue="Critical (≥90)">Critical (≥90)<ListBox.ItemIndicator /></ListBox.Item>
                    <ListBox.Item id="High" textValue="High (70–89)">High (70–89)<ListBox.ItemIndicator /></ListBox.Item>
                    <ListBox.Item id="Medium" textValue="Medium (40–69)">Medium (40–69)<ListBox.ItemIndicator /></ListBox.Item>
                    <ListBox.Item id="Low" textValue="Low (<40)">{"Low (<40)"}<ListBox.ItemIndicator /></ListBox.Item>
                  </ListBox>
                </Select.Popover>
              </Select>
            </div>
            {/* FirstSeen date range — the from/to pair shares one flex item so
                the two boxes always stay side-by-side and identically sized,
                even when the filter row wraps. */}
            <div className="flex items-start gap-x-4">
              <div className="date-field-col">
                <label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">FirstSeen from</label>
                <DatePicker
                  aria-label="First seen from"
                  className="w-full"
                  value={dateFrom ? parseDate(dateFrom) : null}
                  onChange={(v) => setDateFrom(v ? v.toString() : "")}
                >
                  <DateField.Group fullWidth className="rounded-md border border-border-default bg-[var(--bg-input)] px-2.5">
                    <DateField.Input>{(segment) => <DateField.Segment segment={segment} />}</DateField.Input>
                    <DateField.Suffix>
                      <DatePicker.Trigger>
                        <DatePicker.TriggerIndicator />
                      </DatePicker.Trigger>
                    </DateField.Suffix>
                  </DateField.Group>
                  <DatePicker.Popover>
                    <Calendar aria-label="First seen from">
                      <Calendar.Header>
                        <Calendar.YearPickerTrigger>
                          <Calendar.YearPickerTriggerHeading />
                          <Calendar.YearPickerTriggerIndicator />
                        </Calendar.YearPickerTrigger>
                        <Calendar.NavButton slot="previous" />
                        <Calendar.NavButton slot="next" />
                      </Calendar.Header>
                      <Calendar.Grid>
                        <Calendar.GridHeader>{(day) => <Calendar.HeaderCell>{day}</Calendar.HeaderCell>}</Calendar.GridHeader>
                        <Calendar.GridBody>{(date) => <Calendar.Cell date={date} />}</Calendar.GridBody>
                      </Calendar.Grid>
                    </Calendar>
                  </DatePicker.Popover>
                </DatePicker>
              </div>
              <div className="date-field-col">
                <label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">FirstSeen to</label>
                <DatePicker
                  aria-label="First seen to"
                  className="w-full"
                  value={dateTo ? parseDate(dateTo) : null}
                  onChange={(v) => setDateTo(v ? v.toString() : "")}
                >
                  <DateField.Group fullWidth className="rounded-md border border-border-default bg-[var(--bg-input)] px-2.5">
                    <DateField.Input>{(segment) => <DateField.Segment segment={segment} />}</DateField.Input>
                    <DateField.Suffix>
                      <DatePicker.Trigger>
                        <DatePicker.TriggerIndicator />
                      </DatePicker.Trigger>
                    </DateField.Suffix>
                  </DateField.Group>
                  <DatePicker.Popover>
                    <Calendar aria-label="First seen to">
                      <Calendar.Header>
                        <Calendar.YearPickerTrigger>
                          <Calendar.YearPickerTriggerHeading />
                          <Calendar.YearPickerTriggerIndicator />
                        </Calendar.YearPickerTrigger>
                        <Calendar.NavButton slot="previous" />
                        <Calendar.NavButton slot="next" />
                      </Calendar.Header>
                      <Calendar.Grid>
                        <Calendar.GridHeader>{(day) => <Calendar.HeaderCell>{day}</Calendar.HeaderCell>}</Calendar.GridHeader>
                        <Calendar.GridBody>{(date) => <Calendar.Cell date={date} />}</Calendar.GridBody>
                      </Calendar.Grid>
                    </Calendar>
                  </DatePicker.Popover>
                </DatePicker>
              </div>
            </div>
            {/* Status tabs - the strip is DERIVED from the one server vocabulary
                (lib/finding-status.ts), so a status the server can return is a
                status this page can filter by. Two of the ten were previously
                missing here AND on the device page, which meant an operator
                could not isolate an `in_progress` or `false_positive` finding at
                all: the rows were there under "All" and under no tab at all.
                Same FE-C006 shape as the device page: nine `whitespace-nowrap`
                tabs cannot shrink, so without a scroll region the tail (Failed,
                Dismissed, False positive, Risk accepted) is silently pushed off
                the card at tablet/mobile widths. `min-w-0` on the column plus the
                focusable `overflow-x-auto` region keeps every tab reachable -
                focusing or arrowing to a tab scrolls it into view - instead of
                pushing the whole filter bar past the card edge. */}
            <div className="flex min-w-0 max-w-full flex-col gap-1">
              <span className="block text-2xs font-mono uppercase tracking-wide text-text-muted">Status</span>
              <div
                className="min-w-0 max-w-full overflow-x-auto overscroll-x-contain"
                role="group"
                aria-label="Status filter"
                // A scrollable region that is not focusable is unreachable by
                // keyboard: only the tabs inside it take focus, and a tab scrolled
                // out of view cannot be scrolled TO without a focusable ancestor.
                tabIndex={0}
              >
              <Tabs
                selectedKey={filters.status === FINDING_STATUS_ALL ? FINDING_STATUS_ALL : filters.status.toLowerCase()}
                onSelectionChange={(k) => setFilters(s => ({ ...s, status: String(k) }))}
              >
                <Tabs.ListContainer>
                  <Tabs.List aria-label="Status">
                    <Tabs.Tab key={FINDING_STATUS_ALL} id={FINDING_STATUS_ALL} className="capitalize mono text-xs whitespace-nowrap">
                      <span className="flex items-center gap-1">
                        <LayoutGrid size={12} className="shrink-0" aria-hidden="true" />
                        {humanStatus(FINDING_STATUS_ALL)}
                      </span>
                      <Tabs.Indicator />
                    </Tabs.Tab>
                    {FINDING_STATUS_TABS.map(tab => {
                      const Icon = STATUS_TAB_ICONS[tab];
                      return (
                        <Tabs.Tab key={tab} id={tab} className="capitalize mono text-xs whitespace-nowrap">
                          <span className="flex items-center gap-1">
                            {Icon ? <Icon className="shrink-0 mr-1 text-base" aria-hidden="true" /> : null}
                            {humanStatus(tab)}
                          </span>
                          <Tabs.Indicator />
                        </Tabs.Tab>
                      );
                    })}
                  </Tabs.List>
                </Tabs.ListContainer>
              </Tabs>
              </div>
            </div>
            {/* Risk slider — ml-auto pins slider + KEV toggle to the right edge */}
            <div className="ml-auto min-w-[160px]">
              <label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Risk min: {filters.riskMin}</label>
              <Slider
                aria-label="Risk min"
                minValue={0}
                maxValue={100}
                step={1}
                value={filters.riskMin}
                onChange={(v) => setFilters(s => ({ ...s, riskMin: Array.isArray(v) ? v[0] : v }))}
                className="w-full"
              >
                <Slider.Track>
                  <Slider.Fill />
                  <Slider.Thumb />
                </Slider.Track>
              </Slider>
              <div className="flex justify-between mono text-2xs text-text-muted"><span>0</span><span>100</span></div>
              {/* The window actually sent to the server. The severity band and
                  the risk slider intersect here, so the analyst sees which
                  range the request really asks for. */}
              <div
                data-testid="findings-effective-risk"
                className={riskWindow.satisfiable ? "mono text-2xs text-text-muted" : "mono text-2xs text-vermilion"}
              >{riskWindow.label}</div>
            </div>
            {/* KEV toggle — wrapper matches the Status tabs row height so the
                switch centers on the same optical line */}
            <div className="flex flex-col gap-1">
              <span className="block text-2xs font-mono uppercase tracking-wide text-text-muted">KEV only</span>
              <div className="relative -top-2 flex h-10 items-center">
                <Switch
                  isSelected={filters.kev}
                  onChange={(v) => setFilters(s => ({ ...s, kev: v }))}
                  aria-label="Toggle KEV filter"
                  size="sm"
                >
                  <Switch.Content>
                    <Switch.Control>
                      <Switch.Thumb />
                    </Switch.Control>
                  </Switch.Content>
                </Switch>
              </div>
            </div>
          </div>
          </Card.Content>
        </Card>

        {/* Findings table */}
        <Card>
          {/* P2: a refresh that fails while rows are cached must say so —
              otherwise stale data looks fresh. */}
          {!loading && fetchError && findings.length > 0 && (
            <div className="px-3 py-2 border-b border-[var(--border-default)] bg-warning/10 mono text-2xs text-text-secondary" role="status">
              Refresh failed — showing cached rows: {fetchError}
            </div>
          )}
          <Card.Content className="p-0">
          {loading ? (
            <div className="p-4 space-y-2">{[...Array(5)].map((_, i) => <Skeleton key={i} className="h-4 w-full" />)}</div>
          ) : (fetchError && findings.length === 0) ? (
            <div className="p-4"><ErrorState message={fetchError} onRetry={() => { void ensurePage(page, true); reloadDevices(); }} /></div>
          ) : findings.length === 0 ? (
            <>
              {/* KB reverse-search hint: q=KBnnnn returned 0 rows but the
                  payload says whether the KB links to known CVEs — a bare
                  empty state would hide that. */}
              {kbHint && isKbQuery(search.submitted) && (
                <div className="mb-3 border border-border-default rounded p-2.5 bg-[var(--bg-code)]">
                  <div className="mono text-xs text-text-secondary">{kbHintMessage(kbHint.kb, kbHint.cves)}</div>
                  {kbHint.cves.length > 0 && (
                    <div className="flex flex-wrap gap-1.5 mt-2">
                      {kbHint.cves.slice(0, 12).map((cve) => (
                        <Button key={cve} variant="ghost" size="sm" className="mono text-2xs" onPress={() => search.reset(cve)}>{cve}</Button>
                      ))}
                    </div>
                  )}
                </div>
              )}
              <EmptyState
                icon="M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z"
                title="No findings"
                description={kbHint && isKbQuery(search.submitted) ? "No findings match the current filters - see the KB hint above." : "No findings match current filters. Try adjusting KEV, risk, group, or search."}
              />
            </>
          ) : (
            <>
              {/* Table toolbar: bulk actions (when rows are checked) + view
                  toggle (grouped sponsors expandable package rows; all lists
                  every finding — faster when a group holds thousands).
                  px-0 keeps the toolbar flush with the table edges
                  (verified live against the table spacing). */}
              <div className="flex flex-wrap items-center gap-2 px-0 py-2">
              {checked.size > 0 && (
                <>
                  <span className="mono text-2xs text-text-primary font-medium">{checked.size} selected</span>
                  <ButtonGroup>
                    {can("approve") ? (
                      <>
                        {/* BULK is deliberately NOT pre-filtered by the
                            eligibility predicate, and the reason is the one
                            this whole task is about: `checked` is a set of ids
                            that can span server pages, so the rows this page
                            holds are not a source that CONTAINS the
                            selection. Filtering it would compute eligibility
                            over a subset and present the answer as if it were
                            about the selection - the defect a sibling lane hit
                            exporting KEV from `GET /findings` capped at 500.
                            The server is the authority per row:
                            `/remediations/bulk-create` applies the same
                            canonical closed-status rule per finding and
                            returns each refusal in `skipped[]`, which
                            `bulkRemediate` already prints with its reason. */}
                        <Button variant="secondary" size="sm" isPending={bulkBusy} onPress={bulkRemediate}><Wrench size={14} className="shrink-0" />Remediate</Button>
                        <Button variant="secondary" size="sm" onPress={() => { setBulkReason(""); setBulkDismissOpen(true); }}><EyeOff size={14} className="shrink-0" />Dismiss</Button>
                      </>
                    ) : (
                      /* FE-010: an unavailable bulk action is a real disabled
                         button plus ONE separately named focusable control that
                         says why. It used to be a role="button" Tooltip.Trigger
                         wrapping a span tabIndex={0} wrapping the button — three
                         focus stops for one action, and an outer "button" with
                         no handler on it. */
                      unavailableAction({ label: "Bulk dismiss", reason: dismissRefusal(checked.size), icon: <EyeOff size={14} className="shrink-0" /> })
                    )}
                    {canTriage ? (
                      <Button variant="ghost" size="sm" isPending={bulkBusy} onPress={() => bulkTriage("reopen")}>
                        {bulkBusy ? <span className="inline-flex items-center gap-1.5"><Spinner color="current" size="sm" />Reopen</span> : <><RotateCcw size={14} className="shrink-0" />Reopen</>}
                      </Button>
                    ) : (
                      unavailableAction({ label: "Reopen", reason: reopenRefusal(`${checked.size} selected finding${checked.size === 1 ? "" : "s"}`), variant: "ghost", icon: <RotateCcw size={14} className="shrink-0" /> })
                    )}
                  </ButtonGroup>
                  <Button variant="ghost" size="sm" className="h-auto px-1 underline" onPress={() => setChecked(new Set())}><X size={14} className="shrink-0" />Clear</Button>
                </>
              )}
                <div className="ml-auto flex items-center gap-2">
                  <span className="mono text-2xs uppercase tracking-wide text-text-muted">View</span>
                  <Tabs
                    selectedKey={view}
                    onSelectionChange={(k) => setViewPersisted(String(k) === "flat" ? "flat" : "grouped")}
                  >
                    <Tabs.ListContainer>
                    <Tabs.List aria-label="Table view">
                        <Tabs.Tab id="grouped" className="mono text-xs whitespace-nowrap">
                          Grouped
                          <Tabs.Indicator />
                        </Tabs.Tab>
                        <Tabs.Tab id="flat" className="mono text-xs whitespace-nowrap">
                          All
                          <Tabs.Indicator />
                        </Tabs.Tab>
                      </Tabs.List>
                    </Tabs.ListContainer>
                  </Tabs>
                </div>
              </div>
<ScrollShadow className="max-h-[600px] min-h-[600px]">
                <div className="w-full overflow-x-auto">
                <Table>
                    <Table.ResizableContainer onResizeEnd={handleResizeEnd}>
                   <Table.Content aria-label="Findings" className="min-w-[1100px]"
                    selectionMode="multiple"
                    selectedKeys={checked}
                    onSelectionChange={(keys) => {
                      // Bridge RAC selection to our page-scoped Set: replace the
                      // ids of rows currently rendered, keep cross-page picks.
                      // Group keys ("pkg:…") expand to their member finding ids
                      // and never enter the set themselves.
                      setChecked(prev => {
                        const next = new Set(prev);
                        displayedFindings.forEach((f: any) => next.delete(f.id));
                        if (keys === "all") displayedFindings.forEach((f: any) => next.add(f.id));
                        else keys.forEach(k => {
                          const ks = String(k);
                          if (groupMembers.has(ks)) groupMembers.get(ks)!.forEach((id) => next.add(id));
                          else next.add(ks);
                        });
                        return next;
                      });
                    }}
                    sortDescriptor={sortDescriptor}
                    onSortChange={handleSortChange}
                  >
                    <Table.Header className="sticky top-0 z-10">
                      <Table.Column className="pe-0" defaultWidth={36} minWidth={36}>
                        <Checkbox
                          aria-label="Select all on page"
                          slot="selection"
                          className="shrink-0"
                        >
                          <Checkbox.Content>
                            <Checkbox.Control>
                              <Checkbox.Indicator />
                            </Checkbox.Control>
                          </Checkbox.Content>
                        </Checkbox>
                      </Table.Column>
                      <Table.Column id="package" defaultWidth={colWidths.package ?? "2fr"} minWidth={108}>
                        Package
                        <Table.ColumnResizer />
                      </Table.Column>
                      <Table.Column allowsSorting id="cve" isRowHeader defaultWidth={colWidths.cve ?? "1fr"} minWidth={164}>
                        {({ sortDirection }: any) => (
                          <>
                            <Table.SortableColumnHeader sortDirection={sortDirection}>CVE</Table.SortableColumnHeader>
                            <Table.ColumnResizer />
                          </>
                        )}
                      </Table.Column>
                      {/* Triage order: identity (package/CVE), decision (status,
                          risk) first. Status used to be the last data column,
                          which put it under the sticky action rail at 1280px, so
                          an operator could not see the state of the queue
                          without scrolling sideways. */}
                      <Table.Column allowsSorting id="status" defaultWidth={colWidths.status ?? "1fr"} minWidth={112}>
                        {({ sortDirection }: any) => (
                          <>
                            <Table.SortableColumnHeader sortDirection={sortDirection}>Status</Table.SortableColumnHeader>
                            <Table.ColumnResizer />
                          </>
                        )}
                      </Table.Column>
                      <Table.Column allowsSorting id="risk" defaultWidth={colWidths.risk ?? "1fr"} minWidth={64}>
                        {({ sortDirection }: any) => (
                          <>
                            <Table.SortableColumnHeader sortDirection={sortDirection}>Risk</Table.SortableColumnHeader>
                            <Table.ColumnResizer />
                          </>
                        )}
                      </Table.Column>
                      <Table.Column id="kev" defaultWidth={colWidths.kev ?? "1fr"} minWidth={60}>
                        KEV
                        <Table.ColumnResizer />
                      </Table.Column>
                      <Table.Column id="device" defaultWidth={colWidths.device ?? "1fr"} minWidth={110}>
                        Device
                        <Table.ColumnResizer />
                      </Table.Column>
                      <Table.Column allowsSorting id="sla" defaultWidth={colWidths.sla ?? "1fr"} minWidth={104}>
                        {({ sortDirection }: any) => (
                          <>
                            <Table.SortableColumnHeader sortDirection={sortDirection}>SLA due</Table.SortableColumnHeader>
                            <Table.ColumnResizer />
                          </>
                        )}
                      </Table.Column>
                      <Table.Column id="description" defaultWidth={colWidths.description ?? "2fr"} minWidth={150}>
                        Description
                        <Table.ColumnResizer />
                      </Table.Column>
                      <Table.Column id="group" defaultWidth={colWidths.group ?? "1fr"} minWidth={88}>
                        Group
                        <Table.ColumnResizer />
                      </Table.Column>
                      <Table.Column id="cvss" defaultWidth={colWidths.cvss ?? "1fr"} minWidth={60}>
                        CVSS
                        <Table.ColumnResizer />
                      </Table.Column>
                      <Table.Column className="sticky right-0 z-20 bg-surface-secondary flex-shrink-0 border-l border-[var(--border-default)]" defaultWidth={140} minWidth={140}>Actions</Table.Column>
                    </Table.Header>
                    <Table.Body>
                      {flatRows.map((item: any, idx: number) => {
                        // ── Package group header row ──
                        if (item.kind === "group") {
                          const g = item.node.group;
                          const members = item.node.children.map((c: any) => c.finding);
                          const risks = members.map((m: any) => (typeof m.riskScore === "number" ? m.riskScore : 0));
                          const maxRisk = Math.max(...risks);
                          const gRiskColor = maxRisk >= 90 ? "text-vermilion" : maxRisk >= 70 ? "text-amber-600 dark:text-amber-400" : "text-teal-600 dark:text-teal-400";
                          const isOpen = expandedGroups.has(item.node.id);
                          const gHost = members[0]?.device?.hostname || deviceNameById[String(members[0]?.deviceId)] || "";
                          const gGroup = members[0]?.device?.group;
                          return (
                            <Table.Row key={item.node.id} id={item.node.id} textValue={`${g.pkg} (${g.count} findings)`}>
                              <Table.Cell />
                              <Table.Cell textValue={g.pkg}>
                                <span className="flex items-center gap-1.5">
                                  <Button isIconOnly variant="ghost" size="sm" aria-label={isOpen ? `Collapse ${g.pkg}` : `Expand ${g.pkg}`} onPress={() => toggleGroup(item.node.id)}>
                                    <ChevronRight size={14} className={isOpen ? "rotate-90 transition-transform" : "transition-transform"} />
                                  </Button>
                                  <span className="block truncate mono text-xs font-semibold text-text-primary max-w-[160px] flex-1 min-w-0">{g.pkg}</span>
                                  <Chip color="default" variant="soft" size="sm" className="shrink-0 min-w-12 justify-center tabular-nums">{g.count}</Chip>
                                </span>
                              </Table.Cell>
                              <Table.Cell><span className="mono text-2xs text-text-muted block truncate">{g.count} findings</span></Table.Cell>
                              <Table.Cell>
                                {g.openCount > 0
                                  ? <span className="mono text-2xs text-text-muted whitespace-nowrap">{g.openCount} open</span>
                                  : <Chip color="success" variant="soft" size="sm">Closed</Chip>}
                              </Table.Cell>
                              <Table.Cell><span className={`mono font-bold ${gRiskColor}`}>{maxRisk}</span></Table.Cell>
                              <Table.Cell>{g.kev ? <Chip color="danger" variant="soft" size="sm">KEV</Chip> : <span className="mono text-2xs text-text-muted">—</span>}</Table.Cell>
                              <Table.Cell><span className="mono text-text-secondary text-2xs whitespace-nowrap">{gHost || "—"}</span></Table.Cell>
                              <Table.Cell><span className="mono text-2xs text-text-muted">—</span></Table.Cell>
                              <Table.Cell><span className="block truncate text-xs text-text-muted max-w-[260px]">{g.openCount} open on {gHost || "host"}</span></Table.Cell>
                              <Table.Cell>{gGroup && gGroup !== "default" ? <Chip color="default" variant="soft" size="sm">{gGroup}</Chip> : <span className="mono text-2xs text-text-muted">{gGroup || "—"}</span>}</Table.Cell>
                              <Table.Cell><span className="mono text-text-muted">—</span></Table.Cell>
                              <Table.Cell className="sticky right-0 bg-surface border-l border-[var(--border-default)]" />
                            </Table.Row>
                          );
                        }
                        // ── Finding row (indented when under an open group) ──
                        const f = item.f;
                        const slaDue = f.slaDue ? new Date(f.slaDue) : null;
                        // F-01: the server's `overdue` covers BOTH clocks; the
                        // fallback keeps a stale/memory payload honest.
                        const overdue = typeof f.overdue === "boolean" ? f.overdue : (slaDue ? slaDue.getTime() < Date.now() : false);
                        const kevDue = f.vulnerability?.kev && f.vulnerability?.kevDueDate ? new Date(f.vulnerability.kevDueDate) : null;
                        // M7: only a LIVE breach. A settled KEV row keeps its old
                        // CISA date; the server's `overdue` excludes settled rows,
                        // and the badge must agree with the queue.
                        const kevOverdue = f.overdue === true && ((f as any).overdueSource === "kev" || (f as any).overdueSource === "both");
                        const shownDue = kevOverdue ? kevDue : slaDue;
                        const dueTitle = kevOverdue
                          ? `CISA KEV deadline ${kevDue!.toISOString().slice(0, 10)} has passed${slaDue ? ` (SLA ${slaDue.toISOString().slice(0, 10)})` : ""}`
                          : slaDue ? `SLA due ${slaDue.toISOString().slice(0, 10)}${(f as any).overdueSource === "both" ? " - CISA KEV deadline also passed" : ""}` : undefined;
                        const riskColor = f.riskScore >= 90 ? "text-vermilion" : f.riskScore >= 70 ? "text-amber-600 dark:text-amber-400" : "text-teal-600 dark:text-teal-400";
                        const desc = f.description || f.vulnerability?.description || "—";
                        return (
                          <Table.Row
                            key={f.id}
                            id={f.id}
                            className="cursor-pointer"
                            onAction={() => { setPinnedFinding(null); setSelected(f); setDescExpanded(false); }}
                          >
                            <Table.Cell className="pe-0">
                              <Checkbox
                                aria-label={`Select finding ${f.id}`}
                                slot="selection"
                                className="shrink-0"
                              >
                                <Checkbox.Content>
                                  <Checkbox.Control>
                                    <Checkbox.Indicator />
                                  </Checkbox.Control>
                                </Checkbox.Content>
                              </Checkbox>
                            </Table.Cell>
                            <Table.Cell>
                              <span className="block truncate mono text-2xs text-text-secondary max-w-[160px]">{pkgOf(f)}</span>
                            </Table.Cell>
                            <Table.Cell><span className="mono font-medium text-text-primary block truncate" title={f.vulnerability?.cveId ?? undefined}>{item.indented && <span className="inline-block w-5" aria-hidden />}{f.vulnerability?.cveId ?? "—"}</span></Table.Cell>
                            <Table.Cell><Chip color={findingChipColor(f.status)} variant="soft" size="sm">{humanStatus(f.status)}</Chip></Table.Cell>
                            <Table.Cell><span className={`mono font-bold ${riskColor}`}>{f.riskScore}</span></Table.Cell>
                            <Table.Cell>
                              <span className="flex items-center gap-1 flex-wrap">
                                {f.vulnerability?.kev ? <Chip color="danger" variant="soft" size="sm">KEV</Chip> : null}
                                {isWeakMatch(f) ? <WeakMatchChip /> : null}
                                {!f.vulnerability?.kev && !isWeakMatch(f) ? <span className="mono text-2xs text-text-muted">—</span> : null}
                              </span>
                            </Table.Cell>
                            <Table.Cell><span className="mono text-text-secondary text-2xs block truncate">{hostOf(f)}</span></Table.Cell>
                            <Table.Cell>
                              {shownDue ? (
                                <span title={dueTitle} className={`mono text-2xs px-1.5 py-0.5 rounded border whitespace-nowrap ${overdue ? "bg-vermilion text-white border-vermilion" : "bg-[var(--bg-code)] text-text-muted border-border-default"}`}>
                                  {shownDue.toLocaleDateString()} {kevOverdue ? "KEV OVERDUE" : overdue ? "OVERDUE" : ""}
                                </span>
                              ) : (
                                <span className="mono text-2xs text-text-muted">—</span>
                              )}
                            </Table.Cell>
                            <Table.Cell>
                              <span className="block truncate text-xs text-text-secondary max-w-[260px]" title={desc !== "—" ? desc : undefined}>{desc}</span>
                            </Table.Cell>
                            <Table.Cell>{f.device?.group && f.device?.group !== "default" ? <Chip color="default" variant="soft" size="sm">{f.device.group}</Chip> : <span className="mono text-2xs text-text-muted">{f.device?.group || "—"}</span>}</Table.Cell>
                            <Table.Cell><span className="mono">{f.vulnerability?.cvss ?? "—"}</span></Table.Cell>
                            <Table.Cell className="sticky right-0 bg-surface border-l border-[var(--border-default)]">
                              {/* FE-010: the real Button goes STRAIGHT under
                                  Tooltip - HeroUI's documented contract for an
                                  interactive trigger - so an enabled action is
                                  one control with ONE focus stop. Every
                                  aria-label names the host too: the queue is a
                                  table of identical icons, and a bare action
                                  name 400 times over is not an announcement.
                                  The unavailable variants keep a real disabled
                                  button plus ONE named why-not control
                                  (lib/unavailable-action.tsx). */}
                              <div className="flex items-center gap-1">
                                {canTriage ? (
                                  <Tooltip>
                                    <Button isIconOnly variant="ghost" size="sm" aria-label={`Triage ${actionSubject(f)}`} onPress={() => openTriageFor(f)}>
                                      <Tag size={14} />
                                    </Button>
                                    <Tooltip.Content>Triage</Tooltip.Content>
                                  </Tooltip>
                                ) : (
                                  unavailableAction({ label: "Triage", subject: actionSubject(f), reason: triageRefusal(actionSubject(f)), variant: "ghost", iconOnly: true, icon: <Tag size={14} /> })
                                )}
                                  {remediationRowAction(f)}
                                 <Tooltip>
                                   <Button isIconOnly variant="ghost" size="sm" aria-label={`Evidence for ${actionSubject(f)}`} onPress={() => openEvidence(f)} className="text-accent"><FileText size={14} /></Button>
                                   <Tooltip.Content>Evidence</Tooltip.Content>
                                 </Tooltip>
                              </div>
                            </Table.Cell>
                          </Table.Row>
                        );
                      })}
                     </Table.Body>
                     </Table.Content>
                    </Table.ResizableContainer>
                 </Table>
                </div>
                </ScrollShadow>
             </>
           )}
           </Card.Content>
         </Card>

         {/* Pagination dock — SAME design as the audit page: shared Pager
             rendered BELOW the card (not inside the table card); only the
             finding rows scroll, inside the ScrollShadow above. */}
         {!loading && !(fetchError && findings.length === 0) && findings.length > 0 && (
           <Pager
             page={safePage}
             totalPages={totalPages}
              pageSize={pageSize}
              total={pagerTotal}
             onPage={(p) => setPage(p)}
             onPageSize={(s) => { setPageSize(s); setPage(1); }}
           />
         )}
          <div className="text-2xs text-text-muted mono">Sorted {sortDescriptor ? `${sortDescriptor.column} ${sortDescriptor.direction === "descending" ? "desc" : "asc"}` : "KEV-first, then highest risk, then nearest SLA due"}</div>

        {/* Right-hand detail drawer */}
        <Drawer.Backdrop isOpen={!!selected} onOpenChange={(open) => { if (!open) { setSelected(null); setDescExpanded(false); } }}>
          <Drawer.Content placement="right">
            <Drawer.Dialog aria-label="Finding details" className="sm:max-w-md">
              <Drawer.CloseTrigger />
              <Drawer.Header>
                <div className="flex items-center gap-2 flex-wrap">
                  <Drawer.Heading className="mono">{selected?.vulnerability?.cveId ?? "—"}</Drawer.Heading>
                  {selected?.vulnerability?.kev && <Chip color="danger" variant="soft" size="sm">KEV</Chip>}
                  {selected && isWeakMatch(selected) && <WeakMatchChip />}
                </div>
                <div className="mono text-2xs text-text-muted mt-1">Finding {selected?.id}</div>
              </Drawer.Header>
              <Drawer.Body>
                <div className="space-y-3">
                  {(() => {
                    const desc = selDesc;
                    const isLong = desc.length > 280; // ~3 lines at text-xs
                    if (!isLong) return <div className="text-xs text-text-secondary leading-relaxed">{desc}</div>;
                    return (
                      <div className="space-y-1">
                        <div className={`text-xs text-text-secondary leading-relaxed transition-all duration-200 ${descExpanded ? "" : "line-clamp-3 overflow-hidden"}`}>
                          {desc}
                        </div>
                        <Button
                          variant="ghost"
                          size="sm"
                          onPress={() => setDescExpanded(!descExpanded)}
                          className="text-accent hover:text-accent/80 font-medium text-xs px-0 py-0.5"
                        >
                          {descExpanded ? "Show Less" : "Read More"}
                        </Button>
                      </div>
                    );
                  })()}
              <div className="grid grid-cols-2 gap-2 mono text-xs">
                <div className="border border-border-default rounded p-2">
                  <div className="text-2xs text-text-muted uppercase">CVSS</div>
                  <div className="text-text-primary font-semibold">{selected?.vulnerability?.cvss ?? "—"}</div>
                </div>
                <div className="border border-border-default rounded p-2">
                  <div className="text-2xs text-text-muted uppercase">Risk</div>
                  <div className={`font-bold ${selRiskColor}`}>{selected?.riskScore ?? "—"}</div>
                </div>
              </div>
              <div className="mono text-xs">
                <span className="text-text-muted">{selKevOverdue ? "KEV due: " : "SLA due: "}</span>
                {selShownDue ? (
                  <span className={`px-1.5 py-0.5 rounded border ${selOverdue ? "bg-vermilion text-white border-vermilion" : "bg-[var(--bg-code)] text-text-muted border-border-default"}`}>
                    {selShownDue.toLocaleDateString()} {selKevOverdue ? "KEV OVERDUE" : selOverdue ? "OVERDUE" : ""}
                  </span>
                ) : (
                  <span className="text-text-muted">—</span>
                )}
                {selKevOverdue && selSlaDue && (
                  <span className="text-text-muted"> · SLA {selSlaDue.toLocaleDateString()}</span>
                )}
              </div>
              <div>
                {selected && <Chip color={findingChipColor(selected.status)} variant="soft" size="sm">{humanStatus(selected.status)}</Chip>}
              </div>
              <div className="mono text-xs">
                <span className="text-text-muted">Device: </span>
                <span className="text-text-primary">{selHostname}</span>{" "}
                {selected && <Link href={`/devices/${selected.deviceId}`} className="text-accent hover:underline">Open device</Link>}
              </div>
              <div className="mono text-xs flex items-center gap-2 flex-wrap">
                <span className="text-text-muted">Assignee: </span>
                {canTriage ? (
                  <select
                    aria-label="Assignee"
                    value={selected?.assigneeId ?? ""}
                    onChange={(e) => assignTo(selected, e.target.value)}
                    className="rounded-md border border-border-default bg-[var(--bg-code)] px-2 py-1 text-xs text-text-primary"
                  >
                    <option value="">Unassigned</option>
                    {selAssigneeMissing && <option value={selected?.assigneeId} disabled>{selAssigneeLabel}</option>}
                    {assignees.map((u: any) => <option key={u.id} value={u.id}>{u.email}</option>)}
                  </select>
                ) : (
                  <span className="text-text-primary">{selAssigneeLabel}</span>
                )}
                {assignMsg && <span className="text-2xs text-text-muted">{assignMsg}</span>}
              </div>
              {selected?.status === "mitigated" && (
                <div className="border border-border-default rounded p-2 mono text-xs space-y-1">
                  <div className="text-2xs text-text-muted uppercase">Compensating control</div>
                  <div><span className="text-text-muted">type: </span><span className="text-text-primary">{String(selected?.mitigation?.controlType || "—").replace(/_/g, " ")}</span></div>
                  <div><span className="text-text-muted">reference: </span><span className="text-text-primary">{selected?.mitigation?.reference || "—"}</span></div>
                  {selected?.mitigation?.notes && <div><span className="text-text-muted">notes: </span><span className="text-text-primary">{selected.mitigation.notes}</span></div>}
                  <div>
                    <span className="text-text-muted">review by: </span>
                    {selected?.mitigationExpiresAt ? (
                      <span className={new Date(selected.mitigationExpiresAt).getTime() < Date.now() ? "text-vermilion" : "text-text-primary"}>
                        {new Date(selected.mitigationExpiresAt).toLocaleDateString()}
                      </span>
                    ) : <span className="text-text-secondary">no review date</span>}
                  </div>
                </div>
              )}
              {selOs ? (
                /* OS finding: the vulnerable "package" is the operating
                   system itself — render OS evidence, not empty software fields. */
                <div className="border border-border-default rounded p-2 mono text-xs space-y-1">
                  <div className="text-2xs text-text-muted uppercase">OS evidence</div>
                  <div><span className="text-text-muted">os: </span><span className="text-text-primary">{selOs.product === "windows-server" ? `Windows Server ${selOs.release || ""}` : selOs.release === "7" || selOs.release === "8" || selOs.release === "8.1" ? `Windows ${selOs.release}` : selOs.release && /^\d{4}/.test(String(selOs.release)) ? `Windows 10 ${selOs.release}` : "Windows"}</span></div>
                  <div><span className="text-text-muted">installed build: </span><span className="text-text-primary">{selOs.fullBuild || "—"}</span></div>
                  <div><span className="text-text-muted">fixed in build: </span><span className={selOs.fixedBuild === "*" ? "text-vermilion" : "text-text-primary"}>{selOs.fixedBuild === "*" ? "none (OS end of life — no patch exists)" : (selOs.fixedBuild || "—")}</span></div>
                  <div><span className="text-text-muted">lifecycle: </span><span className="text-text-primary">{selLifecycleText}</span></div>
                  <div><span className="text-text-muted">source: </span><span className="text-text-secondary">{selOs.source || "nvd"}</span></div>
                </div>
              ) : (
                <div className="border border-border-default rounded p-2 mono text-xs space-y-1">
                  <div className="text-2xs text-text-muted uppercase">Software evidence</div>
                  <div><span className="text-text-muted">name: </span><span className="text-text-primary">{selSwName}</span></div>
                  <div><span className="text-text-muted">version: </span><span className="text-text-primary">{selSwVersion}</span></div>
                  <div><span className="text-text-muted">installed: </span><span className="text-text-primary">{selSwInstalled}</span></div>
                  <div><span className="text-text-muted">fixed: </span><span className="text-text-primary">{selSwFixed}</span></div>
                </div>
              )}
              {selOs && selSw && (
                <div className="border border-border-default rounded p-2 mono text-xs space-y-1">
                  <div className="text-2xs text-text-muted uppercase">Software evidence</div>
                  <div><span className="text-text-muted">name: </span><span className="text-text-primary">{selSwName}</span></div>
                  <div><span className="text-text-muted">version: </span><span className="text-text-primary">{selSwVersion}</span></div>
                  <div><span className="text-text-muted">installed: </span><span className="text-text-primary">{selSwInstalled}</span></div>
                  <div><span className="text-text-muted">fixed: </span><span className="text-text-primary">{selSwFixed}</span></div>
                </div>
              )}
              {selected && (() => {
                // Detection notes the OS/software boxes above don't carry:
                // EOL lifecycle state, KEV due date, scanner method. Renders
                // only when at least one is present — otherwise null.
                let ev: any = {};
                try { ev = typeof selected?.evidenceJson === "string" ? JSON.parse(selected.evidenceJson) : (selected?.evidenceJson || {}); } catch { ev = {}; }
                const v = selected?.vulnerability || {};
                const items: Array<[string, React.ReactNode]> = [];
                const lc = ev?.lifecycle && typeof ev.lifecycle === "object" ? ev.lifecycle : null;
                if (lc && (lc.state || lc.eolDate)) items.push(["Lifecycle", <span key="dlc" className="text-text-primary">{[lc.state, typeof lc.daysSinceEol === "number" && lc.daysSinceEol ? `${lc.daysSinceEol}d past EOL` : null, lc.eolDate].filter(Boolean).join(" · ")}</span>]);
                if (v?.kevDueDate) items.push(["KEV due", <span key="dkev" className="text-danger">{new Date(v.kevDueDate).toLocaleDateString()}</span>]);
                const dScanner = typeof ev?.scanner === "string" ? ev.scanner : null;
                const dScanMethod = typeof ev?.method === "string" ? ev.method : null;
                if (dScanner || dScanMethod) items.push(["Scanner", <span key="dscan" className="text-text-secondary">{[dScanner, dScanMethod].filter(Boolean).join(" · ")}</span>]);
                if (!items.length) return null;
                return (
                  <div className="border border-border-default rounded p-2 mono text-xs space-y-1">
                    <div className="text-2xs text-text-muted uppercase">Detection</div>
                    {items.map(([k, val]) => (<div key={k}><span className="text-text-muted">{k}: </span>{val}</div>))}
                  </div>
                );
              })()}
              <div className="mono text-xs text-text-muted space-y-1">
                <div>firstSeen: {selected?.firstSeen ? new Date(selected.firstSeen).toLocaleString() : "—"}</div>
                <div>lastSeen: {selected?.lastSeen ? new Date(selected.lastSeen).toLocaleString() : "—"}</div>
              </div>
              {linkedLoading ? (
                <div className="mono text-2xs text-text-muted">Loading linked tasks…</div>
              ) : linkedTasks !== null ? (
                <div className="border border-border-default rounded p-2 space-y-1">
                  <div className="text-2xs text-text-muted uppercase mono">Linked tasks{linkedTasks.length ? ` (${linkedTasks.length})` : ""}</div>
                  {linkedTasks.length === 0 ? (
                    <div className="mono text-2xs text-text-muted">No linked tasks yet.</div>
                  ) : (
                    linkedTasks.map((lt: any) => (
                      <div key={String(lt.id)} className="flex items-center gap-2 mono text-2xs flex-wrap">
                        <Link href="/remediations" className="text-accent hover:underline" title={String(lt.id)}><span aria-hidden>task …{String(lt.id).slice(-8)}</span><span className="sr-only">task {String(lt.id)}</span></Link>
                        <Chip color={findingChipColor(lt.status)} variant="soft" size="sm">{humanStatus(lt.status)}</Chip>
                        <span className="text-text-secondary">{humanAction(lt.action)}</span>
                        <span className="text-text-muted">{lt.updatedAt ? new Date(lt.updatedAt).toLocaleString() : ""}</span>
                        {/* Failure diagnosis rides the linked-task payload
                            (same contract as the remediations detail view). */}
                        {lt.diagnosis && (
                          <span className="basis-full text-text-secondary">
                            <span className="text-vermilion font-medium">Why: </span>{String(lt.diagnosis.cause)}
                            <span className="block mt-0.5"><span className="font-medium">Do: </span>{String(lt.diagnosis.action)}</span>
                          </span>
                        )}
                      </div>
                    ))
                  )}
                  {shouldShowVerifiedOpenNote(selected?.status, linkedTasks) && (
                    <div className="mono text-2xs text-text-secondary border border-border-default rounded px-2 py-1.5 bg-[var(--bg-code)]">task verified — requested version confirmed; finding stays open because the installed version is still affected</div>
                  )}
                </div>
              ) : null}
              <div className="flex gap-2 pt-1 flex-wrap">
                {selected && canUseAi && assistantAvailable ? (
                  <Button variant="secondary" size="sm" onPress={askAiAboutSelected}>
                    <Sparkles size={14} className="shrink-0" aria-hidden="true" />Ask AI
                  </Button>
                ) : null}
                {registeredAiActions.length > 0 ? (
                  <div className="mb-1 basis-full rounded-lg border border-accent/40 bg-accent-soft/20 p-2">
                    <div className="mb-1.5 text-2xs font-semibold uppercase tracking-wide text-text-muted">Ask AI actions</div>
                    <div role="group" aria-label="Ask AI actions" className="flex flex-wrap gap-2">
                      {registeredAiActions.map((action) => (
                        <Button key={action.id} variant="secondary" size="sm" data-ai-action-id={action.id} onPress={() => runRegisteredAiAction(action.id)}>
                          {action.label}
                        </Button>
                      ))}
                    </div>
                  </div>
                ) : null}
                {canTriage ? (
                  <Button variant="primary" size="sm" onPress={() => selected && openTriageFor(selected)}><Tag size={14} className="shrink-0" />Triage</Button>
                ) : (
                  unavailableAction({ label: "Triage", reason: triageRefusal(selected ? actionSubject(selected) : "the selected finding"), variant: "primary", icon: <Tag size={14} className="shrink-0" /> })
                )}
                                  {selectedDrawerRemediationAction()}
                {selected && <Link href={`/devices/${selected.deviceId}`} className="text-xs text-accent hover:underline px-2 py-1.5">Open device</Link>}
                {/* Detector findings track OS end of life, not a patchable CVE —
                    route the operator to the Lifecycle page for an exception. */}
                {selected && String(selected?.vulnerability?.cveId || "").startsWith("EOL-") && (
                  <Link href="/eol" className="text-xs text-accent hover:underline px-2 py-1.5">Manage exception →</Link>
                )}
              </div>
                </div>
              </Drawer.Body>
            </Drawer.Dialog>
          </Drawer.Content>
        </Drawer.Backdrop>

        {/* Triage modal */}
        <Modal.Backdrop isOpen={!!triageTarget} onOpenChange={(open) => { if (!open) { setTriageSiblings([]); setTriageTarget(null); } }}>
          <Modal.Container>
            <Modal.Dialog aria-label="Triage finding" className="sm:max-w-md">
              <Modal.CloseTrigger />
              <Modal.Header>
                <Modal.Heading>Triage {triageTarget?.vulnerability?.cveId ?? "—"}</Modal.Heading>
              </Modal.Header>
              <Modal.Body>
                <div className="text-xs text-text-secondary">Device {triageTarget?.hostname || triageTarget?.device?.hostname || (triageTarget?.deviceId ? deviceNameById[String(triageTarget.deviceId)] || String(triageTarget.deviceId).slice(-8) : "—")} • risk {triageTarget?.riskScore} • {triageTarget?.vulnerability?.description?.slice(0,80) ?? ""}</div>
                <Select value={triageStatus} onChange={(v) => setTriageStatus(v == null ? "triaged" : String(v))} placeholder="Select status">
                  <Label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Status</Label>
                  <Select.Trigger>
                    <Select.Value />
                    <Select.Indicator />
                  </Select.Trigger>
                  <Select.Popover>
                    <ListBox>
                      <ListBox.Item id="triaged" textValue="triaged">Triaged<ListBox.ItemIndicator /></ListBox.Item>
                      <ListBox.Item id="false_positive" textValue="false_positive">False positive (Analyst+)<ListBox.ItemIndicator /></ListBox.Item>
                      <ListBox.Item id="risk_accepted" textValue="risk_accepted">Risk accepted (Operator+)<ListBox.ItemIndicator /></ListBox.Item>
                      <ListBox.Item id="mitigated" textValue="mitigated">Mitigated — compensating control (Operator+)<ListBox.ItemIndicator /></ListBox.Item>
                      <ListBox.Item id="dismissed" textValue="dismissed">Dismissed<ListBox.ItemIndicator /></ListBox.Item>
                      <ListBox.Item id="open" textValue="open">Open<ListBox.ItemIndicator /></ListBox.Item>
                      <ListBox.Item id="verified" textValue="verified">Verified<ListBox.ItemIndicator /></ListBox.Item>
                    </ListBox>
                  </Select.Popover>
                </Select>
                {(triageStatus === "dismissed" || triageStatus === "risk_accepted") && (
                  <TextField value={triageReason} onChange={setTriageReason}>
                    <Label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">{triageStatus === "dismissed" ? "Dismissed reason *" : "Justification *"}</Label>
                    <TextArea
                      rows={3}
                      placeholder={triageStatus === "dismissed" ? "false positive per vendor - required" : "compensating control / acceptance rationale - required"}
                      className="mono text-xs"
                    />
                    <div className="mono text-2xs text-text-muted mt-1">{triageReason.trim().length}/{MIN_JUSTIFICATION_CHARS} characters minimum</div>
                  </TextField>
                )}
                {triageStatus === "mitigated" && (
                  <div className="space-y-2">
                    <label className="block">
                      <span className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Control type *</span>
                      <select
                        aria-label="Control type"
                        value={triageControlType}
                        onChange={(e) => setTriageControlType(e.target.value)}
                        className="w-full rounded-md border border-border-default bg-[var(--bg-code)] px-2 py-1.5 text-xs text-text-primary"
                      >
                        {MITIGATION_CONTROL_TYPES.map((t) => (
                          <option key={t} value={t}>{t.replace(/_/g, " ")}</option>
                        ))}
                      </select>
                    </label>
                    <label className="block">
                      <span className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Control reference *</span>
                      <input
                        aria-label="Control reference"
                        value={triageReference}
                        onChange={(e) => setTriageReference(e.target.value)}
                        placeholder="WAF rule id, change ticket, policy name"
                        className="w-full rounded-md border border-border-default bg-[var(--bg-code)] px-2 py-1.5 text-xs text-text-primary"
                      />
                    </label>
                    <label className="block">
                      <span className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Notes</span>
                      <textarea
                        aria-label="Control notes"
                        rows={2}
                        value={triageNotes}
                        onChange={(e) => setTriageNotes(e.target.value)}
                        placeholder="where the control applies, who owns it"
                        className="w-full rounded-md border border-border-default bg-[var(--bg-code)] px-2 py-1.5 text-xs text-text-primary mono"
                      />
                    </label>
                  </div>
                )}
                {(triageStatus === "dismissed" || triageStatus === "risk_accepted" || triageStatus === "mitigated") && (
                  <label className="block">
                    <span className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">{triageStatus === "mitigated" ? "Review by (optional)" : "Expires (optional)"}</span>
                    <input
                      type="date"
                      aria-label={triageStatus === "mitigated" ? "Mitigation review date" : "Expiry date"}
                      value={triageUntil}
                      min={new Date().toISOString().slice(0, 10)}
                      onChange={(e) => setTriageUntil(e.target.value)}
                      className="w-full rounded-md border border-border-default bg-[var(--bg-code)] px-2 py-1.5 text-xs text-text-primary"
                    />
                    <span className="mono text-2xs text-text-muted mt-1 block">
                      {triageStatus === "mitigated"
                        ? "Returns to Open when the control review date passes. Empty = no review date."
                        : "Reopens automatically when the window closes. Empty = permanent decision."}
                    </span>
                  </label>
                )}
                {triageMsg && (
                  <Alert status={triageMsg.includes("Requires") || triageMsg.includes("required") ? "danger" : "success"}>
                    <Alert.Indicator />
                    <Alert.Content>
                      <Alert.Description className="text-xs">{triageMsg}</Alert.Description>
                    </Alert.Content>
                  </Alert>
                )}
                {triageSiblings.length > 0 && (
                  <div className="rounded-lg border border-accent/40 bg-accent-soft/20 p-2.5 space-y-2">
                    <div className="text-xs text-text-secondary leading-relaxed">
                      <span className="font-medium text-text-primary">Package-level decision?</span> {triageSiblings.length} more open finding{triageSiblings.length === 1 ? "" : "s"} on this device share the same package
                      {triageSiblings.slice(0, 3).map((s: any) => ` ${s.cve}`).join(",")}{triageSiblings.length > 3 ? ` +${triageSiblings.length - 3} more` : ""}. Each new CVE on a proven-FP package re-flags it - applying the same decision now saves analyst time.
                    </div>
                    <div className="flex gap-2">
                      <Button size="sm" variant="primary" isPending={triageLoading} onPress={applyTriageToSiblings}>Apply to all {triageSiblings.length}</Button>
                      <Button size="sm" variant="ghost" onPress={() => { setTriageSiblings([]); setTriageTarget(null); setTriageReason(""); setTriageUntil(""); }}>Keep this one only</Button>
                    </div>
                  </div>
                )}
                <div className="mono text-2xs text-text-muted">Audit: finding.triage will be written with hash-chain</div>
              </Modal.Body>
              <Modal.Footer>
                <Button variant="secondary" size="sm" onPress={() => { setTriageSiblings([]); setTriageTarget(null); }}>Cancel</Button>
                <Button variant="primary" size="sm" isPending={triageLoading} isDisabled={triageSubmitDisabled(triageStatus, triageReason, { controlType: triageControlType, reference: triageReference, notes: triageNotes, expiresAt: triageUntil || undefined })} onPress={triageSiblings.length > 0 ? applyTriageToSiblings : handleTriage}>
                  {triageLoading ? <span className="inline-flex items-center gap-1.5"><Spinner color="current" size="sm" />{triageSiblings.length > 0 ? "Applying" : "Confirm"}</span> : <><Check size={14} className="shrink-0" />{triageSiblings.length > 0 ? "Apply to siblings" : "Confirm"}</>}
                </Button>
              </Modal.Footer>
            </Modal.Dialog>
          </Modal.Container>
        </Modal.Backdrop>

        {/* Bulk dismiss: one reason for the whole selection (audited per finding).
            Dismiss is the audited equivalent of delete here — findings are never
            hard-deleted so the audit trail and evidence bundles stay intact. */}
        <Modal.Backdrop isOpen={bulkDismissOpen} onOpenChange={setBulkDismissOpen}>
          <Modal.Container>
            <Modal.Dialog aria-label="Bulk dismiss findings" className="sm:max-w-md">
              <Modal.CloseTrigger />
              <Modal.Header>
                <Modal.Heading>Dismiss {checked.size} finding{checked.size === 1 ? "" : "s"}</Modal.Heading>
              </Modal.Header>
              <Modal.Body>
                <TextField value={bulkReason} onChange={setBulkReason}>
                  <Label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Why are these not real? (audited per finding) *</Label>
                  <TextArea
                    rows={3}
                    placeholder="e.g. False positives on lab fleet, confirmed via rescan"
                    className="mono text-xs"
                  />
                  <div className={`text-2xs mono mt-1 ${bulkReason.trim().length >= MIN_JUSTIFICATION_CHARS ? "text-text-muted" : "text-vermilion"}`}>{bulkReason.trim().length}/{MIN_JUSTIFICATION_CHARS} characters minimum</div>
                </TextField>
                <div className="mono text-2xs text-text-muted">Audit: finding.triage (dismissed) will be written per finding with hash-chain</div>
              </Modal.Body>
              <Modal.Footer>
                <Button variant="secondary" size="sm" onPress={() => setBulkDismissOpen(false)}>Cancel</Button>
                <Button variant="primary" size="sm" isPending={bulkBusy} isDisabled={bulkReason.trim().length < MIN_JUSTIFICATION_CHARS || !can("approve")} onPress={confirmBulkDismiss}>
                  {bulkBusy ? <span className="inline-flex items-center gap-1.5"><Spinner color="current" size="sm" />Dismiss {checked.size}</span> : <><EyeOff size={14} className="shrink-0" />Dismiss {checked.size}</>}
                </Button>
              </Modal.Footer>
            </Modal.Dialog>
          </Modal.Container>
        </Modal.Backdrop>

        {/* Footer — what the Pager above does NOT already say. It stays visible
            when a read failed so the count line can say "unavailable" instead
            of silently reusing the previous filter's number; it does NOT
            promise more pages while the last read failed. */}
        <div className="flex flex-wrap items-center justify-between gap-2 text-2xs text-text-muted mono">
          <span>
            {view === "grouped" && findings.length > 0 ? `Rows ${rowStart}–${rowEnd} · ` : ""}
            {serverTotal === null ? "count unavailable — the last read did not report one" : `${serverTotal.toLocaleString()} findings`}
            {` (page ${safePage}/${totalPages})`}
            {exhausted || fetchError || serverTotal === null ? "" : " · more load as you page"}
            {truncated ? ` · showing first ${ACCUM_CAP.toLocaleString()} — refine filters to see the rest` : ""}
          </span>
        </div>

        {/* Evidence modal — per-finding before/after attestation payload */}
        <FindingEvidenceModal
          target={evTarget}
          data={evData}
          loading={evLoading}
          message={evMsg}
          deviceLabel={evTarget ? deviceNameById[evTarget.deviceId] || "" : ""}
          onClose={() => setEvTarget(null)}
        />

        {/* Row-action toast (drawer has its own inline message) */}
        <PopupToast message={remMsg} onClose={() => setRemMsg("")} />

        {/* OS finding KB prompt lives in the shared <RemediateKbModal>
            (components/remediate-kb-modal.tsx) - the dashboard opens the
            same modal, so both surfaces stay identical. */}
        <RemediateKbModal
          finding={kbPrompt}
          canAct={canRemediate}
          onClose={() => setKbPrompt(null)}
          onCreated={(msg, ms) => { setRemMsg(msg); setTimeout(() => setRemMsg(""), ms); }}
        />
      </Content>
    </Shell>
  );
}
