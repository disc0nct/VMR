"use client";
import { useCallback, useEffect, useMemo, useRef, useState, Suspense } from "react";
import type { ReactNode } from "react";
import Link from "next/link";
import { Shell, PageHeader, Content } from "../../components/shell";
import { Card, Button, EmptyState, ErrorState, RefreshButton } from "../../components/ui";
import { PopupToast } from "../../components/toast";
import { humanStatus } from "../../components/format";
import { Pager } from "../../components/pager";
import { capabilityFor, type Capability, useRole } from "../../components/rbac";
import { reasonText } from "../../lib/unavailable-action";
import { fallbackResolveError } from "../../lib/fallback-resolve";
import { canVerifyTask } from "../../lib/remediation-verify";
import { MIN_JUSTIFICATION_CHARS } from "../../lib/findings-triage";
import {
  Alert,
  AlertDialog,
  Button as HeroButton,
  Checkbox,
  Chip,
  CloseButton,
  Input,
  Label,
  Modal,
  ScrollShadow,
  Skeleton,
  Spinner,
  Switch,
  Table,
  Tabs,
  TextArea,
  TextField,
  Tooltip,
} from "@heroui/react";
import type { SortDescriptor } from "@heroui/react";
import { BadgeCheck, Ban, Check, LayoutGrid, RotateCcw, Send, Trash2, Undo2, X } from "lucide-react";
import type { LucideIcon } from "lucide-react";
import {
  FaBan,
  FaCalendarAlt,
  FaCheck,
  FaCheckCircle,
  FaExclamationTriangle,
  FaHourglassHalf,
  FaSpinner,
  FaTimes,
  FaTimesCircle,
  FaUndo,
} from "react-icons/fa";
import type { IconType } from "react-icons";
import { fetchApi, fetchRaw, requireArrayField } from "../../components/api";
import { isFallbackCandidate, fallbackSignalOf } from "../../components/remediation-fallback";
import {
  QueryParamsReader,
  createGenerationGuard,
  parseQueryState,
  queryEnum,
} from "../../lib/filter-query";
import { dispatchOutcome, remediationStatusChip } from "../../lib/remediation-contract";
import { safeAgentOutput, outputScopeNote, proofSummary } from "../../lib/remediation-output";
import { ResultAttestationChip, ResultProofSummary } from "../../components/remediation-proof";

/**
 * The RemediationTASK status filter, in the server's own queue order.
 *
 * THIS IS NOT THE FINDING VOCABULARY and must not be confused with it: it is
 * `RemediationTask.status`, which has a different lifecycle (it carries
 * `rolled_back` and `cancelled`, which no Finding can be). The Finding
 * vocabulary lives in `lib/finding-status.ts` and is derived from
 * `backend/src/lib/statuses.ts`; do not merge the two lists.
 *
 * Unlike the finding vocabulary, this one has NO single definition anywhere to
 * derive from: there is no `lib/task-statuses.ts` on the server, and the only
 * other statement of it is the `RemediationTask["status"]` type union in
 * `shared/types.ts` - which is already STALE, because it lists neither
 * `verify_failed` nor `rejected` and both are statuses this page filters on and
 * the server produces. Until a runtime list exists to import, this stays a
 * local list, and the honest fix is a `shared/` declaration plus a parity test
 * rather than another copy. Recorded as a concern, not fixed here.
 */
const STATUSES = ["All", "pending_approval", "scheduled", "in_progress", "success", "verified", "failed", "verify_failed", "rolled_back", "rejected", "cancelled"] as const;

/**
 * The columns the queue TABLE can draw a sort on - and therefore the only
 * `?sort=` values the URL parser honours.
 *
 * The server whitelist is wider (`created|updated|status|action|device`) and the
 * rows fetch below forwards whatever the descriptor holds, so a hand-written
 * link may ask for `updated` or `device`. The console will not CLAIM an order it
 * cannot show: a `?sort=` with no matching column would light up no header while
 * the queue silently changed order. So the URL is parsed against the three the
 * header actually renders, and any other key is a plain default-order request.
 */
const SORTABLE_COLUMNS: readonly string[] = ["status", "action", "created"];

/** Identity compare for two RAC sort descriptors (both may be undefined). */
function sameSortDescriptor(a: SortDescriptor | undefined, b: SortDescriptor | undefined): boolean {
  if (!a || !b) return a === b;
  return a.column === b.column && a.direction === b.direction;
}

// Status-tab icons: monochrome (no color utilities — inherit tab text color).
// Solid Font Awesome to match the Findings status row; "All" keeps the same
// lucide LayoutGrid as Findings. Distinct silhouette per status.
const STATUS_ICONS: Record<string, LucideIcon | IconType> = {
  All: LayoutGrid,
  pending_approval: FaHourglassHalf,
  scheduled: FaCalendarAlt,
  in_progress: FaSpinner,
  success: FaCheck,
  verified: FaCheckCircle,
  failed: FaTimesCircle,
  verify_failed: FaExclamationTriangle,
  rolled_back: FaUndo,
  rejected: FaTimes,
  cancelled: FaBan,
};

type QueueBtnVariant = "primary" | "secondary" | "danger" | "ghost";

/**
 * The refused shape of ONE queue action: a real disabled control — honest,
 * because it really is disabled — plus exactly ONE separately named focusable
 * target carrying the DERIVED sentence.
 *
 * The same two rules as `lib/unavailable-action.tsx`, and for the same reason:
 * a `title` attribute on a disabled `<button>` is never shown to a keyboard
 * (the control takes no focus and fires no pointer event), so it explains
 * nothing at the moment it is needed. A row of these is nine DIFFERENT
 * sentences, each naming its own action and its own table minimum.
 *
 * A plain render helper, not a component, deliberately: the hooks host invokes
 * the page and ONE declared seam, so a component boundary here would hide the
 * control and its explanation from every structural assertion.
 */
function refusedAction(
  cap: Capability,
  label: string,
  control: ReactNode,
  variant: QueueBtnVariant = "ghost",
  iconOnly = true,
) {
  return (
    <Tooltip>
      <Tooltip.Trigger>
        <span className="opacity-50" tabIndex={0}>
          <Button variant={variant} isIconOnly={iconOnly} disabled aria-label={label}>{control}</Button>
        </span>
      </Tooltip.Trigger>
      <Tooltip.Content>{reasonText(label, cap)}</Tooltip.Content>
    </Tooltip>
  );
}

export default function RemediationsPage() {
  const { is, role } = useRole();
  /* FE-040. `canAct = can("approve")` stood in for NINE controls whose server
     minimums are three different values, and the comment above it named a
     fourth. Both halves were wrong, in opposite directions:

       too WIDE   Cancel task, Resolve fallback and the entire bulk bar are
                  Operator+ on the server (an in-route `bulkRoleOrder < 3`),
                  and `approve` is Analyst+, so an Analyst was offered all
                  three as live controls and earned a 403 from each. The
                  server's own comment on `cancelTaskById` says the console
                  hides that button from an Analyst; it did not.
       too NARROW every refusal drawn here said "Requires Operator role",
                  including for Approve/Reject/Dispatch/Verify/Rollback/Retry,
                  whose real minimum is Analyst — so the sentence told a
                  read-only operator to ask for a role one tier above the one
                  that would have worked.

     The page now asks the table ONE QUESTION PER ACTION. The minimum comes
     from `minRoleFor(action)` and the sentence from `capabilityFor`, so
     neither can drift from PERM_MAP any more than the settings page's can.
     `reasonText` composes the head from the CONTROL's own name, so a row of
     refused controls reads as nine different sentences rather than one. */
  const cap = (action: string, does?: string) => capabilityFor(role, action, does);
  const capApprove = cap("approve", "authorises this queued task so the agent may run it on the host");
  const capReject = cap("reject_remediation", "closes this queued task without running it, and records your reason");
  const capDispatch = cap("dispatch", "sends this task to the host's agent, which applies the change");
  const capCancel = cap("cancel_remediation", "stops this task before it reaches the host, and reopens its finding");
  const capVerify = cap("verify_remediation", "re-checks the host against the finding and records the evidence that it is fixed");
  const capRollback = cap("rollback", "orders this host to reinstall the version it was patched away from");
  const capRetry = cap("retry_remediation", "clones this failed task into a fresh one you can dispatch again");
  const capFallback = cap("resolve_fallback", "pins the failed package into an offline bundle you can dispatch yourself");
  const capBulk = cap("bulk_remediation", "runs this action over every selected task in one request");
  // Global auto-remediation switch (same setting the Policies page owns —
  // mirrored here because this is where operators live). SuperAdmin-only.
  const [autoRem, setAutoRem] = useState(false);
  const [autoRemLoading, setAutoRemLoading] = useState(true);
  const [autoRemMsg, setAutoRemMsg] = useState("");
  const canAutoRem = is("SuperAdmin");
  const [tasks, setTasks] = useState<any[]>([]);
  // Server paging (scans-page pattern, fix #11): `tasks` is the ACTIVE tab's
  // server window (?status + limit/offset); `serverTotal` is the server's
  // pre-page tab count driving the pager. Tab COUNT badges need every
  // status, so `statusCounts` comes from the exact totals endpoint
  // (GET /remediations/counts — no rows, exact past any queue size).
  const [serverTotal, setServerTotal] = useState(0);
  const [statusCounts, setStatusCounts] = useState<Record<string, number>>({});
  // Exact UNFILTERED task total from GET /remediations/counts (`total`).
  // The "All" tab used to badge `tasks.length`, which is the current page
  // window (<= pageSize) while every other tab badged a server-exact count -
  // so "All (15)" sat next to "Failed (812)" on a healthy queue. The endpoint
  // already computes it (backend routes.ts:634 sums the groupBy); the console
  // was throwing it away.
  const [countsTotal, setCountsTotal] = useState<number | null>(null);
  const [devices, setDevices] = useState<any[]>([]);
  const [findings, setFindings] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [statusFilter, setStatusFilter] = useState<string>("All");
  // Deep link from dashboard kanban columns: /remediations?status=pending_approval.
  // Legacy dispatched/executing links merge into the combined tab. The shared
  // reader (lib/filter-query.ts) reports mount AND same-route query changes,
  // and the shared parse REPLACES the tab: navigating to a bare /remediations
  // clears the status filter instead of leaving the previous route's tab on.
  // `sort`/`dir` belong in the same set - the queue order is SERVER-owned
  // (?sort=&dir= on the rows fetch), so it is query state, and a parser that
  // left it out was exactly the FE-022 shape: a visible order the URL could not
  // set and could not clear.
  const applyParams = useCallback((p: URLSearchParams) => {
    const next = parseQueryState(p, {
      status: queryEnum(["All", "dispatched", "executing", ...STATUSES], "All"),
      sort: queryEnum<string>(SORTABLE_COLUMNS, ""),
      dir: queryEnum(["asc", "desc"], "asc"),
    });
    setStatusFilter(next.status === "dispatched" || next.status === "executing" ? "in_progress" : next.status);
    const nextSort: SortDescriptor | undefined = next.sort
      ? { column: next.sort, direction: next.dir === "asc" ? "ascending" : "descending" }
      : undefined;
    setSortDescriptor((prev) => (sameSortDescriptor(prev, nextSort) ? prev : nextSort));
  }, []);
  // Auto-rem daily digest (Tier 3): one rollup card per day instead of
  // per-event toasts. Acked per calendar day via localStorage.
  const [digest, setDigest] = useState<any | null>(null);
  const [digestHidden, setDigestHidden] = useState(true);
  useEffect(() => {
    let alive = true;
    fetchApi("/remediations/digest")
      .then(d => {
        if (!alive || !d) return;
        setDigest(d);
        try {
          const key = `vmr-digest-ack-${new Date().toISOString().slice(0, 10)}`;
          const interesting = d.autoCreated > 0 || d.timedOut > 0 || d.needsAttention?.length > 0 || d.breaker?.tripped;
          setDigestHidden(localStorage.getItem(key) === "1" || !interesting);
        } catch { setDigestHidden(true); }
      })
      .catch(() => {});
    return () => { alive = false; };
  }, []);
  function ackDigest() {
    try { localStorage.setItem(`vmr-digest-ack-${new Date().toISOString().slice(0, 10)}`, "1"); } catch {}
    setDigestHidden(true);
  }
  const [busyId, setBusyId] = useState<string | null>(null);
  const [msg, setMsg] = useState("");
  // Track D - offline fallback offer: resolved third-party bundle per failed
  // task (step 1), created offline_pkg_install task goes through the normal
  // approve flow (step 2). Kept outside `tasks` so queue reloads never drop it.
  const [fallbackBundles, setFallbackBundles] = useState<Record<string, any>>({});
  const [fallbackBusyId, setFallbackBusyId] = useState<string | null>(null);
  const [bulkBusy, setBulkBusy] = useState(false);
  const [bulkRejectOpen, setBulkRejectOpen] = useState(false);
  const [bulkDeleteOpen, setBulkDeleteOpen] = useState(false);
  // Bulk selection: ids of checked rows (page-scoped "select all" + per-row).
  // Stale ids are harmless — the server reports them per item (404) in results.
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [expanded, setExpanded] = useState<string | null>(null);
  // Mount gate: silentSecs derives from wall-clock Date.now() — SSR and
  // hydration would disagree (React #418). Pre-mount, assume not-silent.
  const [mounted, setMounted] = useState(false);
  useEffect(() => { setMounted(true); }, []);
  const [loadError, setLoadError] = useState("");
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(15);
  const [rollbackTarget, setRollbackTarget] = useState<any | null>(null);
  const [rollbackReason, setRollbackReason] = useState("operator rollback");
  const [rejectTarget, setRejectTarget] = useState<any | null>(null);
  const [rejectReason, setRejectReason] = useState("");
  // Cancel a live task (scheduled/dispatched/executing -> cancelled): stops
  // queued work from starting and suppresses late results. Honest limit —
  // work already executing on the host runs out (no remote abort); the modal
  // says so before the operator confirms.
  const [cancelTarget, setCancelTarget] = useState<any | null>(null);
  const [cancelReason, setCancelReason] = useState("");

  const [refreshing, setRefreshing] = useState(false);

  // Server-side sorting (?sort=&dir= on the rows fetch below): the server
  // owns the order across pages. undefined = default order (newest first).
  // Third click on the same column clears back to default. Sorting resets
  // to page 1 (the window contents change).
  const [sortDescriptor, setSortDescriptor] = useState<SortDescriptor | undefined>(undefined);
  function handleSortChange(d: SortDescriptor) {
    setPage(1);
    setSortDescriptor(prev => {
      if (prev && prev.column === d.column && prev.direction === "descending" && d.direction === "ascending") {
        return undefined;
      }
      return d;
    });
  }

  // Persisted column widths: loaded once at mount, never reset on fetch.
  const COL_WIDTH_KEY = "vmr-cols:remediations:tasks:v2";
  const [colWidths] = useState<Record<string, number>>(() => {
    try {
      if (typeof window === "undefined") return {};
      const raw = localStorage.getItem(COL_WIDTH_KEY);
      if (!raw) return {};
      const parsed = JSON.parse(raw);
      if (!parsed || typeof parsed !== "object") return {};
      const out: Record<string, number> = {};
      for (const [k, v] of Object.entries(parsed)) {
        const n = Number(v);
        if (Number.isFinite(n) && n > 0) out[k] = n;
      }
      return out;
    } catch { return {}; }
  });
  function handleResizeEnd(widths: Map<any, any>) {
    try {
      const obj: Record<string, number> = {};
      widths.forEach((w, k) => {
        const n = typeof w === "number" ? w : Number(String(w).replace(/[^0-9.]/g, ""));
        if (Number.isFinite(n) && n > 0) obj[String(k)] = n;
      });
      localStorage.setItem(COL_WIDTH_KEY, JSON.stringify(obj));
    } catch {}
  }

  // P2: generation guard — the 10s poller can overlap a slow fetch, and a
  // stale tick resolving last would paint old rows over fresh ones. Only the
  // latest generation writes state. Shared with /findings and /eol
  // (lib/filter-query.ts) so the three routes cannot drift apart. Lazy
  // useState, not useRef: one guard per page instance, stable identity.
  const [guard] = useState(createGenerationGuard);
  // P3: the /findings fetch below only builds the CVE map — pulling the whole
  // list every 10s is wasteful. Manual refreshes and every 6th tick (60s)
  // refresh it; the queue/devices stay on the 10s cadence.
  const findingsTick = useRef(0);
  // A status-tab change is a different QUEUE, not a refresh of this one. The
  // previous tab's rows are cleared for the same reason the findings page
  // clears its accumulation on a filter change: a read that fails after the tab
  // moved would otherwise keep the old tab's tasks on screen under a "showing
  // cached rows" banner, which reads as this tab's answer.
  const statusFilterRef = useRef(statusFilter);
  const load = useCallback(async (manual = false) => {
    const my = guard.claim();
    const alive = () => guard.alive(my);
    setLoadError("");
    if (statusFilterRef.current !== statusFilter) {
      statusFilterRef.current = statusFilter;
      setTasks([]);
      setServerTotal(0);
    }
    // Manual refreshes get visible feedback (button spinner); the 10s
    // auto-refresh and initial mount pass through silently.
    if (manual) setRefreshing(true);
    try {
      // Server-paged rows: active tab window (?status omitted for All) in
      // server order (?sort=&dir= mirror the table sort; absent = default).
      const remParams = new URLSearchParams({ limit: String(pageSize), offset: String((page - 1) * pageSize) });
      if (statusFilter !== "All") remParams.set("status", statusFilter);
      if (sortDescriptor && typeof sortDescriptor.column === "string") {
        remParams.set("sort", sortDescriptor.column);
        remParams.set("dir", sortDescriptor.direction === "ascending" ? "asc" : "desc");
      }
      const rowsPath = `/remediations?${remParams}`;
      const tick = ++findingsTick.current;
      const wantFindings = manual || tick % 6 === 1;
      const [t, d, f] = await Promise.all([
        fetchApi(rowsPath),
        fetchApi(`/devices`),
        wantFindings ? fetchApi(`/findings`) : Promise.resolve({ findings: null as any }),
      ]);
      if (!alive()) return;
      // A MISSING task list is a FAILED READ, not an empty queue: `t.tasks || []`
      // rendered "No remediation tasks yet" - a clean, healthy platform - for a
      // body the transport never really delivered.
      const rows = requireArrayField(t, "tasks", rowsPath);
      // `total` drives the pager. A missing one is UNKNOWN, and the old
      // `(t.tasks || []).length` fallback answered it with the PAGE WINDOW, so
      // an 812-task queue paged as "Showing 1-15 of 15" - the FE-023 shape
      // ("All" badging the page window) moved onto the pager.
      if (typeof t.total !== "number" || !Number.isFinite(t.total) || t.total < 0) {
        throw new Error(`${rowsPath} did not carry a numeric total`);
      }
      setTasks(rows);
      // Badge counts: exact totals endpoint, fetched SEPARATELY so its
      // failure (old backend without /counts) keeps stale badges instead of
      // breaking the whole page load above.
      try {
        const cj = await fetchApi(`/remediations/counts`);
        if (cj && typeof cj.counts === "object") setStatusCounts(cj.counts);
        // `total` is the sum over every status - the honest "All" badge.
        // Null when an older backend omits it; the badge then falls back to the
        // sum of the per-status counts rather than to the page window.
        if (cj && typeof cj.total === "number" && Number.isFinite(cj.total)) setCountsTotal(cj.total);
      } catch { /* stale badges beat a broken page */ }
      setServerTotal(t.total);
      // Clamp a stale page (tab switch shrank the queue) like the scans page.
      const tp = Math.max(1, Math.ceil(t.total / pageSize));
      setPage(p => Math.min(Math.max(1, p), tp));
      // `d.devices` is a display-only join here (it maps deviceId -> hostname for
      // the table), so an unreadable body falls back to raw ids rather than
      // failing the queue: on THIS page a hostname is a nicety, not a claim.
      setDevices(d.devices || []);
      if (f.findings) setFindings(f.findings);
    } catch { if (alive()) setLoadError("Failed to load remediations. Check the API and retry."); }
    // Auto-remediation state (auxiliary: failure keeps the toggle silent).
    try {
      const j = await fetchApi(`/settings`);
      setAutoRem(j.settings?.auto_remediation_enabled === "true");
    } catch {}
    setAutoRemLoading(false);
    setLoading(false);
    setRefreshing(false);
  }, [statusFilter, page, pageSize, sortDescriptor, guard]);

  useEffect(() => {
    load();
    // 10s auto-refresh: dispatched/executing tasks resolve when the agent reports
    const iv = setInterval(load, 10000);
    return () => clearInterval(iv);
  }, [load]);

  const deviceName = useMemo(() => {
    const m: Record<string, string> = {};
    for (const d of devices) m[d.id] = d.hostname || d.id;
    return m;
  }, [devices]);

  async function toggleAutoRem() {
    if (!canAutoRem) { setAutoRemMsg(`You need SuperAdmin permissions to change auto-remediation — you are signed in as ${role || "not signed in"}.`); setTimeout(() => setAutoRemMsg(""), 6000); return; }
    const newVal = !autoRem;
    setAutoRem(newVal);
    try {
      await fetchApi(`/settings`, { method: "PUT", json: { key: "auto_remediation_enabled", value: newVal ? "true" : "false" } });
      setAutoRemMsg(newVal
        ? "Auto-remediation is now ON — vulnerable packages will be patched automatically after each scan."
        : "Auto-remediation is now OFF — agents will no longer patch automatically.");
    } catch (e: any) {
      setAutoRem(!newVal);
      setAutoRemMsg(e?.status === 401 || e?.status === 403
        ? "You need SuperAdmin permissions to change auto-remediation."
        : (e?.status ? `Couldn't update auto-remediation (${e.status})${e.message ? `: ${String(e.message).slice(0, 80)}` : ""}.` : "Network error — cannot reach API (is backend on :3001?)"));
    }
    setTimeout(() => setAutoRemMsg(""), 6000);
  }
  const findingCve = useMemo(() => {
    const m: Record<string, string> = {};
    for (const f of findings) m[f.id] = f.vulnerability?.cveId || "";
    return m;
  }, [findings]);

  // Needs-attention join: the digest rolls up remediation.needs_attention
  // audit events ({taskId, reason, cve}) for the last 24h; a backend
  // workstream may also stamp an attention reason onto the task itself.
  // Either source renders a chip — absent fields skip silently, never break.
  const attentionByTask = useMemo(() => {
    const m = new Map<string, any>();
    for (const n of digest?.needsAttention || []) {
      if (n && n.taskId) m.set(String(n.taskId), n);
    }
    return m;
  }, [digest]);
  function attentionOf(t: any): string | null {
    const direct = t?.attentionReason || t?.attention_reason || t?.needsAttentionReason ||
      (typeof t?.needsAttention === "string" ? t.needsAttention : t?.needsAttention?.reason) ||
      (typeof t?.attention === "string" ? t.attention : t?.attention?.reason);
    if (typeof direct === "string" && direct.trim()) return direct.trim();
    if (t?.needsAttention === true || t?.attention === true) {
      const hit = attentionByTask.get(String(t?.id));
      if (hit && typeof hit.reason === "string" && hit.reason.trim()) return hit.reason.trim();
      return "needs review";
    }
    const hit = attentionByTask.get(String(t?.id));
    if (hit && typeof hit.reason === "string" && hit.reason.trim()) return hit.reason.trim();
    if (hit) return "needs review";
    return null;
  }

  // `tasks` is already the server's status-filtered window (?status above),
  // so this re-filter is a no-op safety net. Ordering is server-owned too
  // (?sort=&dir= above) — no client sort, so every page is globally ordered.
  const filtered = statusFilter === "All" ? tasks : statusFilter === "in_progress"
    ? tasks.filter(t => t.status === "dispatched" || t.status === "executing")
    : tasks.filter(t => t.status === statusFilter);
  const totalPages = Math.max(1, Math.ceil(serverTotal / pageSize));
  const safePage = Math.min(Math.max(1, page), totalPages);
  // Server-windowed: no client slice (the fetch above asked for this page).
  const paged = filtered;

  // reset to page 1 whenever the status tab changes
  useEffect(() => {
    setPage(1);
  }, [statusFilter]);
  // Tab badges come from the exact totals endpoint (every status), not
  // the active tab's window — otherwise only the active tab shows a count.
  // "In progress" merges dispatched+executing (same virtual filter the
  // server applies to ?status=in_progress).
  const counts: Record<string, number> = {
    ...statusCounts,
    in_progress: (statusCounts.dispatched || 0) + (statusCounts.executing || 0),
  };
  // "All" must be the same KIND of number as every other tab: exact, from the
  // server. `tasks.length` is the current page window.
  const allCount = countsTotal ?? Object.values(statusCounts).reduce((a, b) => a + (Number(b) || 0), 0);

  // No window keydown Esc closers: every overlay below is a HeroUI
  // Modal/AlertDialog with onOpenChange — RAC already dismisses on Esc. A
  // second closer double-handles (and would bypass isDismissable={false} on
  // the delete confirmation).

  function flash(s: string) { setMsg(s); setTimeout(() => setMsg(""), 6000); }

  async function act(id: string, verb: string, body: object = {}) {
    setBusyId(id + verb);
    try {
      // fetchRaw (not fetchApi): gate refusals carry fixPath alongside error —
      // the throwing helper would discard it.
      const res = await fetchRaw(`/remediations/${id}/${verb}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
      const j = await res.json().catch(() => ({}));
      if (!res.ok) {
        const err = typeof j.error === "string" ? j.error : JSON.stringify(j.error || res.status);
        // Gate refusals (MANAGER_MISSING, KB_NOT_CATALOGUED) carry fixPath —
        // surface the concrete next action, not just the refusal.
        const fix = typeof j.fixPath === "string" && j.fixPath.trim() ? ` Fix: ${j.fixPath.slice(0, 160)}` : "";
        flash(`Couldn't ${verb === "approve" ? "approve" : verb === "reject" ? "reject" : verb === "verify" ? "verify" : verb === "schedule" ? "dispatch" : "roll back"} the task${err && err !== "{}" ? `: ${err.slice(0, 90)}` : ""}.${fix}`);
      } else if (verb === "approve") {
        const need = j.task?.status === "pending_approval" ? ` One more approval is needed (KEV rule).` : "";
        // F1 gate preview: warn at approve time when dispatch will likely
        // block (advisory only — host state may change before dispatch).
        const gp = j.gatePreview || {};
        const blocks: string[] = [];
        if (gp.managers && gp.managers.ok === false) blocks.push("manager gate would block dispatch");
        if (gp.kb && gp.kb.ok === false) blocks.push("KB gate would block dispatch");
        if (gp.candidate && gp.candidate.ok === false) blocks.push("candidate gate would block dispatch");
        const blocker = [gp.candidate, gp.managers, gp.kb].find((gate: any) => gate && gate.ok === false) as any;
        const blockerFix = typeof blocker?.fixPath === "string" && blocker.fixPath.trim() ? ` Fix: ${blocker.fixPath.slice(0, 160)}` : "";
        flash(`Task approved.${need}${blocks.length ? ` Warning: ${blocks.join("; ")} (${blocker?.reason || "see task"}).${blockerFix}` : ""}`);
      } else if (verb === "reject") {
        flash("Task rejected. This is final — the finding stays open.");
      } else if (verb === "cancel") {
        flash("Task cancelled — queued work will not start. Work already executing on the host runs out (no remote abort); the finding is back open.");
      } else if (verb === "verify") {
        flash(j.task?.status === "verified_fixed" ? "Verified — the fix is confirmed on the host." : "Verification ran.");
      } else if (verb === "rollback") {
        flash("Rollback started — the task returns to the queue.");
      } else if (verb === "schedule") {
        // The server says what the dispatch DID: dispatched / simulated /
        // resultKind. A signed dry run answers 200 with nothing launched and a
        // dry run it could not evaluate answers 503 DRY_RUN_UNAVAILABLE —
        // neither is a live dispatch and neither may say "Dispatch started".
        flash(dispatchOutcome(j, res.status).message);
      } else {
        flash(`${verb[0].toUpperCase()}${verb.slice(1)} done.`);
      }
      await load();
    } catch { flash("Network error — cannot reach API (is backend on :3001?)"); }
    setBusyId(null);
  }

  function openRollback(t: any) {
    setRollbackTarget(t);
    setRollbackReason("operator rollback");
  }

  // Track D - offline fallback (third-party bundle) offer. Step 1 resolves
  // the bundle via Track C fallback-resolve; step 2 (createOfflineTask)
  // creates the offline_pkg_install task through the normal approve flow
  // (pending_approval -> approve -> dispatch, where the policy gate re-checks
  // tenant opt-in). 404 = the Track C endpoint is not on this server yet.
  async function resolveFallback(t: any) {
    setFallbackBusyId(t.id);
    try {
      const res = await fetchRaw(`/remediations/${t.id}/fallback-resolve`, { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
      const j = await res.json().catch(() => ({}));
      if (!res.ok) {
        flash(fallbackResolveError(res.status, j));
      } else {
        // Track C shape: { taskId, params: {pkg,kind,sha256,url,targetVersion},
        // bundle: {sha256,size,origin,url,upstreamUrl} } - merged so the review
        // card and the create call see pkg/kind/targetVersion AND
        // origin/url/sha256 on one object.
        const bundle = { ...((j && j.params) || {}), ...((j && j.bundle) || {}), ...((j && j.taskId) ? { taskId: j.taskId } : {}) };
        setFallbackBundles(prev => ({ ...prev, [t.id]: bundle }));
        flash("Fallback bundle resolved - review origin, URL and SHA256 below, then create the offline install task.");
      }
    } catch { flash("Network error - cannot reach API (is backend on :3001?)"); }
    setFallbackBusyId(null);
  }

  async function createOfflineTask(t: any) {
    const b = fallbackBundles[t.id];
    if (!b) return;
    // S8: the server resolver refuses unpinned versions (fallback-resolve
    // 409s on missing/'latest', resolveOfflinePkg requires a pinned
    // targetVersion). Refuse here too - never send a doomed request.
    const pinned = typeof b.targetVersion === "string" ? b.targetVersion.trim() : "";
    if (!pinned || pinned === "latest") {
      flash("Cannot create the offline install task - the bundle has no pinned version (offline bundles require an exact upstream version, not 'latest'). Resolve again from a task with a pinned targetVersion.");
      return;
    }
    setFallbackBusyId(t.id + "create");
    try {
      const params = { pkg: b.pkg, kind: b.kind, sha256: b.sha256, url: b.url, targetVersion: pinned };
      const body: any = { deviceId: t.deviceId, action: "offline_pkg_install", params };
      if (t.findingId) body.findingId = t.findingId;
      const j = await fetchApi(`/remediations`, { method: "POST", json: body });
      const nid = j && j.task && j.task.id;
      setFallbackBundles(prev => { const n = { ...prev }; delete n[t.id]; return n; });
      flash(nid ? `Offline install task ${nid} created (pending approval) - approve it in the queue, then dispatch.` : "Offline install task created (pending approval) - approve it in the queue, then dispatch.");
      await load();
    } catch (e: any) {
      if (e && (e.status === 403 || e.status === 422)) flash(`Could not create the offline install task (${e.status})${e.message ? `: ${String(e.message).slice(0, 120)}` : ""}.`);
      else if (e && e.status) flash(`Could not create the offline install task (${e.status})${e.message ? `: ${String(e.message).slice(0, 100)}` : ""}.`);
      else flash("Network error - cannot reach API (is backend on :3001?)");
    }
    setFallbackBusyId(null);
  }

  function dismissFallbackBundle(taskId: string) {
    setFallbackBundles(prev => { const n = { ...prev }; delete n[taskId]; return n; });
  }

  function confirmRollback() {
    if (!rollbackTarget) return;
    const id = rollbackTarget.id;
    const reason = rollbackReason.trim() || "operator rollback";
    setRollbackTarget(null);
    act(id, "rollback", { reason });
  }

  function openReject(t: any) {
    setRejectTarget(t);
    setRejectReason("");
  }

  function openCancel(t: any) {
    setCancelTarget(t);
    setCancelReason("");
  }

  // Optimized batch op: ONE request for the whole selection (single HTTP
  // round-trip; server applies per-item rules and reports each outcome).
  // Dispatch reports a third bucket: busy (mutex/window/rate-limit — row
  // stays scheduled for the next tick or batch) vs refused (terminal/gate).
  async function bulkAct(verb: "approve" | "reject" | "delete" | "dispatch", body: object = {}) {
    const ids = [...selected];
    if (!ids.length) return;
    setBulkBusy(true);
    try {
      const j = await fetchApi(`/remediations/bulk`, { method: "POST", json: { ids, action: verb, ...body } });
      const errs = (j.results || []).filter((r: any) => !r.ok);
      const verbPast = verb === "approve" ? "approved" : verb === "reject" ? "rejected" : verb === "dispatch" ? "dispatched" : "deleted";
      const busyCount = typeof j.busy === "number" ? j.busy : (j.results || []).filter((r: any) => !r.ok && (r as any).busy).length;
      const refused = errs.filter((r: any) => !(r as any).busy);
      flash(
        j.failed
          ? `${j.ok} task${j.ok === 1 ? "" : "s"} ${verbPast}${busyCount ? `, ${busyCount} busy (still scheduled — retry or wait for the auto-dispatch tick)` : ""}${refused.length ? `, ${refused.length} refused${refused.length ? ` (${refused.slice(0, 2).map((r: any) => String(r.error || "no reason given")).join("; ")})` : ""}` : ""}.`
          : `${j.ok} task${j.ok === 1 ? "" : "s"} ${verbPast}.`
      );
      setSelected(new Set());
      await load();
    } catch (e: any) {
      if (e?.status) {
        const err = e.message || `error ${e.status}`;
        flash(`Couldn't ${verb === "approve" ? "approve" : verb === "reject" ? "reject" : verb === "dispatch" ? "dispatch" : "delete"} the selected tasks: ${String(err).slice(0, 90)}.`);
      } else flash("Network error — cannot reach API (is backend on :3001?)");
    }
    setBulkBusy(false);
  }

  function confirmBulkReject() {
    const reason = rejectReason.trim();
    if (reason.length < MIN_JUSTIFICATION_CHARS) return;
    setBulkRejectOpen(false);
    bulkAct("reject", { reason });
  }

  function confirmReject() {
    if (!rejectTarget) return;
    const reason = rejectReason.trim();
    if (reason.length < MIN_JUSTIFICATION_CHARS) return; // button is disabled below 5 chars; guard here too
    const id = rejectTarget.id;
    setRejectTarget(null);
    act(id, "reject", { reason });
  }

  function confirmCancel() {
    if (!cancelTarget) return;
    const reason = cancelReason.trim();
    if (reason.length < MIN_JUSTIFICATION_CHARS) return; // button is disabled below 5 chars; guard here too
    const id = cancelTarget.id;
    setCancelTarget(null);
    act(id, "cancel", { reason });
  }

  function paramsOf(t: any): any {
    const p = t.paramsJson;
    if (typeof p === "string") { try { return JSON.parse(p); } catch { return {}; } }
    return p || {};
  }

  // Turn the server's verification evidence object into one plain-English
  // sentence (+ whether it passed), covering every shape the verify route emits:
  // version-compare, software-removed, package-absence, agent-attestation,
  // no-finding, finding-missing, rescan, fallback.
  // "software-removed" only describes software_remove tasks — for install /
  // update tasks the same absence check is a package-absence probe, so those
  // render the honest "package-absent (installed …)" label with whatever
  // installed-version detail the payload carries (live E2E: install-task
  // chips reading "software-removed" confused operators).
  function humanVerification(v: any, action?: string): { text: string; ok: boolean | null } | null {
    if (!v || typeof v !== "object") return null;
    switch (v.method) {
      case "version-compare": {
        const ok = (typeof v.compare === "number" ? v.compare : -1) >= 0;
        return ok
          ? { ok: true, text: `Verified fixed — installed ${v.installedVersion} meets or exceeds the required ${v.targetVersion}.` }
          : { ok: false, text: `Not fixed — installed ${v.installedVersion} is still older than the required ${v.targetVersion}. The command ran, but the host's package manager had no newer build of this package (kernel CVEs on Ubuntu ship as new versioned packages, not same-name upgrades).` };
      }
      case "package-absence":
      case "software-removed": {
        const name = v.evidenceSoftwareName || v.searchedPkg || "the package";
        const installed = v.installedVersion ? ` (installed ${v.installedVersion})` : "";
        const removed = v.method === "software-removed" && action === "software_remove";
        return v.softwareMissing
          ? removed
            ? { ok: true, text: `Verified fixed — ${name} was removed from the host.` }
            : { ok: true, text: `Verified fixed — package-absent: ${name} is not installed on the host${installed}.` }
          : { ok: false, text: `Not fixed — ${name} is still installed on the host${installed}.` };
      }
      case "agent-attestation": {
        const ok = typeof v.verified === "boolean" ? v.verified : null;
        return { ok, text: "Agent attested a state change (before/after fingerprints differ) — no package version on record to compare." };
      }
      case "no-finding":
        return { ok: null, text: "No finding is linked to this task, so there was nothing to re-check on the host." };
      case "finding-missing":
        return { ok: null, text: "The linked finding no longer exists (device removed or finding dismissed) — verification skipped." };
      case "rescan":
        return { ok: !!v.stillVulnerable ? false : true, text: v.stillVulnerable ? "A fresh scan still reports this CVE on the host." : "A fresh scan no longer reports this CVE — fixed." };
      default:
        return { ok: typeof v.verified === "boolean" ? v.verified : null, text: `Verification (${v.method || "unknown"}): ${JSON.stringify(v).slice(0, 160)}` };
    }
  }

  return (
    <Shell active="/remediations">
      <PageHeader
        title="Remediations"
        subtitle="Operator queue - approve, dispatch, verify, roll back. Agents execute signed commands."
      />
      <PopupToast message={autoRemMsg} />
      <Suspense fallback={null}>
        <QueryParamsReader onParams={applyParams} />
      </Suspense>
      {digest && !digestHidden && (
        <div className="mx-4 lg:mx-6 mt-3">
          <Alert status={digest.breaker?.tripped || digest.needsAttention?.length > 0 ? "warning" : "success"}>
            <Alert.Indicator />
            <Alert.Content>
              <Alert.Title className="text-xs font-semibold">Auto-remediation — last 24h</Alert.Title>
              <Alert.Description className="text-xs">
                {digest.autoCreated} created · {digest.retried} retried · {digest.timedOut} timed out · {digest.suppressed} skipped (already handled) · {digest.ringWaiting} waiting on canary{digest.errors ? ` · ${digest.errors} errors` : ""}
                {digest.breaker?.tripped && <span className="block mt-0.5 text-danger font-medium">Circuit breaker OPEN: {digest.breaker.detail}</span>}
                {digest.needsAttention?.length > 0 && (
                  <span className="block mt-0.5">Needs review: {digest.needsAttention.slice(0, 3).map((n: any) => (n.cve ? `${n.cve} (${n.reason})` : `task …${String(n.taskId || "").slice(-6)}`)).join(", ")}{digest.needsAttention.length > 3 ? ` +${digest.needsAttention.length - 3} more` : ""}</span>
                )}
              </Alert.Description>
            </Alert.Content>
            <CloseButton aria-label="Acknowledge digest" onPress={ackDigest} />
          </Alert>
        </div>
      )}
      <Content>
        <Card padding="p-3"
          title="Queue"
          actions={
            <div className="flex items-center gap-3 flex-wrap">
              <Tooltip>
                <Tooltip.Trigger>
                  <span className="flex items-center gap-2">
                    <span className="mono text-2xs uppercase tracking-wide text-text-muted">auto-remediation</span>
                    <Chip color={autoRem ? "success" : "default"} variant="soft" size="sm" className="font-mono text-2xs">{autoRemLoading ? "…" : autoRem ? "ON" : "OFF"}</Chip>
                    <Switch
                      isSelected={autoRem}
                      onChange={() => toggleAutoRem()}
                      isDisabled={autoRemLoading || !canAutoRem}
                      aria-label="Toggle auto-remediation"
                      size="sm"
                    >
                      <Switch.Content>
                        <Switch.Control>
                          <Switch.Thumb />
                        </Switch.Control>
                      </Switch.Content>
                    </Switch>
                  </span>
                </Tooltip.Trigger>
                <Tooltip.Content>{canAutoRem ? "Toggle global auto-remediation (also on Policies)" : `Requires SuperAdmin — you are ${role || "not signed in"}`}</Tooltip.Content>
              </Tooltip>
              <RefreshButton loading={refreshing} onClick={() => load(true)} />
            </div>
          }
        >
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
              selectedKey={statusFilter}
              onSelectionChange={(k) => setStatusFilter(String(k))}
            >
              <Tabs.ListContainer>
                <Tabs.List aria-label="Status filter">
                  {STATUSES.map(s => {
                    const n = s === "All" ? allCount : (counts[s] || 0);
                    const Icon = STATUS_ICONS[s];
                    return (
                      // Tighten horizontal padding via inline style: the
                      // .tabs__tab BEM rule sets px-4 unlayered, so a px-*
                      // utility would lose the cascade. The eleven tabs are NOT
                      // expected to fit the card width - the scroll region around
                      // the list is what keeps the tail (Verify failed, Rolled
                      // back, Rejected, Cancelled) reachable, and the old comment
                      // here treated "Cancelled must fit" as the requirement,
                      // which is a requirement no width can satisfy.
                      <Tabs.Tab key={s} id={s} className="mono text-2xs whitespace-nowrap" style={{ paddingInline: 10 }}>
                        <span className="flex items-center gap-1">
                          {Icon ? <Icon size={12} className="shrink-0" aria-hidden="true" /> : null}
                          <span>{humanStatus(s)} {n > 0 && `(${n})`}</span>
                        </span>
                        <Tabs.Indicator />
                      </Tabs.Tab>
                    );
                  })}
                </Tabs.List>
              </Tabs.ListContainer>
            </Tabs>
          </div>
        </Card>

        <Card padding="p-0">
          {/* P2: a refresh that fails while rows are cached must say so —
              otherwise stale data looks fresh. */}
          {!loading && loadError && tasks.length > 0 && (
            <div className="px-3 py-2 border-b border-[var(--border-default)] bg-warning/10 mono text-2xs text-text-secondary" role="status">
              Refresh failed — showing cached rows: {loadError}
            </div>
          )}
          {loading ? (
            <div className="p-4 space-y-2">{[...Array(4)].map((_, i) => <Skeleton key={i} className="h-4 w-full" />)}</div>
          ) : (loadError && tasks.length === 0) ? (
            <div className="p-4"><ErrorState message={loadError} onRetry={load} /></div>
          ) : filtered.length === 0 ? (
            <EmptyState icon="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 18 18 0 0118 0z"
              title={tasks.length ? "No tasks in this status" : "No remediation tasks yet"}
              description={tasks.length ? "Pick another status tab above." : "Create one from the Findings queue or the dashboard Remediate button. New tasks land here as PENDING APPROVAL."} />
          ) : (
            <>
            {selected.size > 0 && (
              <div className="flex flex-wrap items-center gap-2 px-3 py-2 border-b border-[var(--border-default)] bg-[var(--bg-app)]">
                <span className="mono text-2xs text-text-primary font-medium">{selected.size} selected</span>
                {/* FE-040: one question for the BULK endpoint, which is
                    `POST /remediations/bulk` and is Operator+ — so the whole
                    bar moved from `can("approve")` (Analyst+) to
                    `bulk_remediation`. An Analyst used to get four live
                    buttons here and a 403 from each. The refusal is the
                    DERIVED sentence rather than the two words it used to be,
                    and it names the bar rather than a role. */}
                {capBulk.allowed ? (
                  <>
                    {(statusFilter === "All" || statusFilter === "pending_approval") && (
                      <Button variant="primary" className="button--approve" loading={bulkBusy} onClick={() => bulkAct("approve")}><Check size={14} className="shrink-0" />Approve</Button>
                    )}
                    {(statusFilter === "All" || statusFilter === "pending_approval") && (
                      <Button variant="secondary" className="button--reject" onClick={() => { setRejectReason(""); setBulkRejectOpen(true); }}><X size={14} className="shrink-0" />Reject</Button>
                    )}
                    {(statusFilter === "All" || statusFilter === "scheduled") && (
                      <Tooltip>
                        <Tooltip.Trigger>
                          <Button variant="primary" loading={bulkBusy} onClick={() => bulkAct("dispatch")}><Send size={14} className="shrink-0" />Dispatch</Button>
                        </Tooltip.Trigger>
                        <Tooltip.Content>Dispatch all selected — busy rows stay scheduled for the next tick</Tooltip.Content>
                      </Tooltip>
                    )}
                    {(statusFilter === "All" || statusFilter === "success" || statusFilter === "verified" || statusFilter === "failed" || statusFilter === "verify_failed" || statusFilter === "rolled_back" || statusFilter === "rejected" || statusFilter === "cancelled") && (
                      <Button variant="danger" onClick={() => setBulkDeleteOpen(true)}><Trash2 size={14} className="shrink-0" />Delete</Button>
                    )}
                  </>
                ) : (
                  <Tooltip>
                    <Tooltip.Trigger>
                      <span className="inline-flex" tabIndex={0}>
                        <Button variant="secondary" disabled aria-label="Bulk actions">
                          <Trash2 size={14} className="shrink-0" />Bulk actions
                        </Button>
                      </span>
                    </Tooltip.Trigger>
                    <Tooltip.Content>{reasonText("Bulk actions", capBulk)}</Tooltip.Content>
                  </Tooltip>
                )}
                <Button variant="secondary" onPress={() => setSelected(new Set())}><X size={14} className="shrink-0" />Clear selection</Button>
              </div>
            )}
            <ScrollShadow className="max-h-[600px]">
            <div className="w-full overflow-x-auto">
            <Table>
              <Table.ResizableContainer onResizeEnd={handleResizeEnd}>
                  <Table.Content aria-label="Remediation tasks" className="min-w-[1100px]"
                    selectionMode="multiple"
                    selectedKeys={selected}
                    sortDescriptor={sortDescriptor}
                    onSortChange={handleSortChange}
                    onSelectionChange={(keys) => {
                      // Bridge RAC selection to our page-scoped Set: replace the
                      // ids of rows currently rendered, keep cross-page picks.
                      setSelected(prev => {
                        const next = new Set(prev);
                        paged.forEach((t: any) => next.delete(t.id));
                        if (keys === "all") paged.forEach((t: any) => next.add(t.id));
                        else keys.forEach(k => next.add(String(k)));
                        return next;
                      });
                    }}
                  >
                  <Table.Header className="sticky top-0 z-10">
                    <Table.Column className="pe-0" defaultWidth={36} minWidth={36}>
                      <Checkbox slot="selection" aria-label="Select all on page">
                        <Checkbox.Content><Checkbox.Control><Checkbox.Indicator /></Checkbox.Control></Checkbox.Content>
                      </Checkbox>
                    </Table.Column>
                    <Table.Column id="status" allowsSorting isRowHeader minWidth={110} defaultWidth={colWidths["status"] ?? "1fr"}>
                      {({sortDirection}) => (
                        <>
                          <Table.SortableColumnHeader sortDirection={sortDirection}>Status</Table.SortableColumnHeader>
                          <Table.ColumnResizer />
                        </>
                      )}
                    </Table.Column>
                    <Table.Column id="action" allowsSorting minWidth={120} defaultWidth={colWidths["action"] ?? "1fr"}>
                      {({sortDirection}) => (
                        <>
                          <Table.SortableColumnHeader sortDirection={sortDirection}>Action</Table.SortableColumnHeader>
                          <Table.ColumnResizer />
                        </>
                      )}
                    </Table.Column>
                    <Table.Column id="target" minWidth={100} defaultWidth={colWidths["target"] ?? "1fr"}>
                      Target
                      <Table.ColumnResizer />
                    </Table.Column>
                    <Table.Column id="cve" minWidth={100} defaultWidth={colWidths["cve"] ?? "1fr"}>
                      CVE
                      <Table.ColumnResizer />
                    </Table.Column>
                    <Table.Column id="device" minWidth={100} defaultWidth={colWidths["device"] ?? "1fr"}>
                      Device
                      <Table.ColumnResizer />
                    </Table.Column>
                    <Table.Column id="created" allowsSorting minWidth={100} defaultWidth={colWidths["created"] ?? "1fr"}>
                      {({sortDirection}) => (
                        <>
                          <Table.SortableColumnHeader sortDirection={sortDirection}>Created</Table.SortableColumnHeader>
                          <Table.ColumnResizer />
                        </>
                      )}
                    </Table.Column>
                      <Table.Column id="actions" minWidth={150} defaultWidth={colWidths["actions"] ?? "1fr"} className="sticky right-0 z-20 bg-surface-secondary">
                      Actions
                      <Table.ColumnResizer />
                    </Table.Column>
                  </Table.Header>
                  <Table.Body>
                    {paged.flatMap((t: any) => {
                      const p = paramsOf(t);
                      const rj = typeof t.resultJson === "string" ? (() => { try { return JSON.parse(t.resultJson); } catch { return null; } })() : t.resultJson;
                      const hasResult = Boolean(rj && (rj.stdout || rj.verification || rj.exitCode !== undefined || rj.preHash || rj.postHash || rj.receivedAt));
                      const target = p.pkg || p.kb || p.name || p.service || p.key || "—";
                      // A succeeded task that names no finding has nothing to
                      // verify. That explanation used to sit in the sticky
                      // Actions cell, crowding the icon rail; it belongs beside
                      // the status it explains.
                      const noVerifyTarget = t.status === "success" && !canVerifyTask(t);
                      const cve = (t.findingId && findingCve[t.findingId]) || (t as any).finding?.vulnerability?.cveId || (t as any).finding?.cveId || (t as any).finding?.cve || (t as any).vulnerability?.cveId || p.cve || p.cveId || "";
                      const open = expanded === t.id;
                      // "failed" after a clean exit + failed verification means NOT FIXED,
                      // not "the command broke" — label it so operators don't retry blindly.
                      const statusLabel = t.status === "failed" && rj && rj.exitCode === 0 && rj.verification
                        ? "Not fixed"
                        : humanStatus(t.status);
                      // "waiting for agent" staleness: re-dispatch if silent > 60s
                      const ts = t.updatedAt || t.createdAt ? new Date(t.updatedAt || t.createdAt).getTime() : 0;
                      const silentSecs = mounted && ts && !Number.isNaN(ts) ? Math.floor((Date.now() - ts) / 1000) : 0;
                      const silentOver60 = (t.status === "dispatched" || t.status === "executing") && silentSecs > 60;
                      // Attestation states are derived in lib/remediation-contract
                      // from the SHARED vocabulary (shared/remediation-contract.ts),
                      // never restated here: the P0 wave changed the server's
                      // vocabulary and a local copy silently rendered every
                      // device-signed success as "Unverified".
                      const chip = remediationStatusChip({ status: t.status, statusLabel, resultJson: rj, verifyTarget: canVerifyTask(t) });
                      // AG-024: the console renders only the REDACTED, bounded
                      // part of an agent's output, and says which of the two
                      // caused the shortening. Derived in lib/remediation-output
                      // so the redaction vocabulary is the shared one rather
                      // than a sixth copy.
                      const safeOut = safeAgentOutput(rj);
                      const proofs = proofSummary(rj);
                      const statusChip = <ResultAttestationChip chip={chip} />;
                      // Needs-attention flag (digest join or task-level reason):
                      // warning chip with the reason on hover; null when absent.
                      const attentionReason = attentionOf(t);
                      const attentionChip = attentionReason ? (
                        <Tooltip>
                          <Tooltip.Trigger><span className="inline-flex"><Chip color="warning" variant="soft" size="sm" className="font-mono text-2xs">Needs attention</Chip></span></Tooltip.Trigger>
                          <Tooltip.Content>{attentionReason}</Tooltip.Content>
                        </Tooltip>
                      ) : null;
                      const rows = [
                        <Table.Row key={t.id} id={t.id} className={`hover:bg-surface-hover ${selected.has(t.id) ? "bg-accent/5" : ""}`}>
                          <Table.Cell><Checkbox slot="selection" aria-label={`Select task ${t.id}`}>
                            <Checkbox.Content><Checkbox.Control><Checkbox.Indicator /></Checkbox.Control></Checkbox.Content>
                          </Checkbox></Table.Cell>
                          <Table.Cell>
                            {(t.status === "dispatched" || t.status === "executing") ? (
                              <span className="flex items-center gap-1.5 flex-wrap">
                                <Spinner size="sm" color="current" />
                                <span className="mono text-2xs text-text-secondary">{t.status === "dispatched" ? "Dispatched…" : "Executing…"}</span>
                                {attentionChip}
                                {hasResult && (
                                  <Tooltip>
                                    <Tooltip.Trigger>
                                      <HeroButton isIconOnly variant="ghost" size="sm" aria-label="Toggle details" onPress={() => setExpanded(open ? null : t.id)}>{open ? "▾" : "▸"}</HeroButton>
                                    </Tooltip.Trigger>
                                    <Tooltip.Content>Toggle details</Tooltip.Content>
                                  </Tooltip>
                                )}
                              </span>
                            ) : hasResult ? (
                              <span className="flex items-center gap-1.5 flex-wrap">
                                {statusChip}
                                {attentionChip}
                                <Tooltip>
                                  <Tooltip.Trigger>
                                    <HeroButton isIconOnly variant="ghost" size="sm" aria-label="Toggle details" onPress={() => setExpanded(open ? null : t.id)}>{open ? "▾" : "▸"}</HeroButton>
                                  </Tooltip.Trigger>
                                  <Tooltip.Content>Toggle details</Tooltip.Content>
                                </Tooltip>
                              </span>
                            ) : (
                              <span className="flex items-center gap-1.5 flex-wrap">
                                {statusChip}
                                {attentionChip}
                              </span>
                            )}
                          </Table.Cell>
                          <Table.Cell className="mono text-xs text-text-primary">{t.action.replace(/_/g, " ")}</Table.Cell>
                          <Table.Cell className="mono text-2xs text-text-secondary max-w-[180px] overflow-hidden">
                            <Tooltip>
                              <Tooltip.Trigger><span className="block truncate max-w-full">{target}</span></Tooltip.Trigger>
                              <Tooltip.Content>{String(target)}</Tooltip.Content>
                            </Tooltip>
                          </Table.Cell>
                          <Table.Cell className="mono text-2xs whitespace-nowrap">
                            {cve ? <Link href={`/findings?q=${cve}`} className="text-accent hover:underline">{cve}</Link>
                              : noVerifyTarget ? <span className="text-text-muted block truncate" title="This task names no finding, so there is nothing to verify.">no finding linked</span>
                              : <span className="text-text-muted">—</span>}
                          </Table.Cell>
                          <Table.Cell className="mono text-2xs whitespace-nowrap">{t.deviceId ? <Link href={`/devices/${t.deviceId}`} className="text-accent hover:underline">{deviceName[t.deviceId] || String(t.deviceId).slice(-8)}</Link> : "—"}</Table.Cell>
                          <Table.Cell className="mono text-2xs text-text-muted whitespace-nowrap">{t.createdAt ? new Date(t.createdAt).toLocaleString() : "—"}</Table.Cell>
                          <Table.Cell className="sticky right-0 bg-surface">
                            <div className="flex gap-1 flex-wrap">
                              {/* FE-040: no single gate for the row. Each
                                  control below asks the table ITSELF, so a
                                  role that may dispatch but not cancel gets a
                                  live Dispatch and a refused Cancel, rather
                                  than both or neither. */}
                              {t.status === "pending_approval" ? (
                                <>
                                  {capApprove.allowed ? (
                                    <Tooltip>
                                      <Tooltip.Trigger>
                                        <Button variant="primary" isIconOnly aria-label="Approve" loading={busyId === t.id + "approve"} onClick={() => act(t.id, "approve")}><Check size={14} className="shrink-0" /></Button>
                                      </Tooltip.Trigger>
                                      <Tooltip.Content>Approve</Tooltip.Content>
                                    </Tooltip>
                                  ) : refusedAction(capApprove, "Approve", <Check size={14} className="shrink-0" />, "primary")}
                                  {capReject.allowed ? (
                                    <Tooltip>
                                      <Tooltip.Trigger>
                                        <Button variant="secondary" isIconOnly aria-label="Reject" loading={busyId === t.id + "reject"} onClick={() => openReject(t)}><X size={14} className="shrink-0" /></Button>
                                      </Tooltip.Trigger>
                                      <Tooltip.Content>Reject</Tooltip.Content>
                                    </Tooltip>
                                  ) : refusedAction(capReject, "Reject", <X size={14} className="shrink-0" />, "secondary")}
                                </>
                              ) : t.status === "scheduled" ? (
                                <>
                                  {capDispatch.allowed ? (
                                    <Tooltip>
                                      <Tooltip.Trigger>
                                        <Button variant="primary" isIconOnly aria-label="Dispatch now" loading={busyId === t.id + "schedule"} onClick={() => act(t.id, "schedule", { windowId: "immediate" })}><Send size={14} className="shrink-0" /></Button>
                                      </Tooltip.Trigger>
                                      <Tooltip.Content>Dispatch now</Tooltip.Content>
                                    </Tooltip>
                                  ) : refusedAction(capDispatch, "Dispatch now", <Send size={14} className="shrink-0" />, "primary")}
                                  {capCancel.allowed ? (
                                    <Tooltip>
                                      <Tooltip.Trigger>
                                        <Button variant="ghost" isIconOnly aria-label="Cancel task" loading={busyId === t.id + "cancel"} onClick={() => openCancel(t)}><Ban size={14} className="shrink-0" /></Button>
                                      </Tooltip.Trigger>
                                      <Tooltip.Content>Cancel — prevents dispatch (queued work will not start)</Tooltip.Content>
                                    </Tooltip>
                                  ) : refusedAction(capCancel, "Cancel task", <Ban size={14} className="shrink-0" />)}
                                </>
                              ) : t.status === "dispatched" || t.status === "executing" ? (
                                silentOver60 ? (
                                  <span className="flex items-center gap-1.5">
                                    <span className="mono text-2xs text-vermilion self-center">agent silent &gt;60s</span>
                                    {capDispatch.allowed ? (
                                      <Tooltip>
                                        <Tooltip.Trigger>
                                          <Button variant="secondary" isIconOnly aria-label="Retry dispatch" loading={busyId === t.id + "schedule"} onClick={() => act(t.id, "schedule", { windowId: "immediate" })}><Send size={14} className="shrink-0" /></Button>
                                        </Tooltip.Trigger>
                                        <Tooltip.Content>Re-dispatch immediately</Tooltip.Content>
                                      </Tooltip>
                                    ) : refusedAction(capDispatch, "Retry dispatch", <Send size={14} className="shrink-0" />, "secondary")}
                                    {capCancel.allowed ? (
                                      <Tooltip>
                                        <Tooltip.Trigger>
                                          <Button variant="ghost" isIconOnly aria-label="Cancel task" loading={busyId === t.id + "cancel"} onClick={() => openCancel(t)}><Ban size={14} className="shrink-0" /></Button>
                                        </Tooltip.Trigger>
                                        <Tooltip.Content>Cancel — stops (re)delivery; work already handed to an online agent may still run (result discarded)</Tooltip.Content>
                                      </Tooltip>
                                    ) : refusedAction(capCancel, "Cancel task", <Ban size={14} className="shrink-0" />)}
                                  </span>
                                ) : (
                                  <span className="flex items-center gap-1.5">
                                    <span className="mono text-2xs text-text-muted self-center">waiting for agent (≤60s)</span>
                                    {capCancel.allowed ? (
                                      <Tooltip>
                                        <Tooltip.Trigger>
                                          <Button variant="ghost" isIconOnly aria-label="Cancel task" loading={busyId === t.id + "cancel"} onClick={() => openCancel(t)}><Ban size={14} className="shrink-0" /></Button>
                                        </Tooltip.Trigger>
                                        <Tooltip.Content>Cancel — stops (re)delivery; work already handed to an online agent may still run (result discarded)</Tooltip.Content>
                                      </Tooltip>
                                    ) : refusedAction(capCancel, "Cancel task", <Ban size={14} className="shrink-0" />)}
                                  </span>
                                )
                              ) : t.status === "success" ? (
                                <>
                                  {!canVerifyTask(t) ? (
                                    <span className="mono text-2xs text-text-muted self-center">—</span>
                                  ) : capVerify.allowed ? (
                                    <Tooltip>
                                      <Tooltip.Trigger>
                                        <Button variant="primary" isIconOnly aria-label="Verify" loading={busyId === t.id + "verify"} onClick={() => act(t.id, "verify")}><BadgeCheck size={14} className="shrink-0" /></Button>
                                      </Tooltip.Trigger>
                                      <Tooltip.Content>Verify</Tooltip.Content>
                                    </Tooltip>
                                  ) : refusedAction(capVerify, "Verify", <BadgeCheck size={14} className="shrink-0" />, "primary")}
                                  {capRollback.allowed ? (
                                    <Tooltip>
                                      <Tooltip.Trigger>
                                        <Button variant="ghost" isIconOnly aria-label="Rollback" loading={busyId === t.id + "rollback"} onClick={() => openRollback(t)}><Undo2 size={14} className="shrink-0" /></Button>
                                      </Tooltip.Trigger>
                                      <Tooltip.Content>Rollback</Tooltip.Content>
                                    </Tooltip>
                                  ) : refusedAction(capRollback, "Rollback", <Undo2 size={14} className="shrink-0" />)}
                                </>
                              ) : t.status === "verified" ? (
                                capRollback.allowed ? (
                                  <Tooltip>
                                    <Tooltip.Trigger>
                                      <Button variant="ghost" isIconOnly aria-label="Rollback" loading={busyId === t.id + "rollback"} onClick={() => openRollback(t)}><Undo2 size={14} className="shrink-0" /></Button>
                                    </Tooltip.Trigger>
                                    <Tooltip.Content>Rollback</Tooltip.Content>
                                  </Tooltip>
                                ) : refusedAction(capRollback, "Rollback", <Undo2 size={14} className="shrink-0" />)
                              ) : t.status === "failed" ? (
                                <>
                                  {capRetry.allowed ? (
                                    <Tooltip>
                                      <Tooltip.Trigger>
                                        <Button variant="secondary" isIconOnly aria-label="Retry" loading={busyId === t.id + "retry"} onClick={() => act(t.id, "retry")}><RotateCcw size={14} className="shrink-0" /></Button>
                                      </Tooltip.Trigger>
                                      <Tooltip.Content>Retry as a fresh task (failed tasks stay terminal)</Tooltip.Content>
                                    </Tooltip>
                                  ) : refusedAction(capRetry, "Retry", <RotateCcw size={14} className="shrink-0" />, "secondary")}
                                  {isFallbackCandidate(t) ? (
                                    capFallback.allowed ? (
                                      <Tooltip>
                                        <Tooltip.Trigger>
                                          <Button variant="secondary" size="sm" aria-label="Resolve fallback" loading={fallbackBusyId === t.id} onPress={() => resolveFallback(t)}>Resolve fallback</Button>
                                        </Tooltip.Trigger>
                                        <Tooltip.Content>Resolve an offline package bundle for this locate/version failure (third-party bytes - needs tenant opt-in)</Tooltip.Content>
                                      </Tooltip>
                                    ) : refusedAction(capFallback, "Resolve fallback", "Resolve fallback", "secondary", false)
                                  ) : null}
                                  {capRollback.allowed ? (
                                    <Tooltip>
                                      <Tooltip.Trigger>
                                        <Button variant="ghost" isIconOnly aria-label="Rollback" loading={busyId === t.id + "rollback"} onClick={() => openRollback(t)}><Undo2 size={14} className="shrink-0" /></Button>
                                      </Tooltip.Trigger>
                                      <Tooltip.Content>Rollback</Tooltip.Content>
                                    </Tooltip>
                                  ) : refusedAction(capRollback, "Rollback", <Undo2 size={14} className="shrink-0" />)}
                                </>
                              ) : (
                                <span className="mono text-2xs text-text-muted">—</span>
                              )}
                            </div>
                          </Table.Cell>
                        </Table.Row>,
                      ];
                      // Track D - resolved fallback bundle (step 1 done): review
                      // origin/URL/SHA, then step 2 creates the offline install
                      // task through the normal approve flow. Independent of the
                      // result-detail expander (bundles exist before any result).
                      const bundle = fallbackBundles[t.id];
                      if (bundle) {
                        // S8: the server refuses unpinned offline versions, so
                        // the create button stays disabled without a pinned
                        // targetVersion (honest tooltip + hint, no doomed POST).
                        const pinnedVersion = typeof bundle.targetVersion === "string" ? bundle.targetVersion.trim() : "";
                        const versionPinned = Boolean(pinnedVersion) && pinnedVersion !== "latest";
                        rows.push(
                          <Table.Row key={`${t.id}-fallback`} id={`${t.id}-fallback`}>
                            <Table.Cell colSpan={8} className="bg-[var(--bg-app)]">
                              <div className="p-2">
                                <Alert status="warning">
                                  <Alert.Indicator />
                                  <Alert.Content>
                                    <Alert.Title className="text-xs font-semibold">Fallback bundle ready - review before installing</Alert.Title>
                                    <Alert.Description className="text-xs">
                                      <span className="block mono text-2xs">Origin: {String(bundle.origin || "unknown")}</span>
                                      <span className="block mono text-2xs break-all">URL: {String(bundle.url || "-")}</span>
                                      <span className="block mono text-2xs break-all">SHA256: {String(bundle.sha256 || "-")}</span>
                                      <span className="block mt-1">Package {String(bundle.pkg || target)} ({String(bundle.kind || "package")}) target {String(bundle.targetVersion || "latest")}{fallbackSignalOf(t) ? ` - failure signal: ${fallbackSignalOf(t)}` : ""}. Third-party bytes: dispatch needs tenant opt-in (allowThirdPartyFallback).</span>
                                      {!versionPinned ? (
                                        <span className="block mt-1 font-medium">Pinned version required - offline bundles need an exact upstream version, not &apos;latest&apos;. Resolve again from a task with a pinned targetVersion.</span>
                                      ) : null}
                                    </Alert.Description>
                                  </Alert.Content>
                                </Alert>
                                <div className="flex gap-2 mt-2 flex-wrap items-center">
                                  <Chip color="warning" variant="soft" size="sm" className="font-mono text-2xs">{String(bundle.kind || "offline package")}</Chip>
                                  {!versionPinned ? (
                                    <Chip color="danger" variant="soft" size="sm" className="font-mono text-2xs">needs pinned version</Chip>
                                  ) : null}
                                  <Tooltip>
                                    <Tooltip.Trigger><span className="inline-flex" tabIndex={0}><Button variant="primary" size="sm" loading={fallbackBusyId === t.id + "create"} disabled={!versionPinned} onPress={() => createOfflineTask(t)}>Create offline install task</Button></span></Tooltip.Trigger>
                                    <Tooltip.Content>{versionPinned ? "Create the offline install task (goes to pending approval)" : "Disabled - the bundle has no pinned version; offline bundles require an exact upstream version, not 'latest'"}</Tooltip.Content>
                                  </Tooltip>
                                  <Button variant="ghost" size="sm" onPress={() => dismissFallbackBundle(t.id)}>Dismiss</Button>
                                </div>
                              </div>
                            </Table.Cell>
                          </Table.Row>
                        );
                      }
                      if (open && hasResult && rj) {
                        rows.push((() => {
                          const ver = humanVerification(rj.verification, t.action);
                          const cmdOk = rj.exitCode === 0;
                          const summary = ver?.ok === false
                            ? "The command ran on the host, but verification found the vulnerability is still there — the finding stays open."
                            : ver?.ok === true
                              ? "Command ran and verification confirmed the fix."
                              : cmdOk
                                ? "Command ran successfully on the host."
                                : "The command failed on the host.";
                          return (
                            <Table.Row key={`${t.id}-detail`} id={`${t.id}-detail`}>
                              <Table.Cell colSpan={8} className="bg-[var(--bg-app)]">
                                <div className="text-xs space-y-2 p-2">
                                  {rj.rejected && (
                                    <div className="font-medium text-vermilion">
                                      Rejected by {rj.rejectedBy || "an operator"} on {rj.rejectedAt ? new Date(rj.rejectedAt).toLocaleString() : "unknown date"} — no command was sent to the host.
                                      {rj.rejectedReason ? ` Reason: ${rj.rejectedReason}` : ""}
                                    </div>
                                  )}
                                  <div className={`font-medium ${ver?.ok === false || !cmdOk ? "text-vermilion" : "text-teal-600 dark:text-teal-400"}`}>{summary}</div>
                                  {/* Failure diagnosis (server-computed WHY + WHAT TO DO):
                                      same contract as the finding drawer's
                                      linked-task rows. */}
                                  {(t as any).diagnosis && (
                                    <Alert status={(t as any).diagnosis.retryable ? "warning" : "danger"}>
                                      <Alert.Indicator />
                                      <Alert.Content>
                                        <Alert.Title className="text-xs font-semibold">Why it failed: {(t as any).diagnosis.cause}</Alert.Title>
                                        <Alert.Description className="text-xs">
                                          {(t as any).diagnosis.detail && <span className="block">{String((t as any).diagnosis.detail)}</span>}
                                          <span className="block mt-1"><span className="font-medium">What to do: </span>{String((t as any).diagnosis.action)}</span>
                                          {!(t as any).diagnosis.retryable && <span className="block mt-1">Retrying the same task will fail the same way — resolve the cause first.</span>}
                                        </Alert.Description>
                                      </Alert.Content>
                                    </Alert>
                                  )}
                                  <div className="mono text-2xs">
                                    <span className="text-text-muted">Agent report: </span>
                                    <span className={cmdOk ? "text-teal-600 dark:text-teal-400" : "text-vermilion"}>
                                      {cmdOk ? "command completed successfully" : `command failed (exit ${rj.exitCode})`}
                                    </span>
                                    {rj.receivedAt && <span className="text-text-muted"> • reported {new Date(rj.receivedAt).toLocaleString()}</span>}
                                  </div>
                                  {/* AG-024: redacted through the SHARED
                                      vocabulary, then bounded, then SAYING so.
                                      The old `String(rj.stdout).slice(0, 1500)`
                                      rendered a credential the agent's own list
                                      did not catch, and rendered a prefix as
                                      though it were the whole output. The
                                      derivation is lib/remediation-output and
                                      its test drives the real functions. */}
                                  {rj.stdout && (
                                    <div>
                                      <div className="mono text-2xs text-text-muted mb-1">Output from the agent on the host:</div>
                                      <ScrollShadow className="max-h-32 border border-[var(--border-default)] rounded p-2 bg-[var(--bg-surface)]">
                                        <pre className="whitespace-pre-wrap break-all text-2xs mono text-text-secondary">{safeOut.text}</pre>
                                      </ScrollShadow>
                                      <div className="mono text-2xs text-text-muted mt-1">{outputScopeNote(safeOut)}</div>
                                    </div>
                                  )}
                                  {ver && (
                                    <div className={`mono text-2xs ${ver.ok === true ? "text-teal-600 dark:text-teal-400" : ver.ok === false ? "text-vermilion" : "text-text-secondary"}`}>
                                      Verification: {ver.text}
                                    </div>
                                  )}
                                  <div className="mono text-2xs text-text-muted">
                                    {/* One derivation, and the absent case is a
                                        real "-" rather than the old "-" plus an
                                        ellipsis, which read as a truncated
                                        value rather than an absent one. */}
                                    Before/after state fingerprints (tamper-evident): {proofs.pre} → {proofs.post}
                                  </div>
                                  {/* N03: the P0 result proof. Without this line an
                                      auditor cannot tell a device-signed,
                                      proof-verified receipt from an operator
                                      post — both of which write into resultJson. */}
                                  <ResultProofSummary resultJson={rj} />
                                </div>
                              </Table.Cell>
                            </Table.Row>
                          );
                        })());
                      }
                      return rows;
                    })}
                  </Table.Body>
                </Table.Content>
              </Table.ResizableContainer>
              <Table.Footer className="border-t border-[var(--border-default)] p-3 rounded-b-3xl">
                <Pager
                  page={safePage}
                  totalPages={totalPages}
                  pageSize={pageSize}
                  pageSizes={[15, 25, 50, 100]}
                  total={serverTotal}
                  onPage={(p) => setPage(p)}
                  onPageSize={(s) => { setPageSize(s); setPage(1); }}
                />
              </Table.Footer>
            </Table>
            </div>
            </ScrollShadow>
            </>
          )}
        </Card>

        {/* Rollback reason modal (audited) */}
        <Modal.Backdrop isOpen={!!rollbackTarget} onOpenChange={(open) => { if (!open) setRollbackTarget(null); }}>
          <Modal.Container>
            <Modal.Dialog aria-label="Rollback reason" className="sm:max-w-md">
              <Modal.CloseTrigger />
              <Modal.Header>
                <Modal.Heading>Rollback {rollbackTarget?.action?.replace(/_/g, " ") || "task"}</Modal.Heading>
              </Modal.Header>
              <Modal.Body>
                <TextField value={rollbackReason} onChange={setRollbackReason}>
                  <Label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Reason (audited) *</Label>
                  <Input
                    placeholder="operator rollback"
                    className="mono text-xs"
                  />
                </TextField>
              </Modal.Body>
              <Modal.Footer>
                <Button variant="secondary" onClick={() => setRollbackTarget(null)}>Cancel</Button>
                <Button variant="primary" loading={busyId === rollbackTarget?.id + "rollback"} onClick={confirmRollback} disabled={!rollbackReason.trim()}><Check size={14} className="shrink-0" />Confirm</Button>
              </Modal.Footer>
            </Modal.Dialog>
          </Modal.Container>
        </Modal.Backdrop>

        {/* Reject reason modal (audited, terminal) */}
        <Modal.Backdrop isOpen={!!rejectTarget} onOpenChange={(open) => { if (!open) setRejectTarget(null); }}>
          <Modal.Container>
            <Modal.Dialog aria-label="Reject reason" className="sm:max-w-md">
              <Modal.CloseTrigger />
              <Modal.Header>
                <Modal.Heading>Reject {rejectTarget?.action?.replace(/_/g, " ") || "task"}</Modal.Heading>
              </Modal.Header>
              <Modal.Body>
                <TextField value={rejectReason} onChange={setRejectReason}>
                  <Label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Why are you rejecting this? (audited) *</Label>
                  <TextArea
                    rows={3}
                    placeholder="e.g. Superseded by change window CW-42, or wrong target host"
                    className="mono text-xs resize-none"
                  />
                  <div className={`text-2xs mono mt-1 ${rejectReason.trim().length >= MIN_JUSTIFICATION_CHARS ? "text-text-muted" : "text-vermilion"}`}>{rejectReason.trim().length}/{MIN_JUSTIFICATION_CHARS} characters minimum</div>
                </TextField>
              </Modal.Body>
              <Modal.Footer>
                <Button variant="secondary" onClick={() => setRejectTarget(null)}>Cancel</Button>
                <Button variant="primary" loading={busyId === rejectTarget?.id + "reject"} onClick={confirmReject} disabled={rejectReason.trim().length < MIN_JUSTIFICATION_CHARS}><X size={14} className="shrink-0" />Reject task</Button>
              </Modal.Footer>
            </Modal.Dialog>
          </Modal.Container>
        </Modal.Backdrop>

        {/* Cancel reason modal (audited, terminal). Honest limit stated
            up front: queued work never starts, but work already executing
            on the host runs out — there is no remote abort. */}
        <Modal.Backdrop isOpen={!!cancelTarget} onOpenChange={(open) => { if (!open) setCancelTarget(null); }}>
          <Modal.Container>
            <Modal.Dialog aria-label="Cancel reason" className="sm:max-w-md">
              <Modal.CloseTrigger />
              <Modal.Header>
                <Modal.Heading>Cancel {cancelTarget?.action?.replace(/_/g, " ") || "task"}</Modal.Heading>
              </Modal.Header>
              <Modal.Body>
                <TextField value={cancelReason} onChange={setCancelReason}>
                  <Label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Why are you stopping this? (audited) *</Label>
                  <TextArea
                    rows={3}
                    placeholder="e.g. Wrong maintenance window, superseded by CW-42"
                    className="mono text-xs resize-none"
                  />
                  <div className={`text-2xs mono mt-1 ${cancelReason.trim().length >= MIN_JUSTIFICATION_CHARS ? "text-text-muted" : "text-vermilion"}`}>{cancelReason.trim().length}/{MIN_JUSTIFICATION_CHARS} characters minimum</div>
                </TextField>
                <div className="text-2xs text-text-secondary mt-2">Queued work will not start. Work already executing on the host runs out — late results are kept for forensics but cannot flip this task. The finding goes back open.</div>
              </Modal.Body>
              <Modal.Footer>
                <Button variant="secondary" onClick={() => setCancelTarget(null)}>Keep task</Button>
                <Button variant="primary" loading={busyId === cancelTarget?.id + "cancel"} onClick={confirmCancel} disabled={cancelReason.trim().length < MIN_JUSTIFICATION_CHARS}><Ban size={14} className="shrink-0" />Cancel task</Button>
              </Modal.Footer>
            </Modal.Dialog>
          </Modal.Container>
        </Modal.Backdrop>

        {/* Bulk reject: one reason for the whole selection (audited per task) */}        <Modal.Backdrop isOpen={bulkRejectOpen} onOpenChange={setBulkRejectOpen}>
          <Modal.Container>
            <Modal.Dialog aria-label="Bulk reject reason" className="sm:max-w-md">
              <Modal.CloseTrigger />
              <Modal.Header>
                <Modal.Heading>Reject {selected.size} task{selected.size === 1 ? "" : "s"}</Modal.Heading>
              </Modal.Header>
              <Modal.Body>
                <TextField value={rejectReason} onChange={setRejectReason}>
                  <Label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Why are you rejecting these? (audited per task) *</Label>
                  <TextArea
                    rows={3}
                    placeholder="e.g. Superseded by change window CW-42"
                    className="mono text-xs resize-none"
                  />
                  <div className={`text-2xs mono mt-1 ${rejectReason.trim().length >= MIN_JUSTIFICATION_CHARS ? "text-text-muted" : "text-vermilion"}`}>{rejectReason.trim().length}/{MIN_JUSTIFICATION_CHARS} characters minimum</div>
                </TextField>
              </Modal.Body>
              <Modal.Footer>
                <Button variant="secondary" onClick={() => setBulkRejectOpen(false)}>Cancel</Button>
                <Button variant="primary" loading={bulkBusy} onClick={confirmBulkReject} disabled={rejectReason.trim().length < MIN_JUSTIFICATION_CHARS}><X size={14} className="shrink-0" />Reject {selected.size}</Button>
              </Modal.Footer>
            </Modal.Dialog>
          </Modal.Container>
        </Modal.Backdrop>

        {/* Bulk delete: terminal + pending tasks only; live ones are refused per item */}
        <AlertDialog.Backdrop isOpen={bulkDeleteOpen} onOpenChange={setBulkDeleteOpen} isDismissable={false}>
          <AlertDialog.Container>
            <AlertDialog.Dialog aria-label="Bulk delete confirm" className="sm:max-w-md">
              <AlertDialog.Header className="items-center text-center">
                <AlertDialog.Icon status="danger" />
                <AlertDialog.Heading>Delete {selected.size} task{selected.size === 1 ? "" : "s"}?</AlertDialog.Heading>
              </AlertDialog.Header>
              <AlertDialog.Body>
                <div className="text-xs text-text-secondary">
                  Deleted tasks are removed from the queue (each deletion is audited). Live tasks — scheduled, dispatched, executing, or succeeded-awaiting-verify — are <span className="font-medium text-text-primary">refused individually</span>, never force-deleted.
                </div>
              </AlertDialog.Body>
              <AlertDialog.Footer>
                <Button variant="secondary" onPress={() => setBulkDeleteOpen(false)}>Cancel</Button>
                <Button variant="danger" loading={bulkBusy} onPress={() => { setBulkDeleteOpen(false); bulkAct("delete"); }}><Trash2 size={14} className="shrink-0" />Delete</Button>
              </AlertDialog.Footer>
            </AlertDialog.Dialog>
          </AlertDialog.Container>
        </AlertDialog.Backdrop>

        <div className="flex items-center justify-between text-2xs text-text-muted mono pt-1">
          <span>Flow: approve → dispatch → agent executes signed command → result → verify → (rollback if needed). Cancel stops queued work (running work finishes — no remote abort).</span>
          <span>{paged.length} of {filtered.length} shown (page {safePage}/{totalPages}) • auto-refresh 10s</span>
        </div>
      </Content>
      {/* Queue action feedback (Approve/Dispatch/Verify/Rollback) goes through
          the shared PopupToast, which this page already imported and already
          used for auto-remediation. The bespoke div this replaces had no
          role="status" and no aria-live, so a screen-reader user got no
          announcement at all of whether the action they pressed succeeded -
          and its danger/success colour came from a `/fail|error/i` regex
          over the message, which the shared helper keeps only as a fallback
          and which is not, on its own, a live region. */}
      <PopupToast message={msg} onClose={() => setMsg("")} />
    </Shell>
  );
}
