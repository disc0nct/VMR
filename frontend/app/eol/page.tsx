"use client";
import { useCallback, useEffect, useMemo, useState, Suspense } from "react";
import Link from "next/link";
import { Download, FilePlus2 } from "lucide-react";
import { Chip, ListBox, Select, Skeleton, Table, Tooltip } from "@heroui/react";
import type { SortDescriptor } from "@heroui/react";
import { Shell, PageHeader, Content } from "../../components/shell";
import { Button, Card, EmptyState, ErrorState, Meter, Stat, RefreshButton } from "../../components/ui";
import { useAuth } from "../../components/auth";
import { useRole, capabilityFor } from "../../components/rbac";
import { timeAgo, prettyOs } from "../../components/format";
import { countOrDash, pctOrDash, readLifecycleSummary } from "../../lib/lifecycle-summary";
import { unavailableAction } from "../../lib/unavailable-action";
import {
  EolExceptionModal,
  EOL_STATES,
  EOL_STATE_META,
  EOL_DATE_STATES,
  exceptionStateLabel,
  eolDateFromDaysSince,
} from "../../components/eol-exception-modal";
import {
  QueryParamsReader,
  createGenerationGuard,
  parseQueryState,
  queryEnum,
} from "../../lib/filter-query";
import { describeApiFailure, fetchApi, isApiContractError, requireArrayBody, requireArrayField } from "../../components/api";
import { inDefaultEolScope } from "../../lib/lifecycle-summary";


// Default inventory scope: hosts at, near, or past the end of their vendor's
// support window, INCLUDING `extended_support` (past standard support, inside
// an extended window). The predicate lives in lib/lifecycle-summary.ts so the
// scope is one derivation with a behavioural test; ?state= can still narrow to
// any of the 6 lifecycle states (deep links like /eol?state=eol).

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

// Module-level (stable identity) in lib/filter-query.ts: applies ?state= on
// mount AND on same-route query changes, and the parse REPLACES the filter set
// so a bare /eol cannot inherit the previous route's state filter.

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

/* ------------------------------------------------------------------ *
 * GET /lifecycle/feed — the feed's OWN health verdict
 *
 * The backend derives feed health in ONE place
 * (worker/lifecycle-feed.ts -> getFeedStatus, from deriveFeedStatus in
 * worker/lifecycle-feed-status.ts) and persists `status` beside the
 * per-product outcome map. This page renders that verdict; it never
 * re-derives health from the date.
 *
 * Why it must: the freshness stamp (`updatedAt`) advances on ANY pass that
 * landed a row, including a `degraded` one. The old markup keyed its only
 * warning on `updatedAt`, so a feed failing on every cycle rendered "Lifecycle
 * data as of today" in neutral grey and SUPPRESSED the 14-day stale warning —
 * the failure disabled the exact signal that exists to catch it (audit
 * WK-020). `updatedAt` is therefore only ever a freshness claim when the
 * server said the pass was clean.
 *
 * Read-side guards mirror parseProductStates on the backend: a blank,
 * non-object or array payload yields no lines at all (the pre-P2 "a failed
 * fetch renders nothing" behaviour), never a fabricated verdict.
 * ------------------------------------------------------------------ */
const FEED_STALE_AFTER_MS = 14 * 86400000;
/** Names shown before "+N more" — the backend's own detail marker. */
const FEED_NAMES_SHOWN = 4;

interface FeedProductState {
  ok?: boolean;
  rows?: number;
  writeFailures?: number;
  error?: string | null;
  at?: string | null;
  lastSuccessAt?: string | null;
  runId?: string;
}
interface FeedPayload {
  updatedAt?: string | null;
  /** "ok" | "degraded" | "error" — the worker's aggregate, or null if it never recorded one. */
  status?: string | null;
  detail?: string | null;
  rows?: number;
  products?: Record<string, FeedProductState> | null;
  staleProducts?: string[] | null;
  runId?: string | null;
}
type FeedLine = { tone: "muted" | "warn" | "alert"; text: string };

/** A date rendered for humans, or null when the payload has no usable one. */
function dayOf(v: unknown): string | null {
  if (typeof v !== "string" || !v) return null;
  const t = new Date(v).getTime();
  return Number.isNaN(t) ? null : new Date(t).toLocaleDateString();
}

/** De-duplicated, sorted, length-capped product list ("a, b, +3 more"). */
function feedNames(names: readonly string[]): string {
  const sorted = [...new Set(names)].sort();
  const kept = sorted.slice(0, FEED_NAMES_SHOWN);
  const rest = sorted.length - kept.length;
  return rest > 0 ? `${kept.join(", ")}, +${rest} more` : kept.join(", ");
}

function readFeedHealth(value: unknown, now: number): FeedLine[] {
  if (!value || typeof value !== "object" || Array.isArray(value)) return [];
  const f = value as FeedPayload;
  const rows = typeof f.rows === "number" && Number.isFinite(f.rows) ? f.rows : 0;
  const synced = dayOf(f.updatedAt);
  const run = typeof f.runId === "string" && f.runId ? ` (run ${f.runId})` : "";
  const detail = typeof f.detail === "string" && f.detail.trim() ? ` ${f.detail.trim()}` : "";

  const entries = (f.products && typeof f.products === "object" && !Array.isArray(f.products)
    ? Object.entries(f.products)
    : []
  ).filter(([, p]) => !!p && typeof p === "object") as Array<[string, FeedProductState]>;
  const failed = entries.filter(([, p]) => p.ok !== true).map(([name]) => name);
  const writeFailures = entries.reduce((n, [, p]) => n + (typeof p.writeFailures === "number" ? p.writeFailures : 0), 0);
  const cause = entries.find(([, p]) => typeof p.error === "string" && p.error)?.[1].error;
  const stale = Array.isArray(f.staleProducts) ? f.staleProducts.filter((n) => typeof n === "string" && !!n) : [];
  const affected = new Set([...failed, ...stale]);
  const affectedList = feedNames([...affected]);
  // The oldest clean sync among the affected families — the number an
  // operator actually needs: how far behind those dates are.
  const lastClean = entries
    .filter(([name, p]) => affected.has(name) && typeof p.lastSuccessAt === "string" && p.lastSuccessAt)
    .map(([, p]) => new Date(p.lastSuccessAt as string).getTime())
    .filter((t) => !Number.isNaN(t))
    .sort((a, b) => a - b)[0];
  const lastCleanDay = Number.isFinite(lastClean) ? new Date(lastClean).toLocaleDateString() : null;
  const affectedNote = [
    writeFailures > 0 ? `${writeFailures} cycle write${writeFailures === 1 ? "" : "s"} failed` : null,
    // "oldest", not "last": with several affected families the worst one is
    // the number that decides whether the dates can be trusted, and a bare
    // "last clean sync" would misreport the families behind it.
    lastCleanDay ? `oldest clean sync ${lastCleanDay}` : null,
  ].filter(Boolean).join(" · ");

  if (f.status === "error") {
    // A failed pass syncs nothing, so `updatedAt` is the last real sync and
    // the row count is a CATALOG size — never "0 releases" as a claim.
    return [
      {
        tone: "alert",
        text: `Lifecycle feed failed — the last run synced no product${run}, so no release date on this page is confirmed.${detail}`,
      },
      {
        tone: "alert",
        text: `The ${rows} release rows in the catalog are from the last clean sync (${synced ?? "never"}) and are not verified against the vendor feed.`,
      },
    ];
  }

  if (f.status === "degraded") {
    const why = detail || (typeof cause === "string" ? ` First failure: ${cause}` : "");
    const runNote = typeof f.runId === "string" && f.runId ? ` · run ${f.runId}` : "";
    const lines: FeedLine[] = [{
      tone: "warn",
      // Lead with the operator consequence; the run id and per-product detail
      // follow, instead of a developer-shaped "degraded (run lf_…)" sentence
      // opening the page every day until upstream recovers.
      text: `Lifecycle feed degraded — some dates on this page are not current.${why}`,
    }];
    if (affected.size > 0) {
      lines.push({
        tone: "warn",
        text: `Dates not current for: ${affectedList}${affectedNote ? ` (${affectedNote})` : ""}.${runNote}`,
      });
    }
    return lines;
  }

  if (f.status !== "ok") {
    // No verdict at all (pre-status install, truncated setting, garbage):
    // an unknown is not a healthy feed, so no freshness claim is made.
    const lines: FeedLine[] = [
      {
        tone: "warn",
        text: "Lifecycle feed health unknown — the last sync recorded no status, so this page cannot tell which product families are current.",
      },
      {
        tone: "warn",
        text: `Last rows written ${synced ?? "never"} · ${rows} releases — unverified until a clean run reports ok.`,
      },
    ];
    if (synced === null || now - new Date(f.updatedAt as string).getTime() > FEED_STALE_AFTER_MS) {
      lines.push({ tone: "warn", text: `Lifecycle dates may be stale — last successful sync ${synced ?? "never"}` });
    }
    return lines;
  }

  // ok: the one case where `updatedAt` really is a freshness claim.
  const lines: FeedLine[] = [
    { tone: "muted", text: `Lifecycle data as of ${synced ?? "never synced"} · ${rows} releases` },
  ];
  if (synced === null || now - new Date(f.updatedAt as string).getTime() > FEED_STALE_AFTER_MS) {
    lines.push({ tone: "warn", text: `Lifecycle dates may be stale — last successful sync ${synced ?? "never"}` });
  }
  // Still correct on a clean run: a family can be failing on every OTHER
  // pass (a scoped refresh) and this run's `ok` says nothing about it.
  if (stale.length > 0) {
    lines.push({
      tone: "warn",
      text: `No clean sync in the last 14 days for: ${feedNames(stale)}${lastCleanDay ? ` (oldest clean sync ${lastCleanDay})` : ""} — those dates are not current.`,
    });
  }
  return lines;
}

export default function EolPage() {
  const auth = useAuth();
  const { can, role } = useRole();
  /* DERIVED, never restated. `lifecycle_exception` is PERM_MAP's MIRROR of the
     two `POST /lifecycle/exceptions` routes, which carry lifecycle's OWN
     WRITE_ROLES (:287 — SuperAdmin/TenantAdmin/Operator, no Analyst) rather
     than main.ts's four-role array. The minimum is not written down here on
     purpose: the row in rbac.tsx is the copy, and a corrected comment is still
     a second copy that can drift.

     What this line USED to say was `// Operator+ — matches backend WRITE_ROLES
     for exceptions`, above `can("approve")` — and the comment was RIGHT while
     the code was wrong, because `approve` is the remediation queue's Analyst+
     row. An Analyst was therefore offered a live "Approve" on a pending
     accepted-risk exception, and a live "Request an exception", and earned a
     403 from each. `nav-backend-contract.test.ts` set-compares the row against
     both route registrations so the mirror cannot go stale quietly. */
  const canApprove = can("lifecycle_exception");
  /* FE-010: a refusal that names only a ROLE. This page had two — the
     exception Approve button and the request-an-exception row control — and an
     operator who could press neither learned the same two words twice and
     nothing about what either would have done to the fleet. */
  const refused = (does: string) => capabilityFor(role, "lifecycle_exception", does);

  const [summary, setSummary] = useState<any>(null);
  const [devices, setDevices] = useState<any[]>([]);
  const [exceptions, setExceptions] = useState<any[]>([]);
  const [feed, setFeed] = useState<unknown>(null);
  const [horizons, setHorizons] = useState<{ d90: any[]; d180: any[]; d365: any[] }>({ d90: [], d180: [], d365: [] });
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState("");
  // Which reads back a CLAIM on screen failed. "No end-of-life hosts" and
  // "No releases reach end of life in this window" are statements about the
  // fleet, and a read that never landed is not a statement about the fleet —
  // so those two regions print NO empty copy rather than a false one. Kept
  // separate from `loadError` (a page-level banner): a failed summary or a
  // failed feed must not hide a roster that did load.
  const [rosterUnreadable, setRosterUnreadable] = useState(false);
  const [horizonsUnreadable, setHorizonsUnreadable] = useState(false);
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
    setStateFilter(parseQueryState(p, { state: queryEnum(EOL_STATES, "") }).state);
  }, []);

  // Lazy useState, not useRef: the guard is created once per page instance and
  // must keep a stable identity across renders (it is in loadAll's deps).
  const [guard] = useState(createGenerationGuard);

  const loadAll = useCallback((manual = false) => {
    if (auth.loaded && !auth.user) return;
    // Seven independent reads land in one set of states: a slow earlier load
    // must not repaint the page with the snapshot it started from.
    const gen = guard.claim();
    setLoadError("");
    setRosterUnreadable(false);
    setHorizonsUnreadable(false);
    if (manual) setRefreshing(true);
    let done = 0;
    const finish = () => { done++; if (done >= 7 && guard.alive(gen)) { setLoading(false); setRefreshing(false); } };
    const markFail = () => { if (guard.alive(gen)) setLoadError("Failed to load lifecycle data. Check the API and retry."); };
    const markRosterUnreadable = () => { if (guard.alive(gen)) setRosterUnreadable(true); };
    const markHorizonsUnreadable = () => { if (guard.alive(gen)) setHorizonsUnreadable(true); };
    // Exceptions 403 for Auditor/Viewer (backend: Analyst+ read) — auxiliary
    // data, so its failure clears the strip silently instead of failing the page.
    // An absent/blank summary is NOT a clean fleet: refuse it loudly instead
    // of letting `?? 0` render "0% EOL" with no error (lib/lifecycle-summary).
    // Same rule for the two lists that ARE claims: `d.devices || []` rendered
    // "No end-of-life hosts" and `Array.isArray(d) ? d : []` rendered "No
    // releases reach end of life in this window" for a body the transport
    // never really delivered. GET /devices always sends `devices`, and
    // GET /lifecycle/horizons always answers a bare list, so a missing key is
    // drift — an error state, never a healthy empty table.
    // Every write stays behind the generation guard so a slow earlier response
    // cannot overwrite a newer one.
    fetchApi("/lifecycle/summary")
      .then((d) => {
        if (!guard.alive(gen)) return;
        const read = readLifecycleSummary(d);
        if (read.ok) setSummary(read.summary);
        else { setSummary(null); markFail(); }
      })
      .catch(markFail)
      .finally(finish);
    fetchApi("/devices")
      .then(d => { if (guard.alive(gen)) setDevices(requireArrayField(d, "devices", "/devices")); })
      .catch(() => { markRosterUnreadable(); markFail(); })
      .finally(finish);
    const readHorizon = (key: "d90" | "d180" | "d365", path: string) =>
      fetchApi(path)
        .then(d => { if (guard.alive(gen)) setHorizons(s => ({ ...s, [key]: requireArrayBody(d, path) })); })
        .catch(() => { markHorizonsUnreadable(); markFail(); })
        .finally(finish);
    readHorizon("d90", "/lifecycle/horizons?within=90");
    readHorizon("d180", "/lifecycle/horizons?within=180");
    readHorizon("d365", "/lifecycle/horizons?within=365");
    fetchApi("/lifecycle/exceptions").then(d => { if (guard.alive(gen)) setExceptions(requireArrayField(d, "exceptions", "/lifecycle/exceptions")); }).catch((e) => {
      // A 403 here is a ROLE answer (Auditor/Viewer) and stays silent, as
      // designed. A malformed body is a failed READ and must not clear the
      // strip into a claim that no exception covers anything.
      if (isApiContractError(e)) markFail();
      else if (guard.alive(gen)) setExceptions([]);
    }).finally(finish);
    // Feed health is auxiliary: a 503 (DB down) clears the strip silently —
    // an unanswered feed is not a verdict, so the page says nothing about it
    // rather than claiming a healthy catalog. A malformed body lands here too,
    // and `readFeedHealth` below still renders NO lines for it: an unreadable
    // feed is not a degraded one, and inventing a verdict for it would
    // overwrite the ok/degraded/error distinction this strip exists for.
    fetchApi<FeedPayload>("/lifecycle/feed").then(d => { if (guard.alive(gen)) setFeed(d); }).catch(() => { if (guard.alive(gen)) setFeed(null); }).finally(finish);
  }, [auth.loaded, auth.user, guard]);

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
  // No `|| []` here: all three bands are always arrays - the state is
  // initialised to `[]` and every writer goes through `requireArrayBody`, which
  // REJECTS a non-list body (an unreadable window is an error state, marked by
  // `horizonsUnreadable`, never a silently empty one). A defensive `|| []` over
  // a value that cannot be nullish is exactly the `d.report || []` shape: it
  // reads as if the read could fail quietly, and it cannot.
  const eolDateByDevice = useMemo(() => {
    const m: Record<string, string> = {};
    for (const band of [horizons.d90, horizons.d180, horizons.d365]) {
      for (const r of band) m[r.deviceId] = r.eolDate;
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
      : devices.filter((d: any) => inDefaultEolScope(d.lifecycle?.state));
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
    try {
      const j = await fetchApi(`/lifecycle/exceptions/${exc.id}/approve`, {
        method: "POST",
        json: {},
      });
      const host = hostById[exc.deviceId] || exc.deviceId;
      showToast(j.exception?.active
        ? `Exception for ${host} approved — it is now active and covers the device.`
        : `Exception for ${host} approved — recorded, still waiting on quorum.`);
      loadAll();
    } catch (e: any) {
      const msg = String(e?.message || "");
      if (e?.status === 403 && msg.includes("quorum")) {
        showToast("A second approver must confirm this exception — the person who recorded it cannot approve it alone.");
      } else if (e?.status === 409) {
        showToast("Failed: this exception has expired — request a new one for the device.");
      } else if (e?.status) {
        showToast(`Failed: ${msg.slice(0, 120)}`);
      } else {
        showToast(`Failed: ${String(e?.message || e).slice(0, 120)}`);
      }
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

  /* ------------------------------------------------------------------ *
   * The audit artifact: what the table shows is exactly what gets exported.
   *
   * The KEV column comes from a SERVER-SIDE AGGREGATE
   * (GET /findings/vulns/kev-by-device), not from a page of findings. It used
   * to be tallied from `GET /findings`, which is paginated at 500 rows: a host
   * carrying 601 known-exploited findings was exported as carrying the handful
   * in the page, with nothing marking the file short. `j.findings || []` was
   * the second half — a body with no `findings` key counted as a clean fleet.
   *
   * Three states, and the difference between the last two is the whole point:
   *
   *   exact        a count. A host ABSENT from an exact aggregate is a real 0
   *                (the aggregate is complete; it says this host has none).
   *   truncated    the server marked its own list as not the whole picture
   *                (`exact: false` + a `truncation` reason). Never exported as
   *                a count, because a capped list may be missing hosts
   *                entirely and would under-report them as 0.
   *   unavailable  the read failed, or the body was not the contract. Never a
   *                number, and never blank: an operator who cannot tell an
   *                empty cell from a missing one has been handed a guess.
   * ------------------------------------------------------------------ */
  type KevColumn =
    | { kind: "exact"; byDevice: Record<string, number> }
    | { kind: "truncated"; reason: string }
    | { kind: "unavailable"; reason: string };

  const KEV_UNAVAILABLE_CELL = "unavailable";
  const KEV_TRUNCATED_CELL = "partial";

  async function readKevColumn(): Promise<KevColumn> {
    const path = "/findings/vulns/kev-by-device";
    let body: any;
    try {
      body = await fetchApi(path);
    } catch (e: any) {
      return { kind: "unavailable", reason: describeApiFailure(e, "The per-host KEV aggregate could not be read.") };
    }
    // The console's established contract read: a MISSING `devices` key is a
    // failure, an explicit `[]` is a real answer. `requireArrayField` is what
    // turns `{}` from a broken transport into an error state instead of a
    // healthy empty list.
    let rows: any[];
    try {
      rows = requireArrayField(body, "devices", path);
    } catch (e: any) {
      return { kind: "unavailable", reason: describeApiFailure(e) };
    }
    if (body?.exact !== true) {
      const reason = typeof body?.truncation?.reason === "string" ? body.truncation.reason : "the server did not state that this list is complete";
      return { kind: "truncated", reason };
    }
    const byDevice: Record<string, number> = {};
    for (const r of rows) {
      const id = typeof r?.deviceId === "string" ? r.deviceId : "";
      const n = Number(r?.kevCount);
      if (!id || !Number.isFinite(n)) {
        return { kind: "unavailable", reason: "the aggregate carried a row with no device id or no count" };
      }
      byDevice[id] = n;
    }
    return { kind: "exact", byDevice };
  }

  async function exportCsv() {
    const esc = (v: any) => { const s = v == null ? "" : String(v); return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s; };
    const header = "host,os,osBuild,state,eolDate,daysPastEol,kevCount,exceptionState,exceptionExpiry,owner";
    const kev = await readKevColumn();
    const kevCell = (deviceId: string): string | number => {
      if (kev.kind === "unavailable") return KEV_UNAVAILABLE_CELL;
      if (kev.kind === "truncated") return KEV_TRUNCATED_CELL;
      // Absent from an EXACT aggregate = a real zero, which is a different
      // statement from the two above and the only one that may be a number.
      return kev.byDevice[deviceId] ?? 0;
    };
    const lines = sortedRows.map((d: any) => {
      const exc = activeExcByDevice[d.id];
      return [
        d.hostname, d.os, d.lifecycle?.osBuild ?? "", d.lifecycle?.state ?? "unknown",
        eolDateCell(d) ?? "", d.lifecycle?.daysSinceEol ?? "",
        kevCell(d.id),
        exc ? exc.state : "", exc ? exc.expiresAt : "", exc?.owner ?? "",
      ].map(esc).join(",");
    });
    const blob = new Blob([[header, ...lines].join("\n")], { type: "text/csv" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    // The export is ALL-TIME: it is every row in the table, and a KEV count is
    // a stock (docs/decisions/2026-09-25-report-period-contract.md), so it
    // describes the fleet now and is never scoped to a window. The `all` in the
    // name says so, matching the convention `GET /reports/export/csv` uses —
    // and this page has no period control, so there is no period to put here.
    a.download = `eol-inventory-all-${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    URL.revokeObjectURL(url);
    // The file says so in its own cells, and the operator is told here too:
    // a downloaded file is the one artifact that leaves the console, and a
    // column of words is not a warning anyone asked for.
    if (kev.kind === "truncated") {
      showToast(`Export written with kevCount "${KEV_TRUNCATED_CELL}" for every row — ${kev.reason}. Those cells are not exact counts.`);
    } else if (kev.kind === "unavailable") {
      showToast(`Export written with kevCount "${KEV_UNAVAILABLE_CELL}" for every row — ${kev.reason}. Those cells are unknown, not zero.`);
    }
  }

  const byState = summary?.byState || {};
  // null = the API never answered. "0%" is a claim about the fleet; "—" is not.
  const fleetPctEol = summary ? Number(summary.fleetPctEol ?? 0) : null;
  const coverage = summary ? Number(summary.exceptionCoverage ?? 0) : null;

  // Horizon bands from the three parallel window calls, de-duplicated across
  // bands so a host appears once (windows are cumulative server-side).
  const bands = [
    { title: "Next 90 days", rows: horizons.d90, tone: "danger" as const },
    { title: "91–180 days", rows: horizons.d180.filter((r: any) => r.daysLeft > 90), tone: "warning" as const },
    { title: "181–365 days", rows: horizons.d365.filter((r: any) => r.daysLeft > 180), tone: "neutral" as const },
  ];

  // The feed's own verdict, rendered as the server reported it. Null-safe: a
  // 503 / non-JSON body / null payload produces no lines at all.
  const feedLines = readFeedHealth(feed, Date.now());

  return (
    <Shell active="/eol">
      <PageHeader
        title="Lifecycle"
        subtitle="OS end-of-life posture — which hosts are past vendor support, what expires next, and which exceptions cover the gap"
      />
      <Content>
        {/* Feed health: the SERVER's status, not a re-derivation from the date.
            A degraded pass still advances `updatedAt`, so the date-only warning
            this replaces printed "as of today" in neutral grey AND suppressed
            the 14-day notice for a feed failing on every cycle (audit WK-020).
            muted = the neutral freshness line (only ever for status "ok"),
            warn = role="status", alert = role="alert". */}
        {feedLines.map((line) => (
          <div
            key={line.text}
            className={line.tone === "muted"
              ? "mono text-xs text-text-muted"
              : line.tone === "alert"
                ? "mono text-xs font-medium text-danger"
                : "mono text-xs text-amber-600 dark:text-amber-400"}
            role={line.tone === "muted" ? undefined : line.tone === "alert" ? "alert" : "status"}
          >
            {line.text}
          </div>
        ))}
        <Suspense fallback={null}>
          <QueryParamsReader onParams={applyParams} />
        </Suspense>

        {loadError && !loading && <ErrorState message={loadError} onRetry={() => { setLoading(true); loadAll(); }} />}

        {/* Summary stat row */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
          {loading ? (<><Skeleton className="h-[76px]" /><Skeleton className="h-[76px]" /><Skeleton className="h-[76px]" /><Skeleton className="h-[76px]" /></>) : (
            <>
              <Stat label="Fleet % EOL" value={pctOrDash(fleetPctEol)} accent={fleetPctEol !== null && fleetPctEol > 0 ? "danger" : "default"}
                sub={summary ? `${byState.eol ?? 0} of ${devices.length} hosts past end of life` : "lifecycle summary unavailable — not a zero"}
                meter={fleetPctEol === null ? undefined : <Meter pct={fleetPctEol} color="#ef4444" label={`${fleetPctEol}% of the fleet is past end of life`} />} />
              <Stat label="Mean days past EOL" value={countOrDash(summary?.meanDaysPastEol)} accent={(summary?.meanDaysPastEol ?? 0) > 0 ? "warning" : "default"}
                sub="average time beyond vendor support for EOL hosts" />
              {/* The caption used to read
                  `(summary?.kevOnEol ?? 0) > 0 ? … : "no known-exploited
                  findings on EOL hosts"`, so an ABSENT summary rendered a
                  clean all-clear in teal on the one tile whose number says a
                  host is being actively exploited — a false zero in a
                  "danger" font's absence. The value was already honest
                  (`countOrDash` prints "—"); the caption was not. It now uses
                  the same wording as the Fleet % EOL tile beside it, and a
                  readable zero still reads as a real zero — an unreadable
                  summary is a different state and must not borrow the
                  healthy one. */}
              <Stat label="KEV on EOL" value={countOrDash(summary?.kevOnEol)}
                accent={!summary ? "default" : (summary?.kevOnEol ?? 0) > 0 ? "danger" : "accent"}
                sub={!summary ? "lifecycle summary unavailable — not a zero"
                  : (summary?.kevOnEol ?? 0) > 0 ? "open known-exploited findings on EOL hosts"
                    : "no known-exploited findings on EOL hosts"} />
              <Stat label="Exception coverage" value={pctOrDash(coverage === null ? null : Math.round(coverage * 100))} accent="accent"
                sub="EOL hosts with an active, unexpired exception"
                meter={coverage === null ? undefined : <Meter pct={coverage * 100} color="#14b8a6" label={`${Math.round(coverage * 100)}% of EOL hosts covered by an active exception`} />} />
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
                    unavailableAction({ label: "Approve exception for", subject: hostById[e.deviceId] || e.deviceId, reason: refused(`records the exception against ${hostById[e.deviceId] || e.deviceId} and stops the fleet report counting it as an unapproved end-of-life host`), variant: "ghost" })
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
            {/* FE-010, the shape a props scan cannot catch. This Button is the
                Tooltip's own trigger, which is the correct composition for an
                ENABLED control — but HeroUI opens the tooltip from the
                trigger's pointer/focus events, and a DISABLED <button>
                fires neither. So the explanation existed in the tree and was
                unreachable at exactly the moment it was needed: a read-only
                operator on a filtered-to-empty EOL view was told nothing about
                why the export was greyed out. While it is disabled it now
                gets a real disabled control plus ONE named sibling target,
                which is what `unavailableAction` draws. */}
            {loading || rows.length === 0 ? (
              unavailableAction({
                label: "Export CSV",
                reason: loading
                  ? "Export CSV: still reading the lifecycle inventory, so there is nothing to download yet"
                  : "Export CSV: the current view has no end-of-life rows, so the file would be empty — clear the filters to export the fleet",
                icon: <Download size={14} className="shrink-0" />,
              })
            ) : (
              <Tooltip>
                <Button variant="secondary" size="sm" onClick={exportCsv}><Download size={14} className="shrink-0" />Export CSV</Button>
                <Tooltip.Content>Download the inventory table as CSV</Tooltip.Content>
              </Tooltip>
            )}
            <RefreshButton loading={refreshing} onClick={() => loadAll(true)} />
            </>
          }
        >
          {loading ? (
            <div className="p-4 space-y-2">{[...Array(4)].map((_, i) => <Skeleton key={i} className="h-4 w-full" />)}</div>
          ) : rows.length === 0 ? (
            // Roster unreadable: render nothing here rather than "No
            // end-of-life hosts", which is a claim about the fleet. The
            // page-level ErrorState above it already says the read failed.
            rosterUnreadable ? null : (
            <EmptyState
              icon="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z"
              title={stateFilter ? `No hosts in "${EOL_STATE_META[stateFilter]?.label || stateFilter}"` : "No end-of-life hosts"}
              description={stateFilter
                ? "No host currently reports this lifecycle state — clear the filter to see hosts at or near end of life."
                : "No host is approaching, at, or past the end of its vendor support window. Hosts still inside their support window are not listed here — the horizon bands below show what expires next."}
            />
            )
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
                    {/* FE-007: this column was headed "Actions" and held ONE
                        action — the findings link — so the header announced a
                        category the cell never delivered, and the real action
                        in the table (requesting an exception) had no header of
                        its own because it sat inside the Exception cell. A
                        column header is the only thing that tells a screen
                        reader which column a control belongs to, so it now
                        names exactly what the cell holds. */}
                    <Table.Column id="findings">Findings</Table.Column>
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
                            {/* FE-010: the real Link goes STRAIGHT under
                                <Tooltip> (HeroUI's documented contract for an
                                interactive trigger) instead of being nested in a
                                role="button" Tooltip.Trigger, which put a second
                                focusable button around every row's link. */}
                            <Tooltip>
                              <Link
                                href={`/findings?deviceId=${d.id}&kev=true`}
                                className="text-xs text-accent hover:underline whitespace-nowrap"
                                aria-label={`View known-exploited findings for ${d.hostname}`}
                                title="View known-exploited findings"
                              >
                                View KEV findings
                              </Link>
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
                              /* Host-specific name: the fleet is 60 rows of the
                                 same icon, and a bare "Request, button" cannot
                                 be told from any other row's. */
                              <Button variant="ghost" aria-label={`Request an exception for ${d.hostname}`} onClick={() => setModalDevice(d)}><FilePlus2 size={14} className="shrink-0" /></Button>
                            ) : (
                              unavailableAction({
                                label: "Request an exception for",
                                subject: d.hostname,
                                reason: refused(`records a time-boxed exception to ${d.hostname}'s end-of-life date, so the fleet report stops counting it as an unapproved risk`),
                                variant: "ghost",
                                iconOnly: true,
                                icon: <FilePlus2 size={14} className="shrink-0" />,
                              })
                            )}
                          </Table.Cell>
                          <Table.Cell>
                            <Link
                              href={`/findings?deviceId=${d.id}`}
                              className="text-xs text-accent hover:underline whitespace-nowrap"
                              aria-label={`View all findings for ${d.hostname}`}
                            >
                              Findings
                            </Link>
                          </Table.Cell>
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
                  {band.rows.length === 0 && !horizonsUnreadable && (
                    <div className="px-4 py-3 mono text-xs text-text-muted">No releases reach end of life in this window.</div>
                  )}
                </div>
              </Card>
            ))}
          </div>
        </div>

        {/* Footer. The export caption lives here rather than in a tooltip: a
            downloaded file is the artifact that leaves the console, so the
            scope of its numbers is stated on the page, not hidden behind a
            hover. Both numbers in the file are all-time — a KEV count is a
            stock, and a lifecycle date is a vendor fact, not a window. */}
        <div className="flex items-center justify-between text-2xs text-text-muted mono">
          <span>Computed from vendor release EOL dates by the ingest lifecycle detector</span>
          <span>{summary?.generatedAt ? `summary generated ${timeAgo(summary.generatedAt)}` : ""}</span>
        </div>
        <div className="text-2xs text-text-muted mono">
          The CSV holds every row in the table above. Its kevCount is an all-time per-host total from
          the server aggregate, never a period total; if that total could not be read, those cells read
          &quot;unavailable&quot; rather than 0.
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
