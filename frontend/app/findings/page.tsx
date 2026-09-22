"use client";
import { useEffect, useState, useCallback, useMemo, useRef, Suspense, Fragment, useLayoutEffect } from "react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Shell, PageHeader, Content } from "../../components/shell";
import { EmptyState, ErrorState, RefreshButton } from "../../components/ui";
import { Pager } from "../../components/pager";
import { EvidenceDiff } from "../../components/evidence-diff";
import { PopupToast } from "../../components/toast";
import { humanAction, humanStatus, pickRemediationAction, isKbQuery, kbHintMessage, formatDeviceLifecycle, shouldShowVerifiedOpenNote, findingChipColor } from "../../components/format";
import { useRole } from "../../components/rbac";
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
import { ArrowUpCircle, Check, ChevronRight, EyeOff, FileText, LayoutGrid, Package, RotateCcw, Tag, Wrench, X } from "lucide-react";
import { FaCheckCircle, FaExclamationTriangle, FaTimesCircle, FaHourglassHalf, FaQuestionCircle, FaShieldAlt, FaBan } from "react-icons/fa";
import { fetchApi } from "../../components/api";
import { deriveFindingPackage, derivePackageForAction, pkgCell } from "../../lib/finding-package";


type Filters = {
  kev: boolean;
  riskMin: number;
  group: string;
  q: string;
  status: string; // All | open | triaged | in_progress | dismissed | false_positive | risk_accepted | verified | failed
};

function pkgOf(f: any): string {
  // Canonical chain (mirror of backend/src/lib/finding-package.ts): software >
  // non-blank pkg/package > OS/EOL label > priorEvidence > scan target. The old
  // `e.pkg ?? ...` let a trivy pkg:"" render as a literally BLANK cell.
  return pkgCell(f, f?.device ? { os: f.device.os, osBuild: f.device.osBuild } : undefined);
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
      <Tooltip.Trigger><span className="inline-flex"><Chip color="warning" variant="soft" size="sm" className="font-mono text-2xs">Weak match</Chip></span></Tooltip.Trigger>
      <Tooltip.Content>{WEAK_MATCH_TIP}</Tooltip.Content>
    </Tooltip>
  );
}

// Dry-run info for a KB article: size / expected offline time ONLY from
// fields the kb-lookup API actually sent — never invented. Returns null when
// the article carries no size info (the caller renders "size unknown").
// sizeBytes comes from the on-disk cached MSU (msuSizeForKb) for catalogued
// KBs — real bytes, so the operator sees actual download size before
// dispatching. Offline estimate is deliberately NOT invented: a size-only
// line renders without any "~N min" claim when no measured field exists.
function kbSizeLine(art: any): string | null {
  if (!art || typeof art !== "object") return null;
  const parts: string[] = [];
  const bytes = art.sizeBytes ?? art.downloadBytes ?? null;
  if (typeof bytes === "number" && Number.isFinite(bytes) && bytes > 0) {
    parts.push(bytes >= 1048576 ? `${(bytes / 1048576).toFixed(1)} MB` : `${Math.max(1, Math.round(bytes / 1024))} KB`);
  } else {
    const size = art.size ?? art.sizeMb ?? art.downloadSize ?? null;
    if (typeof size === "number" && Number.isFinite(size) && size > 0) parts.push(`${size} MB`);
    else if (typeof size === "string" && size.trim()) parts.push(size.trim());
  }
  const mins = art.offlineMinutes ?? art.expectedOfflineMinutes ?? art.installMinutes ?? art.estimatedMinutes ?? null;
  if (typeof mins === "number" && Number.isFinite(mins) && mins > 0) parts.push(`~${mins} min offline`);
  else if (typeof mins === "string" && String(mins).trim()) parts.push(String(mins).trim());
  return parts.length ? parts.join(" · ") : null;
}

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
        openCount: members.filter((m: any) => !["verified", "verified_fixed", "dismissed", "false_positive", "risk_accepted"].includes(String(m.status || ""))).length,
      },
      finding: null,
      children: members.map((m: any) => ({ id: String(m.id), group: null, finding: m, children: [] as RowNode[] })),
    });
  }
  return out;
}

// Module-level (stable identity): applies ?deviceId&severity&kev&status&q on
// mount AND on same-route query changes. Must live outside the page component
// — a nested component would remount every render and stomp user edits.
function QueryReader({ onParams }: { onParams: (p: URLSearchParams) => void }) {
  const sp = useSearchParams();
  useEffect(() => { onParams(sp); }, [sp, onParams]);
  return null;
}

// Page-window helper lives in the shared Pager (components/pager.tsx) —
// this page previously duplicated it line-for-line (fix #13). Re-exported
// here so any external importer keeps working.
export { pageWindow } from "../../components/pager";

export default function FindingsPage() {
  const { can } = useRole();
  const [findings, setFindings] = useState<any[]>([]);
  const [stats, setStats] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [groups, setGroups] = useState<string[]>([]);
  const [devices, setDevices] = useState<any[]>([]);
  const [filters, setFilters] = useState<Filters>({ kev: false, riskMin: 0, group: "", q: "", status: "All" });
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
  const [serverTotal, setServerTotal] = useState(0);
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
  const reqIdRef = useRef(0);
  const findingsRef = useRef<any[]>([]);
  // Evidence-modal request id (adjacent linkedTasks `alive` pattern): rapid
  // row-hopping must never paint a stale finding's evidence.
  const evReqRef = useRef(0);
  // Server-side sorting (?sort=risk|sla|cve|status|firstSeen&dir=). Undefined
  // = the default KEV-first order. RAC cycles asc->desc->asc on repeat clicks;
  // the third click (arriving as ascending while descending is shown) clears.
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
  const [triageMsg, setTriageMsg] = useState("");
  const [triageLoading, setTriageLoading] = useState(false);
  // Sibling package-level decision affordance (round-5 B1): triaging one
  // proven-FP CVE of a package usually applies to its siblings - the backend
  // returns them so we can offer one-click inheritance instead of re-flagging.
  const [triageSiblings, setTriageSiblings] = useState<any[]>([]);
  const [fetchError, setFetchError] = useState("");

  const canTriage = can("triage");
  const canRemediate = can("approve"); // Operator+ creates remediation tasks (approved in Remediations queue)
  const [remMsg, setRemMsg] = useState("");
  // Single-flight remediate (dashboard remPendingId / remediations busyId
  // pattern): double-clicks must not queue duplicate tasks.
  const [remBusyId, setRemBusyId] = useState<string | null>(null);
  const [kbPrompt, setKbPrompt] = useState<any | null>(null);
  const [kbInput, setKbInput] = useState("");
  const [kbLookup, setKbLookup] = useState<{ loading: boolean; kbs: string[]; catalogued: string[]; source: string; articles?: any[]; bestKb?: string | null }>({ loading: false, kbs: [], catalogued: [], source: "" });
  // Multi-select of KB articles in the Remediate-KB prompt: one task per
  // selected KB (a CVE fix can span a monthly rollup + a servicing-stack
  // prerequisite). Empty set = create nothing.
  const [kbSelected, setKbSelected] = useState<Set<string>>(new Set());
  // Compatible-only default: the server ranks every article
  // (match best|family|other); the list shows best+family unless the
  // operator toggles "show all". Unranked articles (no match info — NVD
  // source or no-device context) count as compatible.
  const [kbShowAll, setKbShowAll] = useState(false);
  const kbMatchOf = (k: string) => (kbLookup.articles || []).find((a: any) => a.kb === k)?.match;
  const kbIsCompatible = (k: string) => { const m = kbMatchOf(k); return !m || m === "best" || m === "family"; };
  const kbVisibleKbs = kbShowAll ? kbLookup.kbs : kbLookup.kbs.filter(kbIsCompatible);
  const kbHiddenCount = kbLookup.kbs.length - kbVisibleKbs.length;
  // MSU auto-fetch state (per-KB job snapshot, upload toggle + messages,
  // poller handles). Beside kbLookup: the modal owns the whole flow.
  const [kbFetch, setKbFetch] = useState<Record<string, { status: string; percent: number | null; bytes: number; error: string | null }>>({});
  const [kbShowUpload, setKbShowUpload] = useState<Record<string, boolean>>({});
  const [kbUploadMsg, setKbUploadMsg] = useState<Record<string, string | null>>({});
  const [kbDragOver, setKbDragOver] = useState<Record<string, boolean>>({});
  // Paste-a-link flow: the operator copies the direct .msu file link from
  // the catalog download dialog (which has no machine endpoint to drive).
  // A verified paste is LEARNED server-side, so the next Fetch is one-click.
  const [kbShowPaste, setKbShowPaste] = useState<Record<string, boolean>>({});
  const [kbPasteUrl, setKbPasteUrl] = useState<Record<string, string>>({});
  const [kbPasteUsed, setKbPasteUsed] = useState<Record<string, boolean>>({});
  const kbPollers = useRef<Record<string, ReturnType<typeof setInterval>>>({});

  // Auto-lookup the KB for the CVE the moment the prompt opens — the
  // operator should never have to type a KB number manually. deviceId ranks
  // KBs against the device's OS/arch server-side (MSRC lists one KB per
  // affected product). Extracted as refreshKbLookup (same body the effect
  // always ran) so the MSU fetch poller can re-run it on `ready` — wired,
  // not cloned: catalogued flips and the modal goes deployable by itself.
  const refreshKbLookup = useCallback(async () => {
    const cve = kbPrompt?.vulnerability?.cveId;
    if (!cve) return;
    setKbLookup({ loading: true, kbs: [], catalogued: [], source: "" });
    setKbSelected(new Set());
    setKbShowAll(false);
    setKbInput("");
    try {
      const j = await fetchApi(`/lifecycle/kb-lookup/${encodeURIComponent(cve)}?deviceId=${encodeURIComponent(kbPrompt.deviceId || "")}`);
      setKbLookup({ loading: false, kbs: j.kbs || [], catalogued: j.catalogued || [], source: j.source || "", articles: j.articles || [], bestKb: j.bestKb || null });
      // Pre-select the KB ranked best for this host (operator can add more).
      if (j.bestKb) setKbSelected(new Set([j.bestKb]));
    } catch {
      setKbLookup({ loading: false, kbs: [], catalogued: [], articles: [], source: "error" });
    }
  }, [kbPrompt]);
  useEffect(() => {
    // Modal closed or switched finding: never poll a stale KB behind it.
    Object.values(kbPollers.current).forEach(clearInterval);
    kbPollers.current = {};
    if (!kbPrompt?.vulnerability?.cveId) return;
    setKbFetch({});
    setKbShowUpload({});
    setKbUploadMsg({});
    setKbDragOver({});
    setKbShowPaste({});
    setKbPasteUrl({});
    setKbPasteUsed({});
    refreshKbLookup();
  }, [kbPrompt, refreshKbLookup]);

  // MSU auto-fetch: per-KB job status polled at 1s. On `ready` the shared
  // refreshKbLookup above re-runs (new catalogued KB); on `error` the honest
  // server message renders with the air-gap upload toggle.
  const stopPollKb = useCallback((kb: string) => {
    const t = kbPollers.current[kb];
    if (t) { clearInterval(t); delete kbPollers.current[kb]; }
  }, []);
  const pollKb = useCallback((kb: string) => {
    stopPollKb(kb);
    kbPollers.current[kb] = setInterval(async () => {
      try {
        const j = await fetchApi(`/lifecycle/kb-fetch/${encodeURIComponent(kb)}`);
        setKbFetch((m) => ({ ...m, [kb]: { status: j.status, percent: j.percent ?? null, bytes: j.bytes ?? 0, error: j.error ?? null } }));
        if (j.status === "ready" || j.status === "error") {
          stopPollKb(kb);
          if (j.status === "ready") refreshKbLookup();
        }
      } catch { stopPollKb(kb); }
    }, 1000);
  }, [stopPollKb, refreshKbLookup]);
  // Never leak intervals past modal close/unmount.
  useEffect(() => () => { Object.values(kbPollers.current).forEach(clearInterval); }, []);

  const startKbFetch = useCallback(async (kb: string, downloadUrl?: string) => {
    const cve = kbPrompt?.vulnerability?.cveId || "";
    const pasted = (downloadUrl || "").trim();
    if (pasted) setKbPasteUsed((m) => ({ ...m, [kb]: true }));
    setKbFetch((m) => ({ ...m, [kb]: { status: "downloading", percent: null, bytes: 0, error: null } }));
    try {
      const j = await fetchApi(`/lifecycle/kb-fetch/${encodeURIComponent(kb)}`, {
        method: "POST",
        json: { cveId: cve || undefined, downloadUrl: pasted || undefined },
      });
      setKbFetch((m) => ({ ...m, [kb]: { status: j.status || "downloading", percent: j.percent ?? null, bytes: j.bytes ?? 0, error: j.error ?? null } }));
      if (j.status === "ready") refreshKbLookup();
      else if (j.status === "downloading" || j.status === "verifying") pollKb(kb);
    } catch (e: any) {
      setKbFetch((m) => ({ ...m, [kb]: { status: "error", percent: null, bytes: 0, error: e?.status ? (e.message || `Fetch failed (error ${e.status})`) : "Network error — couldn't reach the API (is backend on :3001?)" } }));
    }
  }, [kbPrompt, pollKb, refreshKbLookup]);

  const uploadKbMsu = useCallback(async (kb: string, file: File) => {
    if (file.size > 2 * 1024 * 1024 * 1024) {
      setKbUploadMsg((m) => ({ ...m, [kb]: "File exceeds the 2 GB upload cap." }));
      return;
    }
    setKbFetch((m) => ({ ...m, [kb]: { status: "uploading", percent: null, bytes: file.size, error: null } }));
    setKbUploadMsg((m) => ({ ...m, [kb]: null }));
    try {
      const fd = new FormData();
      fd.append("msu", file);
      fd.append("kb", kb);
      await fetchApi("/lifecycle/msu-upload", {
        method: "POST",
        body: fd,
      });
      setKbFetch((m) => ({ ...m, [kb]: { status: "ready", percent: 100, bytes: file.size, error: null } }));
      refreshKbLookup();
    } catch (e: any) {
      // 413/422: the server message renders verbatim.
      setKbFetch((m) => ({ ...m, [kb]: { status: "error", percent: null, bytes: 0, error: null } }));
      setKbUploadMsg((m) => ({ ...m, [kb]: e?.status ? (e.message || `Upload failed (error ${e.status})`) : "Network error — couldn't reach the API (is backend on :3001?)" }));
    }
  }, [refreshKbLookup]);

  async function handleRemediate(f: any, kbOverride?: string) {
    if (remBusyId) return;
    setRemBusyId(f.id);
    const isKb = f.vulnerability?.fixedVersion?.startsWith("KB");
    const isOsFinding = !!f?.evidenceJson?.os;
    const kb = kbOverride || (isKb ? String(f.vulnerability?.fixedVersion).replace(/^KB/i, "") : "");
    // Language packages route to pip/npm; OS packages keep pkg_update.
    const lang = (!isKb && !isOsFinding) ? pickRemediationAction(f) : null;
    const action = isKb || isOsFinding ? "patch_install" : (lang?.action || "pkg_update");
    try {
      await fetchApi("/remediations", {
        method: "POST",
        json: {
          deviceId: f.deviceId, findingId: f.id,
          action,
          params: {
            ...(isKb || isOsFinding ? { kb } : {}),
            ...(lang && (lang as any).purge ? { purge: true } : {}),
            pkg: (lang && lang.action !== "pkg_update" ? lang.pkg : "") || derivePackageForAction(f.evidenceJson) || f.vulnerability?.cveId,
            targetVersion: lang && lang.action !== "pkg_update" ? (lang.targetVersion || "latest") : (f.vulnerability?.fixedVersion || "latest"),
            cve: f.vulnerability?.cveId,
          },
        },
      });
      setRemMsg(`Remediation task created for ${f.vulnerability?.cveId || "the finding"} — approve it in the Remediations queue.`);
    } catch (e: any) {
      setRemMsg(e?.status ? `Couldn't create the remediation task: ${String(e.message || `error ${e.status}`).slice(0, 80)}.` : "Network error — couldn't reach the API (is backend on :3001?)");
    } finally {
      setRemBusyId(null);
    }
    setTimeout(() => setRemMsg(""), 6000);
  }

  // Multi-KB remediation: one patch_install task per selected KB (sequential
  // in the queue). Each POST gets its own Idempotency-Key. Summarizes ok/failed.
  async function handleRemediateMulti(f: any, kbs: string[]) {
    const ok: string[] = [];
    const failed: string[] = [];
    for (const kb of kbs) {
      try {
        const idem = (typeof crypto !== "undefined" && "randomUUID" in crypto) ? crypto.randomUUID() : `${Date.now()}-${Math.random().toString(36).slice(2)}`;
        await fetchApi("/remediations", {
          method: "POST",
          headers: { "Idempotency-Key": idem },
          json: {
            deviceId: f.deviceId, findingId: f.id, action: "patch_install",
            params: { kb, pkg: derivePackageForAction(f.evidenceJson) || f.vulnerability?.cveId, targetVersion: f.vulnerability?.fixedVersion || "latest", cve: f.vulnerability?.cveId },
          },
        });
        ok.push(`KB${kb}`);
      } catch (e: any) {
        failed.push(`KB${kb}: ${e?.status ? String(e.message || e.status).slice(0, 40) : "network"}`);
      }
    }
    if (failed.length) setRemMsg(`Created ${ok.length} task${ok.length === 1 ? "" : "s"}${ok.length ? ` (${ok.join(", ")})` : ""} — ${failed.length} failed: ${failed.join("; ")}.`);
    else setRemMsg(`Created ${ok.length} task${ok.length === 1 ? "" : "s"}${ok.length ? ` (${ok.join(", ")})` : ""} — approve them in the Remediations queue.`);
    setTimeout(() => setRemMsg(""), 8000);
  }

  // Identity of the current result set: any change restarts accumulation
  // from server offset 0 (filter/sort/pageSize all reorder the queue).
  const filterKey = useMemo(() => JSON.stringify({
    f: filters, d: deviceFilter, s: severityFilter, df: dateFrom, dt: dateTo,
    ps: pageSize, sort: sortDescriptor,
  }), [filters, deviceFilter, severityFilter, dateFrom, dateTo, pageSize, sortDescriptor]);

  // Query params shared by every fill fetch (server applies ALL filters +
  // sort; only limit/offset vary per fetch).
  function buildParams(limit: number, offset: number) {
    const params = new URLSearchParams();
    if (filters.kev) params.set("kev", "true");
    if (filters.riskMin > 0) params.set("risk_min", String(filters.riskMin));
    if (filters.group) params.set("group", filters.group);
    if (filters.q.trim()) params.set("q", filters.q.trim());
    // device + severity + first-seen go server-side now
    if (deviceFilter) params.set("deviceId", deviceFilter);
    const sevBands: Record<string, [number, number | null]> = {
      Critical: [90, null],
      High: [70, 89.999],
      Medium: [40, 69.999],
      Low: [0, 39.999],
    };
    if (severityFilter !== "All" && sevBands[severityFilter]) {
      const [lo, hi] = sevBands[severityFilter];
      params.set("risk_min", String(lo));
      if (hi !== null) params.set("risk_max", String(hi));
    }
    if (dateFrom) params.set("firstSeen_from", dateFrom);
    if (dateTo) params.set("firstSeen_to", dateTo);
    const stNorm = filters.status.toLowerCase();
    if (filters.status !== "All") {
      // Verified tab covers both `verified` and `verified_fixed` — the server
      // expands status=verified into an IN-clause over both, so it goes over
      // the wire like every other tab.
      params.set("status", stNorm === "verified" ? "verified" : filters.status);
    }
    if (["dismissed", "false_positive", "risk_accepted"].includes(stNorm)) params.set("includeDismissed", "true");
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
    const myReq = ++reqIdRef.current;
    const alive = () => reqIdRef.current === myReq;
    if (reset || filterKeyRef.current !== filterKey) {
      filterKeyRef.current = filterKey;
      nextOffsetRef.current = 0;
      exhaustedRef.current = false;
      truncatedRef.current = false;
      findingsRef.current = [];
      setExhausted(false);
      setTruncated(false);
      setKbHint(null);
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
        const j = await fetchApi(`/findings?${params.toString()}`);
        if (!alive()) return; // superseded by a newer reset/page — drop it
        const rows: any[] = j.findings || [];
        findingsRef.current = [...findingsRef.current, ...rows];
        if (findingsRef.current.length >= ACCUM_CAP) {
          findingsRef.current = findingsRef.current.slice(0, ACCUM_CAP);
          truncatedRef.current = true;
          exhaustedRef.current = true; // stop paging: further rows are dropped, not shown
        }
        nextOffsetRef.current += rows.length;
        if (typeof j.total === "number") setServerTotal(j.total);
        if (j.stats) setStats(j.stats);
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
  }, [filterKey, filters, deviceFilter, severityFilter, dateFrom, dateTo, pageSize, sortDescriptor, view]);

  useEffect(() => {
    // Any result-set change restarts from UI page 1 with a fresh accumulation.
    // (view is deliberately NOT a dep — switching views keeps page + cache.)
    setPage(1);
    setExpandedGroups(new Set());
    // eslint-disable-next-line react-hooks/exhaustive-deps
    void ensurePage(1, true);
  }, [filterKey]);

  useEffect(() => {
    // Pager navigation fills forward through the accumulation (Next clicks
    // fetch incrementally; already-loaded pages render instantly). A view
    // switch re-ensures too (flat may need more raw findings loaded).
    // ensurePage identity changes are owned by the filter effect above.
    // eslint-disable-next-line react-hooks/exhaustive-deps
    void ensurePage(page, false);
  }, [page, view]);

  // Deep link support (dashboard charts, device pages, remediations CVE links):
  // /findings?deviceId=x&severity=High&kev=true&status=open&q=CVE-... .
  // useSearchParams under Suspense so SAME-route query changes (client-side
  // navigation / back-forward / manual URL edit) also apply — a mount-only
  // location.search read misses those. Wrapped in useCallback identity via refs.
  const applyParams = useCallback((p: URLSearchParams) => {
    const did = p.get("deviceId");
    if (did) setDeviceFilter(did);
    const sev = p.get("severity");
    if (sev && ["Critical", "High", "Medium", "Low"].includes(sev)) setSeverityFilter(sev);
    const st = p.get("status");
    if (st) setFilters((s) => ({ ...s, status: st }));
    const q = p.get("q");
    if (q) setFilters((s) => ({ ...s, q }));
    if (p.get("kev") === "true") setFilters((s) => ({ ...s, kev: true }));
  }, []);
  // (QueryReader below, module-level, applies URL params incl. same-route navs.)

  const reloadDevices = useCallback(() => {
    fetchApi("/devices")
      .then(d => {
        const devs: any[] = d.devices || [];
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

  // Grouping runs over the WHOLE accumulation (not one server page), so a
  // package split across fetch boundaries still collapses into one group.
  // Flat view skips grouping entirely (tree still built — countCollapsedRows
  // in the fill loop needs the same buckets — but is not rendered).
  const tree: RowNode[] = useMemo(() => buildTree(findings, deviceNameById), [findings, deviceNameById]);

  // UI pages are windows over DISPLAYED rows: collapsed rows in grouped view
  // (a group = one row), raw findings in flat view. serverTotal counts
  // FINDINGS, so in grouped view it is only an upper bound until exhausted —
  // then the pager clamps to the exact rows.
  const serverPages = Math.max(1, Math.ceil(serverTotal / pageSize));
  const groupedTotalPages = exhausted ? Math.max(1, Math.ceil(tree.length / pageSize)) : serverPages;
  const flatLoadedTotal = exhausted ? findings.length : serverTotal;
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
  const pagerTotal = view === "flat" ? flatLoadedTotal : (exhausted ? tree.length : serverTotal);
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
      const hasContent = ev && (ev.preJson || ev.pre || ev.postJson || ev.post || ev.prePath || ev.postPath || ev.preHash || ev.postHash);
      if (hasContent) setEvData(ev);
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
  useEffect(() => {
    if (!selected?.id) { setLinkedTasks(null); return; }
    const embedded = (selected as any).linkedTasks;
    if (Array.isArray(embedded)) { setLinkedTasks(embedded); return; }
    let alive = true;
    setLinkedLoading(true);
    fetchApi(`/findings/${encodeURIComponent(String(selected.id))}`)
      .then(j => { if (!alive) return; const lt = j?.finding?.linkedTasks; setLinkedTasks(Array.isArray(lt) ? lt : null); })
      .catch(() => { if (alive) setLinkedTasks(null); })
      .finally(() => { if (alive) setLinkedLoading(false); });
    return () => { alive = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selected && (selected as any).id]);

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
    if (reason.length < 5 || !can("approve")) return;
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
    if ((triageStatus === "dismissed" || triageStatus === "risk_accepted") && triageReason.trim().length < 5) {
      setTriageMsg(triageStatus === "dismissed" ? "Please give a reason of at least 5 characters to dismiss this finding." : "Please give a justification of at least 5 characters to accept this risk.");
      return;
    }
    if ((triageStatus === "dismissed" || triageStatus === "risk_accepted") && !can("approve")) {
      setTriageMsg("Dismissing findings requires the Operator role or higher.");
      return;
    }
    if (!canTriage) {
      setTriageMsg("Changing a finding's status requires the Analyst role or higher.");
      return;
    }
    setTriageLoading(true);
    setTriageMsg("");
    try {
      const j = await fetchApi(`/findings/${triageTarget.id}/triage`, {
        method: "POST",
        json: { status: triageStatus, dismissedReason: triageReason },
      });
      const sibs = Array.isArray(j.siblings) ? j.siblings : [];
      if (sibs.length && ["dismissed", "false_positive", "risk_accepted"].includes(triageStatus)) {
        setTriageSiblings(sibs);
        setTriageMsg(`Finding marked. This package has ${sibs.length} more open finding${sibs.length === 1 ? "" : "s"} on this device - apply the same decision to all?`);
        void ensurePage(page, true);
      } else {
        setTriageMsg(`Finding marked as ${triageStatus === "dismissed" ? "dismissed" : triageStatus}.`);
        setTriageTarget(null);
        setTriageReason("");
        void ensurePage(page, true);
        setTimeout(() => setTriageMsg(""), 3000);
      }
    } catch (e: any) {
      setTriageMsg(e?.status ? (e.message || `Couldn't save the triage status (error ${e.status}).`) : "Network error — cannot reach API (is backend on :3001?)");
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
        json: { ids: triageSiblings.map((s: any) => s.id), action: triageStatus === "dismissed" ? "dismiss" : triageStatus, reason: triageReason || "inherited package-level operator decision" },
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

  const overdueCount = findings.filter((f: any) => f.slaDue && new Date(f.slaDue) < new Date()).length;

  const selSlaDue = selected?.slaDue ? new Date(selected.slaDue) : null;
  const selOverdue = selSlaDue ? selSlaDue.getTime() < Date.now() : false;
  const selDesc = selected ? (selected.description || selected.vulnerability?.description || "—") : "";
  const selHostname = selected ? (selected.hostname || selected.device?.hostname || deviceNameById[String(selected.deviceId)] || (selected.deviceId ? String(selected.deviceId).slice(-8) : "—")) : "—";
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
    setTriageStatus(f.status === "dismissed" ? "open" : "dismissed");
    setTriageReason(f.dismissedReason || "");
  }

  return (
    <Shell active="/findings">
      <PageHeader
        title="Findings"
        subtitle={`Global queue — ${stats ? `${stats.total} total · ${stats.kevCount} KEV · ${stats.critical} critical · ${stats.overdue} overdue` : "loading"} ${overdueCount ? `· ${overdueCount} overdue now` : ""}`}
      />
      <Content>
        <Suspense fallback={null}>
          <QueryReader onParams={applyParams} />
        </Suspense>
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
                value={filters.q}
                onChange={(v) => { lockScroll(); setFilters(s => ({ ...s, q: v })); }}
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
            {/* Status tabs */}
            <div className="flex min-w-0 max-w-full flex-col gap-1">
              <span className="block text-2xs font-mono uppercase tracking-wide text-text-muted">Status</span>
              <Tabs
                selectedKey={filters.status === "All" ? "All" : filters.status.toLowerCase()}
                onSelectionChange={(k) => setFilters(s => ({ ...s, status: String(k) }))}
              >
                <Tabs.ListContainer>
                  <Tabs.List aria-label="Status">
                    <Tabs.Tab key="All" id="All" className="capitalize mono text-xs whitespace-nowrap">
                      <span className="flex items-center gap-1">
                        <LayoutGrid size={12} className="shrink-0" aria-hidden="true" />
                        {humanStatus("All")}
                      </span>
                      <Tabs.Indicator />
                    </Tabs.Tab>
                    <Tabs.Tab key="open" id="open" className="capitalize mono text-xs whitespace-nowrap">
                      <span className="flex items-center gap-1">
                        <FaHourglassHalf className="shrink-0 mr-1 text-base" aria-hidden="true" />
                        {humanStatus("open")}
                      </span>
                      <Tabs.Indicator />
                    </Tabs.Tab>
                    <Tabs.Tab key="triaged" id="triaged" className="capitalize mono text-xs whitespace-nowrap">
                      <span className="flex items-center gap-1">
                        <FaQuestionCircle className="shrink-0 mr-1 text-base" aria-hidden="true" />
                        {humanStatus("triaged")}
                      </span>
                      <Tabs.Indicator />
                    </Tabs.Tab>
                    <Tabs.Tab key="in_progress" id="in_progress" className="capitalize mono text-xs whitespace-nowrap">
                      <span className="flex items-center gap-1">
                        <FaHourglassHalf className="shrink-0 mr-1 text-base" aria-hidden="true" />
                        {humanStatus("in_progress")}
                      </span>
                      <Tabs.Indicator />
                    </Tabs.Tab>
                    <Tabs.Tab key="dismissed" id="dismissed" className="capitalize mono text-xs whitespace-nowrap">
                      <span className="flex items-center gap-1">
                        <FaTimesCircle className="shrink-0 mr-1 text-base" aria-hidden="true" />
                        {humanStatus("dismissed")}
                      </span>
                      <Tabs.Indicator />
                    </Tabs.Tab>
                    <Tabs.Tab key="false_positive" id="false_positive" className="capitalize mono text-xs whitespace-nowrap">
                      <span className="flex items-center gap-1">
                        <FaExclamationTriangle className="shrink-0 mr-1 text-base" aria-hidden="true" />
                        {humanStatus("false_positive")}
                      </span>
                      <Tabs.Indicator />
                    </Tabs.Tab>
                    <Tabs.Tab key="risk_accepted" id="risk_accepted" className="capitalize mono text-xs whitespace-nowrap">
                      <span className="flex items-center gap-1">
                        <FaShieldAlt className="shrink-0 mr-1 text-base" aria-hidden="true" />
                        {humanStatus("risk_accepted")}
                      </span>
                      <Tabs.Indicator />
                    </Tabs.Tab>
                    <Tabs.Tab key="verified" id="verified" className="capitalize mono text-xs whitespace-nowrap">
                      <span className="flex items-center gap-1">
                        <FaCheckCircle className="shrink-0 mr-1 text-base" aria-hidden="true" />
                        {humanStatus("verified")}
                      </span>
                      <Tabs.Indicator />
                    </Tabs.Tab>
                    <Tabs.Tab key="failed" id="failed" className="capitalize mono text-xs whitespace-nowrap">
                      <span className="flex items-center gap-1">
                        <FaBan className="shrink-0 mr-1 text-base" aria-hidden="true" />
                        {humanStatus("failed")}
                      </span>
                      <Tabs.Indicator />
                    </Tabs.Tab>
                  </Tabs.List>
                </Tabs.ListContainer>
              </Tabs>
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
              {kbHint && isKbQuery(filters.q) && (
                <div className="mb-3 border border-border-default rounded p-2.5 bg-[var(--bg-code)]">
                  <div className="mono text-xs text-text-secondary">{kbHintMessage(kbHint.kb, kbHint.cves)}</div>
                  {kbHint.cves.length > 0 && (
                    <div className="flex flex-wrap gap-1.5 mt-2">
                      {kbHint.cves.slice(0, 12).map((cve) => (
                        <Button key={cve} variant="ghost" size="sm" className="mono text-2xs" onPress={() => setFilters(s => ({ ...s, q: cve }))}>{cve}</Button>
                      ))}
                    </div>
                  )}
                </div>
              )}
              <EmptyState
                icon="M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z"
                title="No findings"
                description={kbHint && isKbQuery(filters.q) ? "No findings match the current filters — see the KB hint above." : "No findings match current filters. Try adjusting KEV, risk, group, or search."}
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
                    {/* tabIndex={0} on disabled-action wrappers (fix #17): a
                        disabled RAC button leaves the tab order, so without a
                        focusable trigger keyboard users can never open the
                        tooltip explaining WHY the action is unavailable. The
                        buttons themselves stay isDisabled. Same pattern on
                        every disabled row/drawer action below + remediations. */}
                    {can("approve") ? (
                      <>
                        <Button variant="secondary" size="sm" isPending={bulkBusy} onPress={bulkRemediate}><Wrench size={14} className="shrink-0" />Remediate</Button>
                        <Button variant="secondary" size="sm" onPress={() => { setBulkReason(""); setBulkDismissOpen(true); }}><EyeOff size={14} className="shrink-0" />Dismiss</Button>
                      </>
                    ) : (
                      <Tooltip>
                        <Tooltip.Trigger aria-label="Bulk dismiss"><span className="inline-flex opacity-50" tabIndex={0}><Button variant="secondary" size="sm" isDisabled><EyeOff size={14} className="shrink-0" />Dismiss</Button></span></Tooltip.Trigger>
                        <Tooltip.Content>Requires Operator role to dismiss</Tooltip.Content>
                      </Tooltip>
                    )}
                    {canTriage ? (
                      <Button variant="ghost" size="sm" isPending={bulkBusy} onPress={() => bulkTriage("reopen")}>
                        {bulkBusy ? <span className="inline-flex items-center gap-1.5"><Spinner color="current" size="sm" />Reopen</span> : <><RotateCcw size={14} className="shrink-0" />Reopen</>}
                      </Button>
                    ) : (
                      <Tooltip>
                        <Tooltip.Trigger><span className="inline-flex opacity-50" tabIndex={0}><Button variant="ghost" size="sm" isDisabled><RotateCcw size={14} className="shrink-0" />Reopen</Button></span></Tooltip.Trigger>
                        <Tooltip.Content>Requires Analyst role to reopen</Tooltip.Content>
                      </Tooltip>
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
                      <Table.Column id="package" defaultWidth={colWidths.package ?? "2fr"} minWidth={150}>
                        Package
                        <Table.ColumnResizer />
                      </Table.Column>
                      <Table.Column allowsSorting id="cve" isRowHeader defaultWidth={colWidths.cve ?? "1fr"} minWidth={130}>
                        {({ sortDirection }: any) => (
                          <>
                            <Table.SortableColumnHeader sortDirection={sortDirection}>CVE</Table.SortableColumnHeader>
                            <Table.ColumnResizer />
                          </>
                        )}
                      </Table.Column>
                      <Table.Column id="description" defaultWidth={colWidths.description ?? "2fr"} minWidth={200}>
                        Description
                        <Table.ColumnResizer />
                      </Table.Column>
                      <Table.Column id="cvss" defaultWidth={colWidths.cvss ?? "1fr"} minWidth={70}>
                        CVSS
                        <Table.ColumnResizer />
                      </Table.Column>
                      <Table.Column allowsSorting id="risk" defaultWidth={colWidths.risk ?? "1fr"} minWidth={70}>
                        {({ sortDirection }: any) => (
                          <>
                            <Table.SortableColumnHeader sortDirection={sortDirection}>Risk</Table.SortableColumnHeader>
                            <Table.ColumnResizer />
                          </>
                        )}
                      </Table.Column>
                      <Table.Column id="kev" defaultWidth={colWidths.kev ?? "1fr"} minWidth={70}>
                        KEV
                        <Table.ColumnResizer />
                      </Table.Column>
                      <Table.Column id="device" defaultWidth={colWidths.device ?? "1fr"} minWidth={130}>
                        Device
                        <Table.ColumnResizer />
                      </Table.Column>
                      <Table.Column id="group" defaultWidth={colWidths.group ?? "1fr"} minWidth={100}>
                        Group
                        <Table.ColumnResizer />
                      </Table.Column>
                      <Table.Column allowsSorting id="sla" defaultWidth={colWidths.sla ?? "1fr"} minWidth={110}>
                        {({ sortDirection }: any) => (
                          <>
                            <Table.SortableColumnHeader sortDirection={sortDirection}>SLA due</Table.SortableColumnHeader>
                            <Table.ColumnResizer />
                          </>
                        )}
                      </Table.Column>
                      <Table.Column allowsSorting id="status" defaultWidth={colWidths.status ?? "1fr"} minWidth={120}>
                        {({ sortDirection }: any) => (
                          <>
                            <Table.SortableColumnHeader sortDirection={sortDirection}>Status</Table.SortableColumnHeader>
                            <Table.ColumnResizer />
                          </>
                        )}
                      </Table.Column>
                      <Table.Column className="sticky right-0 z-20 bg-surface-secondary flex-shrink-0" style={{ width: '140px', minWidth: '140px', maxWidth: '140px' }}>Actions</Table.Column>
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
                              <Table.Cell><span className="block truncate text-xs text-text-muted max-w-[260px]">{g.openCount} open on {gHost || "host"}</span></Table.Cell>
                              <Table.Cell><span className="mono text-text-muted">—</span></Table.Cell>
                              <Table.Cell><span className={`mono font-bold ${gRiskColor}`}>{maxRisk}</span></Table.Cell>
                              <Table.Cell>{g.kev ? <Chip color="danger" variant="soft" size="sm">KEV</Chip> : <span className="mono text-2xs text-text-muted">—</span>}</Table.Cell>
                              <Table.Cell><span className="mono text-text-secondary text-2xs whitespace-nowrap">{gHost || "—"}</span></Table.Cell>
                              <Table.Cell>{gGroup && gGroup !== "default" ? <Chip color="default" variant="soft" size="sm">{gGroup}</Chip> : <span className="mono text-2xs text-text-muted">{gGroup || "—"}</span>}</Table.Cell>
                              <Table.Cell><span className="mono text-2xs text-text-muted">—</span></Table.Cell>
                              <Table.Cell>
                                {g.openCount > 0
                                  ? <span className="mono text-2xs text-text-muted whitespace-nowrap">{g.openCount} open</span>
                                  : <Chip color="success" variant="soft" size="sm">Closed</Chip>}
                              </Table.Cell>
                              <Table.Cell className="sticky right-0" />
                            </Table.Row>
                          );
                        }
                        // ── Finding row (indented when under an open group) ──
                        const f = item.f;
                        const slaDue = f.slaDue ? new Date(f.slaDue) : null;
                        const overdue = slaDue ? slaDue.getTime() < Date.now() : false;
                        const riskColor = f.riskScore >= 90 ? "text-vermilion" : f.riskScore >= 70 ? "text-amber-600 dark:text-amber-400" : "text-teal-600 dark:text-teal-400";
                        const desc = f.description || f.vulnerability?.description || "—";
                        return (
                          <Table.Row
                            key={f.id}
                            id={f.id}
                            className="cursor-pointer"
                            onAction={() => { setSelected(f); setDescExpanded(false); }}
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
                            <Table.Cell><span className="mono font-medium text-text-primary block truncate">{item.indented && <span className="inline-block w-5" aria-hidden />}{f.vulnerability?.cveId ?? "—"}</span></Table.Cell>
                            <Table.Cell>
                              <span className="block truncate text-xs text-text-secondary max-w-[260px]">{desc}</span>
                            </Table.Cell>
                            <Table.Cell><span className="mono">{f.vulnerability?.cvss ?? "—"}</span></Table.Cell>
                            <Table.Cell><span className={`mono font-bold ${riskColor}`}>{f.riskScore}</span></Table.Cell>
                            <Table.Cell>
                              <span className="flex items-center gap-1 flex-wrap">
                                {f.vulnerability?.kev ? <Chip color="danger" variant="soft" size="sm">KEV</Chip> : null}
                                {isWeakMatch(f) ? <WeakMatchChip /> : null}
                                {!f.vulnerability?.kev && !isWeakMatch(f) ? <span className="mono text-2xs text-text-muted">—</span> : null}
                              </span>
                            </Table.Cell>
                            <Table.Cell><span className="mono text-text-secondary text-2xs block truncate">{f.device?.hostname || deviceNameById[String(f.deviceId)] || f.deviceId?.slice(-8)}</span></Table.Cell>
                            <Table.Cell>{f.device?.group && f.device?.group !== "default" ? <Chip color="default" variant="soft" size="sm">{f.device.group}</Chip> : <span className="mono text-2xs text-text-muted">{f.device?.group || "—"}</span>}</Table.Cell>
                            <Table.Cell>
                              {slaDue ? (
                                <span className={`mono text-2xs px-1.5 py-0.5 rounded border whitespace-nowrap ${overdue ? "bg-vermilion text-white border-vermilion" : "bg-[var(--bg-code)] text-text-muted border-border-default"}`}>
                                  {slaDue.toLocaleDateString()} {overdue && "OVERDUE"}
                                </span>
                              ) : (
                                <span className="mono text-2xs text-text-muted">—</span>
                              )}
                            </Table.Cell>
                            <Table.Cell><Chip color={findingChipColor(f.status)} variant="soft" size="sm">{humanStatus(f.status)}</Chip></Table.Cell>
                            <Table.Cell className="sticky right-0">
                              <div className="flex items-center gap-1">
                                {canTriage ? (
                                  <Tooltip>
                                    <Tooltip.Trigger aria-label="Triage finding"><span className="inline-flex"><Button isIconOnly variant="ghost" size="sm" aria-label="Triage" onPress={() => { setTriageSiblings([]); setTriageTarget(f); setTriageStatus(f.status === "dismissed" ? "open" : "dismissed"); setTriageReason(f.dismissedReason || ""); }}>
                                      <Tag size={14} />
                                    </Button></span></Tooltip.Trigger>
                                    <Tooltip.Content>Triage</Tooltip.Content>
                                  </Tooltip>
                                ) : (
                                  <Tooltip>
                                    <Tooltip.Trigger><span className="inline-flex" tabIndex={0}><Button isIconOnly variant="ghost" size="sm" isDisabled aria-label="Triage"><Tag size={14} /></Button></span></Tooltip.Trigger>
                                    <Tooltip.Content>Requires Analyst+</Tooltip.Content>
                                  </Tooltip>
                                )}
                                  {f?.evidenceJson?.os ? (
                                    f?.evidenceJson?.os?.fixedBuild && f?.evidenceJson?.os?.fixedBuild !== "*" ? (
                                      canRemediate ? (
                                        <Tooltip>
                                        <Tooltip.Trigger><span className="inline-flex"><Button isIconOnly variant="ghost" size="sm" aria-label="Remediate KB…" onPress={() => { setKbPrompt(f); setKbInput(""); }}>
                                          <Package size={14} />
                                        </Button></span></Tooltip.Trigger>
                                        <Tooltip.Content>Remediate KB…</Tooltip.Content>
                                      </Tooltip>
                                      ) : (
                                        <Tooltip>
                                          <Tooltip.Trigger><span className="inline-flex" tabIndex={0}><Button isIconOnly variant="ghost" size="sm" isDisabled aria-label="OS upgrade"><ArrowUpCircle size={14} /></Button></span></Tooltip.Trigger>
                                          <Tooltip.Content>Requires Operator+</Tooltip.Content>
                                        </Tooltip>
                                      )
                                    ) : (
                                      <Tooltip>
                                        <Tooltip.Trigger><span className="inline-flex" tabIndex={0}><Button isIconOnly variant="ghost" size="sm" isDisabled aria-label="OS Upgrade"><ArrowUpCircle size={14} /></Button></span></Tooltip.Trigger>
                                        <Tooltip.Content>No patch available — this OS is end of life; no Windows update fixes this CVE. OS replacement or compensating controls required.</Tooltip.Content>
                                      </Tooltip>
                                    )
                                   ) : canRemediate ? (
                                   <Tooltip>
                                     <Tooltip.Trigger><span className="inline-flex"><Button isIconOnly variant="ghost" size="sm" aria-label="Remediate" onPress={() => handleRemediate(f)} isPending={remBusyId === f.id} isDisabled={remBusyId !== null}>
                                       <Wrench size={14} />
                                     </Button></span></Tooltip.Trigger>
                                     <Tooltip.Content>Remediate</Tooltip.Content>
                                   </Tooltip>
                                 ) : (
                                   <Tooltip>
                                    <Tooltip.Trigger><span className="inline-flex" tabIndex={0}><Button isIconOnly variant="ghost" size="sm" isDisabled aria-label="Remediate"><Wrench size={14} /></Button></span></Tooltip.Trigger>
                                    <Tooltip.Content>Requires Operator+</Tooltip.Content>
                                  </Tooltip>
                                 )}
                                 <Tooltip>
                                   <Tooltip.Trigger><span className="inline-flex"><Button isIconOnly variant="ghost" size="sm" aria-label="Evidence" onPress={() => openEvidence(f)} className="text-accent"><FileText size={14} /></Button></span></Tooltip.Trigger>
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
          <div className="text-2xs text-text-muted mono">Sorted {sortDescriptor ? `${sortDescriptor.column} ${sortDescriptor.direction === "descending" ? "desc" : "asc"}` : "KEV-first via server ORDER is_kev DESC, risk DESC, sla_due ASC"}</div>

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
                <span className="text-text-muted">SLA due: </span>
                {selSlaDue ? (
                  <span className={`px-1.5 py-0.5 rounded border ${selOverdue ? "bg-vermilion text-white border-vermilion" : "bg-[var(--bg-code)] text-text-muted border-border-default"}`}>
                    {selSlaDue.toLocaleDateString()} {selOverdue && "OVERDUE"}
                  </span>
                ) : (
                  <span className="text-text-muted">—</span>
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
                        <Link href="/remediations" className="text-accent hover:underline">…{String(lt.id).slice(-8)}</Link>
                        <Chip color={findingChipColor(lt.status)} variant="soft" size="sm">{humanStatus(lt.status)}</Chip>
                        <span className="text-text-secondary">{humanAction(lt.action)}</span>
                        <span className="text-text-muted">{lt.updatedAt ? new Date(lt.updatedAt).toLocaleString() : ""}</span>
                      </div>
                    ))
                  )}
                  {shouldShowVerifiedOpenNote(selected?.status, linkedTasks) && (
                    <div className="mono text-2xs text-text-secondary border border-border-default rounded px-2 py-1.5 bg-[var(--bg-code)]">task verified — requested version confirmed; finding stays open because the installed version is still affected</div>
                  )}
                </div>
              ) : null}
              <div className="flex gap-2 pt-1 flex-wrap">
                {canTriage ? (
                  <Button variant="primary" size="sm" onPress={() => selected && openTriageFor(selected)}><Tag size={14} className="shrink-0" />Triage</Button>
                ) : (
                  <Tooltip>
                    <Tooltip.Trigger><span className="inline-flex" tabIndex={0}><Button variant="primary" size="sm" isDisabled><Tag size={14} className="shrink-0" />Triage</Button></span></Tooltip.Trigger>
                    <Tooltip.Content>Requires Analyst+</Tooltip.Content>
                  </Tooltip>
                )}
                  {selected?.evidenceJson?.os ? (
                    selected?.evidenceJson?.os?.fixedBuild && selected?.evidenceJson?.os?.fixedBuild !== "*" ? (
                      canRemediate ? (
                        <Tooltip>
                          <Tooltip.Trigger><span className="inline-flex"><Button variant="secondary" size="sm" onPress={() => { if (selected) { setKbPrompt(selected); setKbInput(""); } }}><Package size={14} className="shrink-0" />Remediate KB…</Button></span></Tooltip.Trigger>
                          <Tooltip.Content>{`Remediate this OS CVE via a Windows update (KB) — installed build ${selected?.evidenceJson?.os?.fullBuild || "?"}, fixed in ${selected?.evidenceJson?.os?.fixedBuild || "?"}`}</Tooltip.Content>
                        </Tooltip>
                      ) : (
                        <Tooltip>
                          <Tooltip.Trigger><span className="inline-flex" tabIndex={0}><Button variant="secondary" size="sm" isDisabled><ArrowUpCircle size={14} className="shrink-0" />OS upgrade</Button></span></Tooltip.Trigger>
                          <Tooltip.Content>Requires Operator+</Tooltip.Content>
                        </Tooltip>
                      )
                    ) : (
                      <Tooltip>
                        <Tooltip.Trigger><span className="inline-flex" tabIndex={0}><Button variant="secondary" size="sm" isDisabled><ArrowUpCircle size={14} className="shrink-0" />OS Upgrade</Button></span></Tooltip.Trigger>
                        <Tooltip.Content>No patch available — this OS is end of life; no Windows update fixes this CVE. OS replacement or compensating controls required.</Tooltip.Content>
                      </Tooltip>
                    )
                  ) : canRemediate ? (
                    <Button variant="secondary" size="sm" onPress={() => selected && handleRemediate(selected)} isPending={!!selected && remBusyId === selected.id} isDisabled={remBusyId !== null}><Wrench size={14} className="shrink-0" />Remediate</Button>
                 ) : (
                   <Tooltip>
                    <Tooltip.Trigger><span className="inline-flex" tabIndex={0}><Button variant="secondary" size="sm" isDisabled><Wrench size={14} className="shrink-0" />Remediate</Button></span></Tooltip.Trigger>
                    <Tooltip.Content>Requires Operator+</Tooltip.Content>
                  </Tooltip>
                 )}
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
                    <div className="mono text-2xs text-text-muted mt-1">{triageReason.trim().length}/5 min</div>
                  </TextField>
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
                      <Button size="sm" variant="ghost" onPress={() => { setTriageSiblings([]); setTriageTarget(null); setTriageReason(""); }}>Keep this one only</Button>
                    </div>
                  </div>
                )}
                <div className="mono text-2xs text-text-muted">Audit: finding.triage will be written with hash-chain</div>
              </Modal.Body>
              <Modal.Footer>
                <Button variant="secondary" size="sm" onPress={() => { setTriageSiblings([]); setTriageTarget(null); }}>Cancel</Button>
                <Button variant="primary" size="sm" isPending={triageLoading} isDisabled={["dismissed", "risk_accepted"].includes(triageStatus) && triageReason.trim().length < 5} onPress={triageSiblings.length > 0 ? applyTriageToSiblings : handleTriage}>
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
                  <div className={`text-2xs mono mt-1 ${bulkReason.trim().length >= 5 ? "text-text-muted" : "text-vermilion"}`}>{bulkReason.trim().length}/5 min characters</div>
                </TextField>
                <div className="mono text-2xs text-text-muted">Audit: finding.triage (dismissed) will be written per finding with hash-chain</div>
              </Modal.Body>
              <Modal.Footer>
                <Button variant="secondary" size="sm" onPress={() => setBulkDismissOpen(false)}>Cancel</Button>
                <Button variant="primary" size="sm" isPending={bulkBusy} isDisabled={bulkReason.trim().length < 5 || !can("approve")} onPress={confirmBulkDismiss}>
                  {bulkBusy ? <span className="inline-flex items-center gap-1.5"><Spinner color="current" size="sm" />Dismiss {checked.size}</span> : <><EyeOff size={14} className="shrink-0" />Dismiss {checked.size}</>}
                </Button>
              </Modal.Footer>
            </Modal.Dialog>
          </Modal.Container>
        </Modal.Backdrop>

        {/* Footer */}
        <div className="flex items-center justify-between text-2xs text-text-muted mono">
          <span>{view === "flat" ? `Findings ${rowStart}–${rowEnd}` : `Rows ${rowStart}–${rowEnd}`} of {pagerTotal.toLocaleString()} · {serverTotal.toLocaleString()} findings (page {safePage}/{totalPages}){exhausted ? "" : " · more load as you page"}{truncated ? ` · showing first ${ACCUM_CAP.toLocaleString()} — refine filters to see the rest` : ""}</span>
        </div>

        {/* Evidence modal — per-finding before/after attestation payload */}
        <Modal.Backdrop isOpen={!!evTarget} onOpenChange={(open) => { if (!open) setEvTarget(null); }}>
          <Modal.Container>
            <Modal.Dialog aria-label="Finding evidence" className="sm:max-w-2xl">
              <Modal.CloseTrigger />
              <Modal.Header>
                <div>
                  <div className="font-semibold">Evidence — {evTarget?.vulnerability?.cveId ?? ""}</div>
                  <div className="text-xs text-text-muted">{deviceNameById[evTarget?.deviceId] || evTarget?.hostname || ""} · {humanStatus(evTarget?.status)}</div>
                </div>
              </Modal.Header>
              <Modal.Body>
                {evLoading && <div className="p-4 space-y-2">{[...Array(4)].map((_, i) => <Skeleton key={i} className="h-4 w-full" />)}</div>}
                {!evLoading && evMsg && <div className="mono text-xs text-text-muted">{evMsg}</div>}
                {/* Detection evidence: WHY this finding exists (build vs fix,
                    EOL, KEV due, aliases) — proves the finding is real even
                    when no remediation attestation has been recorded yet. */}
                {!evLoading && (() => {
                  const v = evTarget?.vulnerability || {};
                  const ev = (() => { try { return typeof evTarget?.evidenceJson === "string" ? JSON.parse(evTarget.evidenceJson) : (evTarget?.evidenceJson || {}); } catch { return {}; } })();
                  const swName = ev?.software?.name || ev?.priorEvidence?.pkg || ev?.priorEvidence?.name || ev?.pkg || ev?.package || null;
                  // Installed/fixed span the trivy shape ({pkg,installed,fixed}),
                  // the alias-correlation shape ({software:{name,version,installed,
                  // fixed},fixedVersion}) and the generic {version,fixedVersion} rows.
                  const swInstalled = ev?.software?.installed || ev?.software?.version || ev?.installed || ev?.version || null;
                  const swFixed = ev?.software?.fixed || ev?.software?.fixedVersion || ev?.fixed || ev?.fixedVersion || v?.fixedVersion || null;
                  const osCpe = ev?.os?.cpe || null;
                  const fullBuild = ev?.os?.fullBuild || null;
                  const fixedBuild = ev?.os?.fixedBuild || null;
                  // EOL lifecycle notes from the detector ({lifecycle:{state,
                  // eolDate,daysSinceEol}} — lifecycle-sync.ts detectEol).
                  // Parity with the drawer OS-evidence lifecycle row: device
                  // relation first (lifecycleState/daysSinceEol ride the
                  // findings payload), detector evidenceJson.lifecycle fallback.
                  const lc = ev?.lifecycle && typeof ev.lifecycle === "object" ? ev.lifecycle : null;
                  const lifecycleText = formatDeviceLifecycle({
                    state: (evTarget as any)?.device?.lifecycleState ?? lc?.state,
                    daysSinceEol: (evTarget as any)?.device?.daysSinceEol ?? lc?.daysSinceEol,
                    eolDate: lc?.eolDate,
                  });
                  const kevDue = v?.kevDueDate || null;
                  const matchedAlias = ev?.matchedAlias === true;
                  const scannerSev = ev?.trivy?.severity || ev?.severity || null;
                  // Scanner method: open trivy rows carry {scanner:'trivy',...};
                  // scanner-resolved rows carry {method:'scanner-absent',
                  // priorEvidence} (inventory routes scanner-absence resolver).
                  const scanner = typeof ev?.scanner === "string" ? ev.scanner : null;
                  const scanMethod = typeof ev?.method === "string" ? ev.method : null;
                  const prior = ev?.priorEvidence && typeof ev.priorEvidence === "object" ? ev.priorEvidence : null;
                  const priorPkg = prior ? (prior?.software?.name || prior?.pkg || prior?.package || null) : null;
                  const priorVer = prior ? (prior?.software?.version || prior?.installed || prior?.version || null) : null;
                  const rows: Array<[string, React.ReactNode]> = [];
                  if (osCpe) rows.push(["OS", <span key="os" className="mono text-xs font-medium text-text-primary">{osCpe}</span>]);
                  if (fullBuild) rows.push(["Installed build", <span key="fb" className="mono text-xs">{fullBuild}</span>]);
                  if (fixedBuild) rows.push(["Fixed in", <span key="fx" className="mono text-xs">{fixedBuild && fixedBuild !== "*" ? fixedBuild : "no patch published (end of life)"}</span>]);
                  if (swName) rows.push(["Package", <span key="pkg" className="mono text-xs">{swName}</span>]);
                  if (swInstalled) rows.push(["Installed", <span key="ins" className="mono text-xs">{String(swInstalled)}</span>]);
                  if (swFixed) rows.push(["Fixed", <span key="fix" className="mono text-xs">{String(swFixed)}</span>]);
                  if (lifecycleText && lifecycleText !== "unknown") rows.push(["Lifecycle", <span key="eol" className="mono text-xs text-text-primary">{lifecycleText}</span>]);
                  if (kevDue) rows.push(["KEV due", <span key="kev" className="mono text-xs text-danger">{new Date(kevDue).toLocaleDateString()}</span>]);
                  if (scanner || scanMethod) rows.push(["Scanner", <span key="scan" className="mono text-xs">{[scanner, scanMethod].filter(Boolean).join(" · ")}{priorPkg ? ` (prior: ${priorPkg}${priorVer ? ` ${priorVer}` : ""})` : ""}</span>]);
                  if (scannerSev) rows.push(["Scanner severity", <span key="ssev" className="mono text-xs">{String(scannerSev)} (scanner scale — platform risk above may differ)</span>]);
                  if (matchedAlias) rows.push(["Match", <span key="wm" className="mono text-xs text-warning">weak match — confirm before remediating</span>]);
                  if (!rows.length) return null;
                  return (
                    <div className="mb-3 border border-border-default rounded p-2.5 space-y-1">
                      <div className="text-2xs font-mono uppercase tracking-wide text-text-muted">Detection evidence</div>
                      {rows.map(([k, val]) => (
                        <div key={k} className="flex items-center justify-between gap-3 text-xs">
                          <span className="text-text-muted">{k}</span>
                          {val}
                        </div>
                      ))}
                    </div>
                  );
                })()}
                {!evLoading && evData && (
                  <EvidenceDiff
                    preJson={evData?.preJson || evData?.pre}
                    postJson={evData?.postJson || evData?.post}
                    attestationSig={evData?.attestationSig || evData?.attestation}
                  />
                )}
              </Modal.Body>
              <Modal.Footer>
                <Button variant="secondary" size="sm" onPress={() => setEvTarget(null)}>Close</Button>
              </Modal.Footer>
            </Modal.Dialog>
          </Modal.Container>
        </Modal.Backdrop>

        {/* Row-action toast (drawer has its own inline message) */}
        <PopupToast message={remMsg} onClose={() => setRemMsg("")} />

        {/* OS finding KB prompt: auto-fetches the KB number for the CVE from
            NVD (server kb-lookup) and pre-fills it — operator just confirms.
            Server stamps msuUrl/msuSha256 if the KB is catalogued. */}
        <Modal.Backdrop isOpen={!!kbPrompt} onOpenChange={(open) => { if (!open) setKbPrompt(null); }}>
          <Modal.Container>
            <Modal.Dialog aria-label="Remediate OS CVE via KB" className="sm:max-w-md">
              <Modal.CloseTrigger />
              <Modal.Header>
                <Modal.Heading>Remediate {kbPrompt?.vulnerability?.cveId} via KB update</Modal.Heading>
              </Modal.Header>
              <Modal.Body>
              <div className="text-2xs text-text-secondary">
                Installed build: {kbPrompt?.evidenceJson?.os?.fullBuild || "?"} · fixed in: {kbPrompt?.evidenceJson?.os?.fixedBuild || "?"}
              </div>
              <div>
                <span className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">KB article number(s) *</span>
                {kbLookup.loading ? (
                  <div className="mono text-xs text-text-muted py-1.5 flex items-center gap-2"><Spinner size="sm" />Looking up the KB for {kbPrompt?.vulnerability?.cveId}…</div>
                ) : kbLookup.kbs.length > 0 ? (
                  <div className="space-y-1">
                    {/* Ranked list: the KB matching THIS host's OS/arch first.
                        Checkboxes enable multi-select (e.g. rollup + SSU); the
                        best match is pre-selected. */}
                    <div className="flex items-center justify-between gap-2 text-2xs mono text-text-muted">
                      <span>{kbShowAll ? `${kbLookup.kbs.length} KB(s) published for this CVE` : `${kbVisibleKbs.length} of ${kbLookup.kbs.length} compatible — ranked for this host`}</span>
                      <span className="flex shrink-0 gap-1.5">
                        {kbHiddenCount > 0 && (
                          <Button variant="ghost" size="sm" className="h-auto px-1 underline" type="button" onPress={() => setKbShowAll(v => !v)}>{kbShowAll ? "compatible only" : `show all ${kbLookup.kbs.length}`}</Button>
                        )}
                        <Button variant="ghost" size="sm" className="h-auto px-1 underline" type="button" onPress={() => setKbSelected(new Set())}>clear</Button>
                      </span>
                    </div>
                    {/* Deployability at a glance (live E2E: operators created tasks
                        for KBs that could never dispatch — the gate refused them
                        409 after review). Cached = on this server, ready to go. */}
                    {(() => {
                      const mapped = kbLookup.catalogued.filter((k: string) => kbLookup.kbs.includes(k));
                      return mapped.length ? (
                        <Alert status="success">
                          <Alert.Indicator />
                          <Alert.Content>
                            <Alert.Title>{mapped.length} of {kbLookup.kbs.length} mapped KB(s) cached</Alert.Title>
                            <Alert.Description>KB{mapped.join(", KB")} — dispatchable now.</Alert.Description>
                          </Alert.Content>
                        </Alert>
                      ) : (
                        <Alert status="warning">
                          <Alert.Indicator />
                          <Alert.Content>
                            <Alert.Title>0 of {kbLookup.kbs.length} mapped KBs cached</Alert.Title>
                            <Alert.Description>Dispatch will be refused until an MSU is cached.</Alert.Description>
                          </Alert.Content>
                        </Alert>
                      );
                    })()}
                    {/* No host-specific recommendation: the ranked row carries
                        the "recommended" badge and is pre-selected instead. */}
                    {!kbLookup.bestKb && (
                      <div className="text-2xs mono text-text-muted">No host-specific recommendation — pick the KB matching this host&apos;s OS/arch.</div>
                    )}
                    {(() => {
                      const notCached = [...kbSelected].filter((k) => !kbLookup.catalogued.includes(k));
                      if (!notCached.length) return null;
                      const anchor = notCached[0] || kbLookup.bestKb || kbVisibleKbs[0] || kbLookup.kbs[0];
                      if (!anchor) return null;
                      return (
                        <Alert status="warning">
                          <Alert.Indicator />
                          <Alert.Content>
                            <Alert.Title>Not deployable yet{notCached.length > 1 ? ` (${notCached.length} selected)` : ""} — KB{anchor} has no cached MSU</Alert.Title>
                            <Alert.Description>
                              Fetch it, upload the .msu, or drop the file in agent/dist/msu/ with its sha256 in msu-catalog.json — then re-dispatch.
                            </Alert.Description>
                            {/* MSU auto-fetch (Operator+): live progress, manual
                                upload for air-gapped servers, or a pasted
                                direct link (learned for one-click next time).
                                The server verifies Authenticode fail-closed. */}
                            {canRemediate && notCached.map((kb) => {
                              const st = kbFetch[kb];
                              const showUpload = kbShowUpload[kb] || st?.status === "error";
                              const busy = st?.status === "downloading" || st?.status === "verifying" || st?.status === "uploading";
                              return (
                                <div key={kb} className="mt-2 flex flex-col gap-1.5 border-t border-border-default pt-2">
                                  <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                                    <span className="mono font-medium">KB{kb}</span>
                                    {(!st || st.status === "idle") && (
                                      <Button variant="secondary" size="sm" type="button" onPress={() => startKbFetch(kb)}>Fetch from Microsoft</Button>
                                    )}
                                    {st?.status === "ready" && (
                                      <>
                                        <Chip color="success" size="sm">Ready for dispatch</Chip>
                                        {kbPasteUsed[kb] && <span>link saved — next Fetch is one-click</span>}
                                      </>
                                    )}
                                    {st?.status === "error" && st.error && (
                                      <span>{st.error}</span>
                                    )}
                                    {(!st || st.status === "idle" || st.status === "error") && (
                                      <>
                                        <Button variant="ghost" size="sm" className="h-auto px-1 underline" type="button" onPress={() => setKbShowUpload((m) => ({ ...m, [kb]: !m[kb] }))}>
                                          {showUpload ? "hide upload" : "Upload MSU instead"}
                                        </Button>
                                        <Button variant="ghost" size="sm" className="h-auto px-1 underline" type="button" onPress={() => setKbShowPaste((m) => ({ ...m, [kb]: !m[kb] }))}>
                                          {kbShowPaste[kb] ? "hide link" : "paste direct link"}
                                        </Button>
                                      </>
                                    )}
                                  </div>
                                  {busy && (
                                    <div className="flex flex-col gap-1">
                                      <span className="inline-flex items-center gap-1.5">
                                        {(st.percent == null || st.status !== "downloading") && <Spinner size="sm" />}
                                        {st.status === "verifying"
                                          ? "Verifying checksum & indexing…"
                                          : st.status === "uploading"
                                            ? "Uploading…"
                                            : st.percent != null
                                              ? `Downloading from Microsoft Catalog… (${st.percent}%)`
                                              : "Downloading from Microsoft Catalog…"}
                                        {st.bytes > 0 && <span>({(st.bytes / 1048576).toFixed(1)} MB)</span>}
                                      </span>
                                      <ProgressBar
                                        aria-label={st.status === "downloading" && st.percent != null ? `MSU download progress KB${kb}` : `MSU ${st.status} KB${kb}`}
                                        value={st.status === "downloading" && st.percent != null ? st.percent : 0}
                                        isIndeterminate={st.status !== "downloading" || st.percent == null}
                                        size="sm"
                                        className="w-full max-w-56"
                                      >
                                        <ProgressBar.Track>
                                          <ProgressBar.Fill />
                                        </ProgressBar.Track>
                                      </ProgressBar>
                                    </div>
                                  )}
                                {kbShowPaste[kb] && (!st || st.status === "idle" || st.status === "error") && (
                                  <div className="flex flex-col gap-1">
                                    <span>
                                      <HeroUILink href={`https://www.catalog.update.microsoft.com/Search.aspx?q=KB${kb}`} target="_blank" rel="noreferrer" className="underline">
                                        Open the catalog search for KB{kb}
                                        <HeroUILink.Icon />
                                      </HeroUILink>
                                      {" "}→ Download → copy the direct .msu link → paste it here. Verified links are saved for one-click next time.
                                    </span>
                                    <span className="flex items-center gap-2">
                                      <TextField value={kbPasteUrl[kb] || ""} onChange={(v) => setKbPasteUrl((m) => ({ ...m, [kb]: String(v) }))} aria-label={`Direct .msu link for KB${kb}`} className="flex-1">
                                        <Input placeholder="https://download.windowsupdate.com/…/file.msu" className="mono text-xs" />
                                      </TextField>
                                      <Button
                                        variant="secondary"
                                        size="sm"
                                        className="h-auto px-2 py-0.5"
                                        type="button"
                                        isDisabled={!(kbPasteUrl[kb] || "").trim() || st?.status === "downloading" || st?.status === "verifying" || st?.status === "uploading"}
                                        onPress={() => startKbFetch(kb, kbPasteUrl[kb])}
                                      >
                                        Fetch link
                                      </Button>
                                    </span>
                                  </div>
                                )}
                                {showUpload && (!st || st.status === "idle" || st.status === "error") && (
                                  <div className="normal-case">
                                    <div
                                      role="button"
                                      tabIndex={0}
                                      aria-label={`Drop the KB${kb} .msu file here, or activate to browse`}
                                      className={`flex items-center justify-center gap-2 rounded-md border border-dashed px-3 py-2.5 text-text-secondary transition-colors ${kbDragOver[kb] ? "border-accent bg-accent/10 text-text-primary" : "border-border-default hover:border-accent"}`}
                                      onDragOver={(e) => { e.preventDefault(); setKbDragOver((m) => ({ ...m, [kb]: true })); }}
                                      onDragLeave={() => setKbDragOver((m) => ({ ...m, [kb]: false }))}
                                      onDrop={(e) => {
                                        e.preventDefault();
                                        setKbDragOver((m) => ({ ...m, [kb]: false }));
                                        const f = e.dataTransfer.files?.[0];
                                        if (!f) return;
                                        if (!/\.msu$/i.test(f.name)) {
                                          setKbUploadMsg((m) => ({ ...m, [kb]: `Expected an .msu file, got "${f.name.slice(0, 60)}".` }));
                                          return;
                                        }
                                        uploadKbMsu(kb, f);
                                      }}
                                      onClick={(e) => { (e.currentTarget.querySelector('input[type="file"]') as HTMLInputElement | null)?.click(); }}
                                      onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); (e.currentTarget.querySelector('input[type="file"]') as HTMLInputElement | null)?.click(); } }}
                                    >
                                      <Package size={14} className="shrink-0" />
                                      <span>Drag & drop the .msu here, or <span className="underline">browse</span></span>
                                      <input
                                        type="file"
                                        accept=".msu"
                                        tabIndex={-1}
                                        className="hidden"
                                        onClick={(e) => e.stopPropagation()}
                                        onChange={(e) => {
                                          const f = e.target.files?.[0];
                                          e.target.value = "";
                                          if (f) uploadKbMsu(kb, f);
                                        }}
                                      />
                                    </div>
                                    {kbUploadMsg[kb] && <span className="text-vermilion">{kbUploadMsg[kb]}</span>}
                                  </div>
                                )}
                                {kbUploadMsg[kb] && !showUpload && <span className="text-vermilion normal-case">{kbUploadMsg[kb]}</span>}
                              </div>
                            );
                          })}
                          </Alert.Content>
                        </Alert>
                      );
                    })()}
                    {kbVisibleKbs.map((k) => {
                      const art = (kbLookup.articles || []).find((a: any) => a.kb === k);
                      const isBest = art?.match === "best";
                      const compat = kbIsCompatible(k);
                      const cat = kbLookup.catalogued.includes(k);
                      const isChecked = kbSelected.has(k);
                      return (
                        <span
                          key={k}
                          onClick={(e) => {
                            // Row click toggles (the cursor-pointer promises it);
                            // clicks inside the checkbox label are left to label
                            // activation so the selection doesn't toggle twice.
                            if ((e.target as HTMLElement).closest?.("label")) return;
                            setKbSelected(s => { const n = new Set(s); if (n.has(k)) n.delete(k); else n.add(k); return n; });
                          }}
                          className={`flex items-start gap-2 mono text-xs px-2.5 py-1.5 rounded-md border cursor-pointer ${isChecked ? "border-accent bg-[var(--bg-code)] text-text-primary" : "border-border-default text-text-secondary hover:border-accent"} ${!compat ? "opacity-60" : ""}`}>
                          <Checkbox
                            aria-label={`Select KB${k}`}
                            isSelected={isChecked}
                            onChange={() => setKbSelected(s => { const n = new Set(s); if (n.has(k)) n.delete(k); else n.add(k); return n; })}
                          >
                            <Checkbox.Content>
                              <Checkbox.Control>
                                <Checkbox.Indicator />
                              </Checkbox.Control>
                            </Checkbox.Content>
                          </Checkbox>
                          <span className="min-w-0 flex-1">
                            <span className="flex flex-wrap items-center gap-1.5">
                              <span className="text-text-primary">KB{k}</span>
                              {/* color="accent": valid HeroUI v3 Chip color → brand --accent (globals.css). */}
                              {isBest && <Chip color="accent" size="sm">recommended for this host</Chip>}
                              {!compat && <Chip size="sm">not matched to this host</Chip>}
                              {cat && <Chip color="success" size="sm">✓ installable</Chip>}
                              {art?.rebootRequired === true && <Chip color="warning" size="sm">reboot required</Chip>}
                            </span>
                            {art?.product && <span className="block text-2xs text-text-muted truncate">{art.product}</span>}
                            <span className="block text-2xs text-text-muted">{kbSizeLine(art) ?? (cat ? "installable — cached MSU" : "size unknown")}</span>
                          </span>
                        </span>
                      );
                    })}
                  </div>
                ) : (
                  <>
                    {kbLookup.source === "error" && (
                      <div className="mono text-2xs text-vermilion mb-1">KB lookup failed (network/API) — type the KB manually.</div>
                    )}
                    <TextField value={kbInput} onChange={setKbInput} autoFocus>
                      <Input
                        placeholder="No KB found automatically — type manually"
                        className="mono text-xs"
                      />
                    </TextField>
                  </>
                )}
              {kbLookup.kbs.length > 0 && !kbLookup.loading && kbInput && !kbLookup.kbs.includes(kbInput.replace(/^kb/i, "")) && (
                  <div className="mono text-2xs text-text-muted mt-1">custom: {kbInput}</div>
                )}
                <div className="text-2xs mono mt-1 text-text-muted">
                  {kbLookup.source === "msrc" ? "KB list from Microsoft Security Update Guide (MSRC)" : kbLookup.source === "nvd-reference" ? "KB extracted from NVD references" : kbLookup.source === "nvd-description" ? "KB extracted from NVD description" : kbLookup.kbs.length === 0 ? "No KB found for this CVE" : ""}
                </div>
              </div>
              </Modal.Body>
              <Modal.Footer>
                <Button variant="secondary" size="sm" onPress={() => setKbPrompt(null)}>Cancel</Button>
                {kbLookup.kbs.length > 0 ? (
                  <Button variant="primary" size="sm" isDisabled={kbSelected.size === 0} onPress={() => { const f = kbPrompt; const kbs = [...kbSelected]; setKbPrompt(null); if (kbs.length) handleRemediateMulti(f, kbs); }}>
                    <Check size={14} className="shrink-0" />Create {kbSelected.size > 1 ? `${kbSelected.size} tasks` : "task"}
                  </Button>
                ) : (
                  <Button variant="primary" size="sm" isDisabled={!kbInput.trim()} onPress={() => { const f = kbPrompt; setKbPrompt(null); handleRemediate(f, kbInput.trim()); }}><Check size={14} className="shrink-0" />Create task</Button>
                )}
              </Modal.Footer>
            </Modal.Dialog>
          </Modal.Container>
        </Modal.Backdrop>
      </Content>
    </Shell>
  );
}
