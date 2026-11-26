"use client";
// Posture page - the configuration-hardening counterpart of the Findings
// page: fleet-wide latest-audit findings (Lynis / Apotrope), device scores,
// and the POSTURE-OWN remediation workflow (proposed -> approved -> applied
// -> verified by re-audit). Deliberately separate from the CVE remediation
// pipeline; catalog scripts are platform-reviewed, never auditor-pasted.
// NOTE: keep every user-visible string ASCII - consoles and editors on this
// machine mangle non-ASCII (mojibake), and PS5.1 edits double-encode it.
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import Link from "next/link";
import { Alert, Chip, CloseButton, SearchField, Label, Select, ListBox, ScrollShadow, Table } from "@heroui/react";
import { Shell, PageHeader, Content } from "../../components/shell";
import { Card, Button } from "../../components/ui";
import { Pager } from "../../components/pager";
import { fmtDateTime, timeAgo } from "../../components/format";
import { useCapability } from "../../components/rbac";
import { fetchApi, fetchRaw } from "../../components/api";


/**
 * FE-010 / FE-007: the name a screen reader announces for a row action.
 *
 * Every row of the posture tables offered a bare "Remediate" / "Approve" /
 * "Reject" — the same word on every row of a fleet-wide table, which is
 * indistinguishable from having no name at all. The subject (the check and the
 * host) is what tells one row's control from the next, so it goes into the
 * name rather than being left to the sighted reader's eye.
 */
const rowActionLabel = (action: string, subject: string): string =>
  subject ? `${action} ${subject}` : action;

function gradeChipColor(grade: string): any {
  switch (grade) {
    case "A": return "success";
    case "B": return "accent";
    case "C": return "warning";
    case "D": return "warning";
    case "F": return "danger";
    default: return "default";
  }
}

function sevChip(status: string) {
  return status === "fail"
    ? <Chip color="danger" variant="soft" size="sm" className="uppercase shrink-0">fail</Chip>
    : <Chip color="warning" variant="soft" size="sm" className="uppercase shrink-0">warn</Chip>;
}

function remChip(status: string | null) {
  if (!status) return <Chip color="default" variant="soft" size="sm" className="shrink-0">no action</Chip>;
  const map: Record<string, { color: any; label: string }> = {
    proposed: { color: "warning", label: "proposed" },
    approved: { color: "accent", label: "approved" },
    dispatched: { color: "accent", label: "dispatched" },
    applied: { color: "accent", label: "applied" },
    verify_pending: { color: "warning", label: "verify pending" },
    verified: { color: "success", label: "verified" },
    failed: { color: "danger", label: "failed" },
    rejected: { color: "default", label: "rejected" },
  };
  const m = map[status] || { color: "default" as const, label: status };
  return <Chip color={m.color} variant="soft" size="sm" className="shrink-0">{m.label}</Chip>;
}

function serverMsg(j: any, fallback: string): string {
  if (j && typeof j.conflict === "string" && j.conflict.trim()) return j.conflict;
  if (j && typeof j.error === "string" && j.error.trim()) return j.error;
  if (j && j.error !== undefined && j.error !== null) {
    try {
      return JSON.stringify(j.error);
    } catch {
      return fallback;
    }
  }
  return fallback;
}

/* ── Explicit request + action state (FE-C008) ────────────────────────────
   The page used to keep `loadError: string` + four empty arrays and a
   `statusMsg: string`, which made three different things indistinguishable:
   "not asked yet", "asked and empty", and "asked and failed" all rendered the
   SAME copy, and every action result - a completed audit and a 500 alike -
   painted one hard-coded `status="accent"` alert. Both are now discriminated
   values that the render branches on, so the reader can tell them apart. */

type LoadState =
  /** First paint, nothing has come back yet: show a busy region, NOT empty copy. */
  | { phase: "loading" }
  /** A later load (poll / page change / Refresh) with rows already on screen. */
  | { phase: "refreshing" }
  | { phase: "ready" }
  | { phase: "error"; message: string };

/** An action outcome carries its own severity; the render never guesses it. */
type ActionResult = { status: "success" | "warning" | "danger"; message: string };

const LOAD_FAILED_MSG = "Failed to load posture data. Check the API and retry.";

export default function PosturePage() {
  // The one gate, and the one sentence, from PERM_MAP. This used to be
  // `is(...["SuperAdmin","TenantAdmin","Analyst","Operator"])` — a hand-written
  // second copy of the backend's own WRITE_ROLES list, the same four-role
  // array the nav carried — plus a hand-written "requires Operator+" beside
  // every refused control, which named the WRONG minimum for the only two
  // roles that could ever read it: an Analyst may act here (every POST this
  // page makes is a plain write-gated POST), so the copy would have told an
  // Auditor that an Operator is needed when an Analyst is enough. `reason` is
  // "" while the action is allowed, so the refusal sentence can never be
  // drawn beside a control the current role may actually use.
  const postureRemediate = useCapability("posture_remediate");
  const canAct = postureRemediate.allowed;
  const [devices, setDevices] = useState<any[]>([]);
  const [skippedHosts, setSkippedHosts] = useState<any[]>([]);
  const [findings, setFindings] = useState<any[]>([]);
  const [rems, setRems] = useState<any[]>([]);
  // `loadedOnceRef` is what separates "still waiting for the FIRST answer"
  // from "refreshing behind rows the operator is already reading" - a plain
  // state read would be a stale closure inside the poll effect.
  const loadedOnceRef = useRef(false);
  const [loadState, setLoadState] = useState<LoadState>({ phase: "loading" });
  const [actionResult, setActionResult] = useState<ActionResult | null>(null);
  // The result alert is sticky so a row action at the bottom of the page is
  // visible, but a permanent pin covers the tables' own sticky headers. Clear
  // it after a few seconds (and offer a close control below).
  useEffect(() => {
    if (!actionResult) return;
    const t = setTimeout(() => setActionResult(null), 8000);
    return () => clearTimeout(t);
  }, [actionResult]);
  const [q, setQ] = useState("");
  const [qInput, setQInput] = useState("");
  const [sevFilter, setSevFilter] = useState("All");
  const [busy, setBusy] = useState("");
  const [reloadKey, setReloadKey] = useState(0);
  // Server total from the /posture/findings envelope (single server-paged
  // path, fix #12): the endpoint ALWAYS returns `total`, so this is a plain
  // number (no null dual-mode). The pager reads it whenever no client filter
  // is active; see the fetch below for why filtering keeps a wide window.
  const [serverTotal, setServerTotal] = useState(0);
  const [remError, setRemError] = useState("");
  // Findings pagination (Findings-page design: shared Pager BELOW the card).
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  // Latest busy value for the polling tick (the interval closure would
  // otherwise capture a stale value and poll mid-action).
  const busyRef = useRef("");
  useEffect(() => { busyRef.current = busy; }, [busy]);
  // Search scroll lock: typing/clearing the search must not move the page
  // scrollbar or the inner table scroll (same pattern as Findings/Devices).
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
  }, [page, pageSize, q, findings.length]);

  // Single server-paged path (fix #12): the fetch always sends page/pageSize
  // and the pager always reads the server `total` when unfiltered. The ONLY
  // exception is an active search/severity filter: /posture/findings has no
  // ?q filter (backend stream owns adding one), so filtering a 20-row server
  // slice would only search the current page. While filtered we fetch the
  // wide window (page=1, pageSize=500) once and page client-side over the
  // filtered set — intentional and documented, not a silent second mode.
  // (DEFERRED full removal: needs backend ?q/?status support.)
  const filterActive = q.trim() !== "" || sevFilter !== "All";
  const fetchPage = filterActive ? 1 : page;
  const fetchSize = filterActive ? 500 : pageSize;

  useEffect(() => {
    const ctrl = new AbortController();
    const sig = ctrl.signal;
    // A refresh must never blank the cards, so the phase depends on whether an
    // answer has EVER landed - a ref, not a state read, because the poll effect
    // must not close over a render-time value.
    setLoadState(loadedOnceRef.current ? { phase: "refreshing" } : { phase: "loading" });
    setRemError("");
    fetchApi(`/posture/findings?page=${fetchPage}&pageSize=${fetchSize}`, { signal: sig })
      .then((d) => {
            if (sig.aborted) return;
            setDevices(d.devices || []);
            setSkippedHosts(d.skippedHosts || []);
            setFindings(d.findings || []);
            // The endpoint always returns `total` (0 on the empty fallback).
            if (typeof d.total === "number" && Number.isFinite(d.total)) {
              setServerTotal(d.total);
            } else {
              setServerTotal((d.findings || []).length);
            }
            loadedOnceRef.current = true;
            setLoadState({ phase: "ready" });
          })
      // Keep the last-known rows on failure: the danger Alert says the data is
      // stale, and blanking the cards would throw away the operator's context.
      .catch((e: any) => { if (sig.aborted || e?.name === "AbortError") return; setLoadState({ phase: "error", message: LOAD_FAILED_MSG }); });
    fetchApi(`/posture/remediations`, { signal: sig })
      .then((d) => { if (sig.aborted) return; setRems(d.remediations || []); setRemError(""); })
      // Keep previous rows on failure - the card stays useful and the
      // Alert below offers a Retry.
      .catch((e: any) => { if (sig.aborted || e?.name === "AbortError") return; setRemError("Failed to load remediation activity. Showing last known rows."); });
    // Poll every 30s; skip the tick while an action is in flight.
    const t = setInterval(() => {
      if (busyRef.current) return;
      setReloadKey((k) => k + 1);
    }, 30000);
    return () => { ctrl.abort(); clearInterval(t); };
  }, [reloadKey, fetchPage, fetchSize]);

  // Evidence line for a remediation row: verified -> the proving audit;
  // failed/rejected -> the reason or command output excerpt.
  const evidenceLine = (r: any): string | null => {
    if (!r) return null;
    if (r.status === "verified") {
      return r.verifiedAuditId ? `evidence: audit ${String(r.verifiedAuditId).slice(-8)} (${timeAgo(r.updatedAt)})` : `verified (${timeAgo(r.updatedAt)})`;
    }
    if (r.status === "failed") {
      let excerpt = "command failed";
      try {
        const rj = typeof r.resultJson === "string" ? JSON.parse(r.resultJson) : r.resultJson;
        if (rj?.stdout) excerpt = String(rj.stdout).slice(0, 140);
      } catch {}
      return excerpt;
    }
    if (r.status === "rejected") {
      try {
        const rj = typeof r.resultJson === "string" ? JSON.parse(r.resultJson) : r.resultJson;
        if (rj?.rejectReason) return `rejected: ${String(rj.rejectReason).slice(0, 120)}`;
      } catch {}
      return null;
    }
    return timeAgo(r.updatedAt);
  };

  const requestAudit = async (deviceId: string, hostname: string) => {
    setBusy(`audit:${deviceId}`);
    try {
      // fetchRaw: conflict responses carry extra fields serverMsg() reads.
      const res = await fetchRaw(`/posture/devices/${deviceId}/audit-request`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{}",
      });
      const j = await res.json().catch(() => ({}));
      if (!res.ok) {
        setActionResult({ status: "danger", message: `Audit request failed: ${serverMsg(j, "unknown error")}` });
      } else if (j.duplicate) {
        // Accepted, but nothing was queued: a warning, not a success.
        setActionResult({ status: "warning", message: `An audit is already in progress on ${hostname}.` });
      } else {
        setActionResult({ status: "success", message: `Audit requested on ${hostname} - scores update when it completes.` });
      }
    } catch {
      setActionResult({ status: "danger", message: "Audit request failed: network error." });
    } finally {
      setBusy("");
    }
  };

  const proposeRemediation = async (deviceId: string, checkId: string) => {
    setBusy(`rem:${deviceId}:${checkId}`);
    try {
      const res = await fetchRaw(`/posture/devices/${deviceId}/remediations`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ checkId }),
      });
      const j = await res.json().catch(() => ({}));
      if (!res.ok) {
        setActionResult({ status: "danger", message: `Remediation proposal failed: ${serverMsg(j, "unknown error")}` });
      } else {
        setActionResult({ status: "success", message: `Proposed ${checkId} - approve it to dispatch the reviewed change.` });
        setReloadKey((k) => k + 1);
      }
    } catch {
      setActionResult({ status: "danger", message: "Remediation proposal failed: network error." });
    } finally {
      setBusy("");
    }
  };

  const approve = async (remId: string) => {
    setBusy(`appr:${remId}`);
    try {
      const res = await fetchRaw(`/posture/remediations/${remId}/approve`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{}",
      });
      const j = await res.json().catch(() => ({}));
      if (!res.ok) {
        setActionResult({ status: "danger", message: `Approve failed: ${serverMsg(j, "unknown error")}` });
      } else {
        setActionResult({ status: "success", message: "Approved - the change dispatches on the agent's next heartbeat and is verified by the next audit." });
        setReloadKey((k) => k + 1);
      }
    } catch {
      setActionResult({ status: "danger", message: "Approve failed: network error." });
    } finally {
      setBusy("");
    }
  };

  const reject = async (remId: string) => {
    setBusy(`rej:${remId}`);
    try {
      const res = await fetchRaw(`/posture/remediations/${remId}/reject`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ reason: "Rejected by operator from the Posture page" }),
      });
      if (!res.ok) {
        const j = await res.json().catch(() => ({}));
        setActionResult({ status: "danger", message: `Reject failed: ${serverMsg(j, "unknown error")}` });
      } else {
        setActionResult({ status: "success", message: "Rejected." });
        setReloadKey((k) => k + 1);
      }
    } catch {
      setActionResult({ status: "danger", message: "Reject failed: network error." });
    } finally {
      setBusy("");
    }
  };

  const filtered = useMemo(() => findings.filter((f) => {
    if (sevFilter !== "All" && f.status !== sevFilter.toLowerCase()) return false;
    if (q.trim()) {
      const needle = q.trim().toLowerCase();
      const hay = `${f.checkId} ${f.title} ${f.hostname} ${f.cisId || ""}`.toLowerCase();
      if (!hay.includes(needle)) return false;
    }
    return true;
  }), [findings, sevFilter, q]);

  // Pagination: the server total drives the pager whenever no client filter
  // is active (the fetch already asked for this page); while filtering, page
  // client-side over the wide-window filtered set. Page resets on filter
  // changes and clamps when the set shrinks.
  useEffect(() => { setPage(1); }, [q, sevFilter, pageSize]);
  const serverPaged = !filterActive;
  const displayTotal = serverPaged ? serverTotal : filtered.length;
  const totalPages = Math.max(1, Math.ceil(displayTotal / pageSize));
  const safePage = Math.min(Math.max(1, page), totalPages);
  const paged = serverPaged ? filtered : filtered.slice((safePage - 1) * pageSize, safePage * pageSize);

  // Request state, resolved to the one thing each card body has to decide:
  // are we still waiting, or do we have an answer (rows or a real empty)?
  // "Not asked yet", "empty" and "failed" are three different reads, and the
  // page used to answer all three with the same sentence.
  const hasAnyRows = devices.length > 0 || skippedHosts.length > 0 || findings.length > 0;
  const loadError = loadState.phase === "error" ? loadState.message : "";
  // A refresh with nothing on screen yet is still a first load; a refresh
  // behind rows is not, and must not blank them.
  const pendingFirstLoad = loadState.phase === "loading" || (loadState.phase === "refreshing" && !hasAnyRows);
  const showEmptyHosts = !pendingFirstLoad && devices.length === 0 && skippedHosts.length === 0;
  const showEmptyRems = !pendingFirstLoad && rems.length === 0;

  return (
    <Shell active="/posture">
      <PageHeader
        title="Posture"
        subtitle="Configuration hardening across the fleet - Lynis (Linux) and Apotrope (Windows) audits, remediated in their own workflow and verified by re-audit"
        actions={
          <Button variant="secondary" size="sm" onClick={() => setReloadKey((k) => k + 1)}>
            Refresh
          </Button>
        }
      />
      <Content>
        {loadError ? (
          <Alert status="danger">
            <Alert.Indicator />
            <Alert.Content>
              <Alert.Title className="text-xs font-semibold">Failed to load</Alert.Title>
              <Alert.Description className="text-xs">{loadError}</Alert.Description>
            </Alert.Content>
          </Alert>
        ) : null}
        {/* Severity comes from the action's own result, never from the prose:
            a 500 and a completed audit used to paint the SAME accent alert. */}
        {actionResult ? (
          // Sticky: a row action at the bottom of a long page used to write
          // its result ABOVE the fold, so "Proposed SSH-7408" was invisible
          // from the table that triggered it.
          <div className="sticky top-2 z-30">
            <Alert status={actionResult.status} role="status" aria-live="polite" className="shadow-lg">
              <Alert.Indicator />
              <Alert.Content>
                <Alert.Title className="text-xs font-semibold">{actionResult.message}</Alert.Title>
              </Alert.Content>
              <CloseButton aria-label="Dismiss action result" onPress={() => setActionResult(null)} />
            </Alert>
          </div>
        ) : null}
        {loadState.phase === "refreshing" && hasAnyRows ? (
          <p role="status" className="text-2xs text-text-muted">Refreshing posture data - the rows below are the last known values.</p>
        ) : null}

        {/* Host posture summary */}
        <Card title="Hosts" subtitle="Latest audit per host - open a host for the full report">
          {pendingFirstLoad ? (
            /* Inlined, not extracted to a component: the busy region is the
               page's own promise to the reader, and keeping it in the page's
               own output is what lets it be observed at all. */
            <p role="status" aria-busy="true" className="text-xs text-text-muted py-6 text-center">Loading posture audits...</p>
          ) : showEmptyHosts ? (
            <p className="text-xs text-text-muted">
              No posture audits yet. Audits run daily on Linux hosts (Lynis) and on demand; Apotrope covers Windows 10 21H2+.
            </p>
          ) : (
            <>
            <div className="flex gap-3 flex-wrap">
              {devices.map((d) => (
                /* FE-C009: the card is a plain container. It USED to be a <Link>
                   wrapping a <Button>, which nests one interactive element in
                   another: Enter on the button could follow the link, the
                   focus order double-stops on the same action, and
                   preventDefault/stopPropagation in the handler only hid the
                   symptom. One named link, one sibling action. */
                <div
                  key={d.deviceId}
                  className="border border-[var(--border-default)] rounded-lg px-4 py-3 transition-colors min-w-[220px]"
                >
                  <div className="flex items-center gap-2">
                    <span className={`display text-2xl font-bold ${gradeChipColor(d.grade || "")}`}>{d.score}</span>
                    <span className="text-2xs text-text-muted">/ 100</span>
                    <Chip color={gradeChipColor(d.grade || "")} variant="soft" size="sm">{d.grade || "?"}</Chip>
                  </div>
                  <div className="text-xs font-semibold mt-1">{d.hostname}</div>
                  <div className="text-2xs text-text-muted">{d.tool} {d.toolVersion} - {timeAgo(d.lastAuditAt)}</div>
                  <div className="text-2xs text-text-muted mt-1">{d.failedCount} failed - {d.warnedCount} warnings</div>
                  <div className="flex items-center justify-between gap-2 mt-2">
                    <Link
                      href={`/devices/${d.deviceId}`}
                      aria-label={`Open device ${d.hostname}`}
                      className="text-xs text-accent hover:underline"
                    >
                      Open device
                    </Link>
                    {canAct ? (
                      <Button
                        variant="secondary"
                        size="sm"
                        disabled={busy === `audit:${d.deviceId}`}
                        aria-label={rowActionLabel("Run audit now", `on ${d.hostname}`)}
                        onClick={() => requestAudit(d.deviceId, d.hostname)}
                      >
                        {busy === `audit:${d.deviceId}` ? "Requested..." : "Run audit now"}
                      </Button>
                    ) : (
                      <span className="text-2xs text-text-muted">{rowActionLabel("read-only", d.hostname)} — {postureRemediate.reason}</span>
                    )}
                  </div>
                </div>
              ))}
              {/* Hosts the auditor cannot cover (OS below Apotrope's floor etc.)
                  carry an explicit skip from the last on-demand request - the
                  honest alternative to an absent card (field-test round 3).
                  Same container + named link shape as an audited host. */}
              {skippedHosts.map((s) => (
                <div key={`skip-${s.deviceId}`} className="border border-dashed border-[var(--border-strong)] rounded-lg px-4 py-3 min-w-[220px] opacity-90">
                  <div className="flex items-center gap-2">
                    <Chip color="warning" variant="soft" size="sm">Audit skipped</Chip>
                  </div>
                  <div className="text-xs font-semibold mt-1">{s.hostname}</div>
                  <div className="text-2xs text-text-muted mt-1 line-clamp-2 max-w-[240px]">{s.reason}</div>
                  <div className="flex items-center justify-between gap-2 mt-1">
                    <span className="text-2xs text-text-muted">{timeAgo(s.at)}</span>
                    <Link
                      href={`/devices/${s.deviceId}`}
                      aria-label={`Open device ${s.hostname}`}
                      className="text-xs text-accent hover:underline"
                    >
                      Open device
                    </Link>
                  </div>
                </div>
              ))}
            </div>
            </>
          )}
        </Card>

        {/* Remediation activity - the posture-own workflow's state. A VERIFIED
            check disappears from the findings table (it passes now), so its
            evidence lives HERE; FAILED rows carry the command output. */}
        {remError ? (
          <Alert status="danger">
            <Alert.Indicator />
            <Alert.Content>
              <Alert.Title className="text-xs font-semibold">Remediation activity may be stale</Alert.Title>
              <Alert.Description className="text-xs">{remError}</Alert.Description>
            </Alert.Content>
            <Button variant="secondary" size="sm" className="shrink-0" onClick={() => setReloadKey((k) => k + 1)}>
              Retry
            </Button>
          </Alert>
        ) : null}
        <Card title={`Remediation activity (${rems.length})`} subtitle="Posture-own workflow - every change is verified by a re-audit, with the evidence audit recorded">
          {pendingFirstLoad ? (
            <p role="status" aria-busy="true" className="text-xs text-text-muted py-6 text-center">Loading posture remediation activity...</p>
          ) : showEmptyRems ? (
            <p className="text-xs text-text-muted">
              No posture remediations yet. Remediate a catalogued finding below - the workflow tracks proposal, approval, application and the re-audit that proves it.
            </p>
          ) : (
            <ScrollShadow className="max-h-80">
              <Table>
                <Table.Content aria-label="Posture remediation activity" className="min-w-[760px]">
                  <Table.Header className="sticky top-0 z-10">
                    <Table.Column id="state" isRowHeader>State</Table.Column>
                    <Table.Column id="check">Check</Table.Column>
                    <Table.Column id="host">Host</Table.Column>
                    <Table.Column id="evidence">Evidence / detail</Table.Column>
                    <Table.Column id="actions">Actions</Table.Column>
                  </Table.Header>
                  <Table.Body>
                    {rems.map((r) => {
                      const ev = evidenceLine(r);
                      return (
                        <Table.Row key={r.id} id={r.id} textValue={`${r.checkId} ${r.status}`}>
                          <Table.Cell>{remChip(r.status)}</Table.Cell>
                          <Table.Cell>
                            <span className="mono text-text-muted">{r.checkId}</span>
                            <div className="text-text-secondary">{r.title}</div>
                          </Table.Cell>
                          <Table.Cell>
                            <Link href={`/devices/${r.deviceId}`} className="text-accent hover:underline">{r.device?.hostname || r.deviceId}</Link>
                          </Table.Cell>
                          <Table.Cell>
                            {ev ? (
                              <div className={r.status === "failed" ? "text-[var(--vermilion)]" : r.status === "verified" ? "text-[var(--success)]" : "text-text-secondary"}>{ev}</div>
                            ) : (
                              <span className="text-text-muted">-</span>
                            )}
                          </Table.Cell>
                          <Table.Cell>
                            {canAct && r.status === "proposed" ? (
                              <div className="flex gap-1.5 flex-wrap">
                                <Button size="sm" variant="secondary" disabled={busy === `appr:${r.id}`}
                                  aria-label={rowActionLabel("Approve", `${r.checkId} on ${r.device?.hostname || r.deviceId}`)}
                                  onClick={() => approve(r.id)}>
                                  {busy === `appr:${r.id}` ? "..." : "Approve"}
                                </Button>
                                <Button size="sm" variant="secondary" disabled={busy === `rej:${r.id}`}
                                  aria-label={rowActionLabel("Reject", `${r.checkId} on ${r.device?.hostname || r.deviceId}`)}
                                  onClick={() => reject(r.id)}>
                                  {busy === `rej:${r.id}` ? "..." : "Reject"}
                                </Button>
                              </div>
                            ) : (
                              <span className="text-2xs text-text-muted">{fmtDateTime(r.updatedAt)}</span>
                            )}
                          </Table.Cell>
                        </Table.Row>
                      );
                    })}
                  </Table.Body>
                </Table.Content>
              </Table>
            </ScrollShadow>
          )}
        </Card>

        {/* Fleet findings */}
        <Card title={`Findings (${displayTotal.toLocaleString()})`} subtitle="Latest audit per host - remediate via the platform-reviewed catalog, verified by re-audit">
          <div className="flex gap-3 flex-wrap mb-3">
            <div className="min-w-[260px] flex-1">
              <SearchField
                value={qInput}
                onChange={(v: string) => { lockScroll(); setQInput(v || ""); setQ(v || ""); }}
                aria-label="Search findings"
              >
                <Label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Search check / host / CIS</Label>
                <SearchField.Group>
                  <SearchField.SearchIcon />
                  <SearchField.Input placeholder="e.g. SSH-7408, KRNL-5820, hostname" className="mono text-xs" />
                  <SearchField.ClearButton />
                </SearchField.Group>
              </SearchField>
            </div>
            <div className="min-w-[150px]">
              <Select value={sevFilter} onChange={(v: any) => { lockScroll(); setSevFilter(v == null ? "All" : String(v)); }} aria-label="Result type">
                <Label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Result</Label>
                <Select.Trigger>
                  <Select.Value />
                  <Select.Indicator />
                </Select.Trigger>
                <Select.Popover>
                  <ListBox>
                    <ListBox.Item id="All" textValue="All">All<ListBox.ItemIndicator /></ListBox.Item>
                    <ListBox.Item id="fail" textValue="Failed only">Failed only<ListBox.ItemIndicator /></ListBox.Item>
                    <ListBox.Item id="warn" textValue="Warnings only">Warnings only<ListBox.ItemIndicator /></ListBox.Item>
                  </ListBox>
                </Select.Popover>
              </Select>
            </div>
          </div>

          {pendingFirstLoad ? (
            <p role="status" aria-busy="true" className="text-xs text-text-muted py-6 text-center">Loading posture findings...</p>
          ) : filtered.length === 0 ? (
            <p className="text-xs text-text-muted py-6 text-center">
              {findings.length === 0 ? "No posture findings yet - run an audit on a host above." : "No findings match the current filters."}
            </p>
          ) : (
            <ScrollShadow className="max-h-[560px] min-h-[560px]">
              <Table>
                <Table.Content aria-label="Posture findings" className="min-w-[900px]">
                  <Table.Header className="sticky top-0 z-10">
                    <Table.Column id="result" isRowHeader>Result</Table.Column>
                    <Table.Column id="check">Check</Table.Column>
                    <Table.Column id="host">Host</Table.Column>
                    <Table.Column id="cis">CIS</Table.Column>
                    <Table.Column id="rem">Remediation</Table.Column>
                    <Table.Column id="actions">Actions</Table.Column>
                  </Table.Header>
                  <Table.Body>
                    {paged.map((f) => {
                      return (
                        <Table.Row key={f.findingId} id={f.findingId} textValue={`${f.checkId} ${f.hostname}`}>
                          <Table.Cell>{sevChip(f.status)}</Table.Cell>
                          <Table.Cell>
                            <span className="mono text-text-muted">{f.checkId}</span>
                            <div className="text-text-secondary">{f.title || "check reported a weakness"}</div>
                            {f.suggestion && f.suggestion !== "-" ? <div className="text-2xs text-text-muted mt-0.5">{f.suggestion}</div> : null}
                          </Table.Cell>
                          <Table.Cell>
                            <Link href={`/devices/${f.deviceId}`} className="text-accent hover:underline">{f.hostname}</Link>
                            <div className="text-2xs text-text-muted">{timeAgo(f.auditedAt)}</div>
                          </Table.Cell>
                          <Table.Cell><span className="mono text-2xs text-text-muted">{f.cisId || "-"}</span></Table.Cell>
                          <Table.Cell>
                            <div className="flex flex-col gap-1 items-start">
                              {remChip(f.remediation?.status || null)}
                              {f.remediation?.status === "verified" ? (
                                <span className="text-2xs text-[var(--success)]">check passed on the next audit</span>
                              ) : null}
                              {f.remediation?.status === "verify_pending" ? (
                                <span className="text-2xs text-text-muted">waiting for the next audit to confirm</span>
                              ) : null}
                              {f.remediation?.status === "failed" && f.remediation.evidence ? (
                                <div className="text-2xs text-[var(--vermilion)] max-w-[260px]">{f.remediation.evidence}</div>
                              ) : null}
                            </div>
                          </Table.Cell>
                          <Table.Cell>
                            {canAct ? (
                              <div className="flex gap-1.5 flex-wrap">
                                {!f.remediation && f.catalogued ? (
                                  <Button size="sm" variant="secondary" disabled={busy === `rem:${f.deviceId}:${f.checkId}`}
                                    aria-label={rowActionLabel("Remediate", `${f.checkId} on ${f.hostname}`)}
                                    onClick={() => proposeRemediation(f.deviceId, f.checkId)}>
                                    {busy === `rem:${f.deviceId}:${f.checkId}` ? "..." : "Remediate"}
                                  </Button>
                                ) : null}
                                {f.remediation?.status === "proposed" ? (
                                  <>
                                    <Button size="sm" variant="secondary" disabled={busy === `appr:${f.remediation.id}`}
                                      aria-label={rowActionLabel("Approve", `${f.checkId} on ${f.hostname}`)}
                                      onClick={() => approve(f.remediation.id)}>
                                      {busy === `appr:${f.remediation.id}` ? "..." : "Approve"}
                                    </Button>
                                    <Button size="sm" variant="secondary" disabled={busy === `rej:${f.remediation.id}`}
                                      aria-label={rowActionLabel("Reject", `${f.checkId} on ${f.hostname}`)}
                                      onClick={() => reject(f.remediation.id)}>
                                      {busy === `rej:${f.remediation.id}` ? "..." : "Reject"}
                                    </Button>
                                  </>
                                ) : null}
                                {!f.catalogued && !f.remediation ? (
                                  <span className="text-2xs text-text-muted">not in catalog</span>
                                ) : null}
                              </div>
                            ) : (
                              /* A bare "read-only" in the Actions cell told a
                                 screen-reader user nothing: not which row, and
                                 not what would unlock it. */
                              <span className="text-2xs text-text-muted">
                                {rowActionLabel("read-only", `${f.checkId} on ${f.hostname}`)} — {postureRemediate.reason}
                              </span>
                            )}
                          </Table.Cell>
                        </Table.Row>
                      );
                    })}
                  </Table.Body>
                </Table.Content>
              </Table>
            </ScrollShadow>
          )}
        </Card>

        {/* Pagination dock - SAME design as the Findings page: shared Pager
            rendered BELOW the card (not inside it). */}
        {displayTotal > 0 && (
          <Pager
            page={safePage}
            totalPages={totalPages}
            pageSize={pageSize}
            total={displayTotal}
            onPage={(p) => { lockScroll(); setPage(p); }}
            onPageSize={(s) => { lockScroll(); setPageSize(s); setPage(1); }}
          />
        )}
      </Content>
    </Shell>
  );
}
