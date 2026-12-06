"use client";
import { useEffect, useLayoutEffect, useRef, useState } from "react";
import Link from "next/link";
import { useParams, usePathname, useRouter } from "next/navigation";
import { parseDate } from "@internationalized/date";
import { Alert, Calendar, Chip, DateField, DatePicker, Input, Label, ListBox, Modal, ScrollShadow, SearchField, Select, Slider, Switch, Table, Tabs, TextField, Tooltip } from "@heroui/react";
import { Shell, PageHeader, Content } from "../../../components/shell";
import { Card, Button, ErrorState } from "../../../components/ui";
import { Pager } from "../../../components/pager";
import { EvidenceDiff } from "../../../components/evidence-diff";
import { evidenceDiffProps } from "../../../lib/evidence-view";
import { taskParamSummary } from "../../../lib/task-params";
import { portLabel, portProcessLabel } from "../../../lib/net-snapshot";
import { DeleteDeviceButton } from "../../../components/delete-device";
import { DeviceContextModal } from "../../../components/device-context-panel";
import { PopupToast } from "../../../components/toast";
import { EolExceptionModal, EolStateBadge, EOL_DATE_STATES, exceptionStateLabel, eolDateFromDaysSince } from "../../../components/eol-exception-modal";
import { humanAction, humanStatus, statusChipColor, timeAgo, fmtDateTime, shortHash, prettyOs } from "../../../components/format";
import { useRole, capabilityFor } from "../../../components/rbac";
import { ArrowLeft, ArrowUpCircle, Camera, Check, ChevronDown, ChevronUp, FilePlus2, FileText, Package, Power, Radar, RefreshCw, Undo2, Wrench } from "lucide-react";
import { fetchApi } from "../../../components/api";
import { pkgCell } from "../../../lib/finding-package";
import { submitRemediationTask } from "../../../components/remediation-actions";
import { RemediateKbModal } from "../../../components/remediate-kb-modal";
import { resolveRollbackTarget, rollbackTargetLabel } from "../../../lib/device-rollback";
import { unavailableAction } from "../../../lib/unavailable-action";
import { useRegisterAiActions, useSetPageContext } from "../../../components/page-context";
import { buildAiActions } from "../../../lib/ai-actions";
import {
  FINDING_STATUS_ALL,
  FINDING_STATUS_TABS,
  findingStatusRequestParam,
  isOperatorClosedFindingStatus,
  isSettledFindingStatus,
} from "../../../lib/finding-status";
import {
  canCreateRemediationForFinding,
  remediationTaskSource,
} from "../../../lib/remediation-eligibility";


const NO_EVIDENCE_MSG = "No evidence recorded yet — run a remediation and verify to generate before/after attestation";

function hasEvidenceContent(ev: any): boolean {
  if (!ev || typeof ev !== "object") return false;
  return Boolean(
    ev.preHash || ev.prePath || ev.preJson || ev.pre ||
    ev.postHash || ev.postPath || ev.postJson || ev.post ||
    ev.attestationSig || ev.attestation
  );
}

// Package label for a finding: canonical chain shared with the Findings page,
// exports and the backend (frontend/lib/finding-package.ts).
function pkgOf(f: any): string {
  return pkgCell(f, f?.device ? { os: f.device.os, osBuild: f.device.osBuild } : undefined);
}

/* FE-C010 — one focusable control per action, nothing nested.
   HeroUI v3's `Tooltip.Trigger` renders its own `div role="button"` with a
   tabIndex (see @heroui/react tooltip.js: `role: "button"` + useFocusable),
   and its documented contract is a NON-interactive trigger: for an interactive
   one you put the control straight under <Tooltip>. This page used to do the
   opposite everywhere - `Tooltip.Trigger > span > Button` - so every disabled
   action was a role=button div containing a <button>, and the OS-upgrade cell
   added a third node with its own tabIndex=0 on top. That is a button inside a
   button: duplicate role=button nodes in the a11y tree, an unnamed outer
   wrapper, a focus ring drawn on an element the operator never activated, and
   a doubled Tab stop per action.

   The two rules and the whole rationale now live in ONE place,
   `lib/unavailable-action.tsx`, so the lifecycle, findings, settings and
   posture pages cannot drift into a second copy of this composition. It is a
   plain render HELPER, not a component, so the result stays part of the page's
   own output instead of hiding behind a component boundary. */

export default function DevicePage() {
  // Next 15+: route params are read via useParams() (params prop is async)
  const routeParams = useParams();
  const router = useRouter();
  const pathname = usePathname();
  const deviceId = String((routeParams as any)?.id || "");
  const [data, setData] = useState<any>(null);
  const [findings, setFindings] = useState<any[]>([]);
  const [tasks, setTasks] = useState<any[]>([]);
  // The SERVER's count for this device's task list, kept beside the rows.
  // `GET /remediations?deviceId=` is paginated (default limit 500) and this page
  // asks for no limit, so on a host with a long remediation history the rows it
  // holds are a PAGE of the device's tasks. Eligibility has to know which: a
  // page cannot tell you a finding has no open task, only that it has none in
  // these rows. `d.total` is the only number that says — see
  // lib/remediation-eligibility.ts.
  const [tasksTotal, setTasksTotal] = useState<number | null>(null);
  const [evidence, setEvidence] = useState<any>(null);
  // Per-finding loading: a single shared boolean made EVERY "View evidence"
  // button spin when one was clicked. Track which finding is loading + shown.
  const [evLoadingId, setEvLoadingId] = useState<string | null>(null);
  const [evFor, setEvFor] = useState<string>("");
  const [evError, setEvError] = useState("");
  const [msg, setMsg] = useState("");
  const { can, role } = useRole();
  const canApprove = can("approve");
  const canDeleteDevice = can("delete_device");
  const canEditDeviceContext = can("edit_device_context");

  /* FE-010. Six header buttons on this page refused with the two words
     "Requires Operator+" - a ROLE, not a reason. A screen-reader user tabbing
     Rescan, Remediate, Roll back, Refresh, Snapshot and Reboot heard six
     variations of one non-answer and learned nothing about what any of them
     would have done to the host. Each now carries its own consequence, and
     the role clause is still derived from PERM_MAP so it cannot name the wrong
     role when the table changes. `approve` is the key because that is what
     gates them; the CONSEQUENCE is what varies between them. */
  const refused = (does: string) => capabilityFor(role, "approve", does);
  const evidenceRef = useRef<HTMLDivElement | null>(null);
  const [notFound, setNotFound] = useState(false);
  const [loadError, setLoadError] = useState("");
  const [findingsError, setFindingsError] = useState("");
  // Posture audit (Lynis/Apotrope): latest audit + on-demand dispatch state.
  const [posture, setPosture] = useState<any>(null);
  const [postureBusy, setPostureBusy] = useState(false);
  // On-demand audit poll handle: cleared when the audit lands, after 40
  // tries, or on unmount (no setState after unmount).
  const auditPollRef = useRef<ReturnType<typeof setInterval> | null>(null);
  useEffect(() => {
    return () => { if (auditPollRef.current) clearInterval(auditPollRef.current); };
  }, []);
  // Score history for the lightweight SVG sparkline (last 20 audits).
  // Empty = unknown (endpoint missing or no history) -> no chart.
  const [postureHistory, setPostureHistory] = useState<any[]>([]);
  const [tasksError, setTasksError] = useState("");
  // Findings card pagination + search (server-side; see fetch above)
  const [findingsPageSize, setFindingsPageSize] = useState(20);
  const FINDINGS_PAGE_SIZE = findingsPageSize;
  const [findingsPage, setFindingsPage] = useState(1);
  const [findingsQ, setFindingsQ] = useState("");
  const [findingsQInput, setFindingsQInput] = useState("");
  const [findingsTotal, setFindingsTotal] = useState(0);
  // Full filter bar — SAME controls as the Findings page (KEV, risk, group,
  // device, severity, FirstSeen window, status tabs, risk slider). Device is
  // locked to this host; everything else filters server-side like /findings.
  const [dSeverity, setDSeverity] = useState("All");
  const [dStatus, setDStatus] = useState(FINDING_STATUS_ALL);
  const [dRiskMin, setDRiskMin] = useState(0);
  const [dKev, setDKev] = useState(false);
  const [dDateFrom, setDDateFrom] = useState("");
  const [dDateTo, setDDateTo] = useState("");
  const [dGroup, setDGroup] = useState("");
  // Server-side sorting (?sort= keys mirror the Findings page). Undefined =
  // default KEV-first order; third click on a column clears it.
  const [dSort, setDSort] = useState<{ column: string; dir: "asc" | "desc" } | null>(null);
  const [dPrevSort, setDPrevSort] = useState<{ column: string; dir: string } | null>(null);
  function handleDSort(d: { column: string | number; direction: string }) {
    const col = String(d.column);
    if (dPrevSort && dPrevSort.column === col && dPrevSort.dir === "descending") {
      setDSort(null);
      setDPrevSort(null);
    } else {
      setDSort({ column: col, dir: d.direction === "descending" ? "desc" : "asc" });
      setDPrevSort({ column: col, dir: String(d.direction) });
    }
  }
  // Persisted column widths (localStorage) — resizing survives refresh and
  // refetch: widths load once at mount and are never reset by data loads.
  const [dColWidths, setDColWidths] = useState<Record<string, number>>(() => {
    try {
      const raw = typeof window !== "undefined" ? localStorage.getItem("vmr-cols:device:findings:v2") : null;
      return raw ? JSON.parse(raw) : {};
    } catch { return {}; }
  });
  function handleDResizeEnd(widths: Map<any, any>) {
    try {
      const next: Record<string, number> = {};
      widths.forEach((w: any, k: any) => { next[String(k)] = Math.round(Number(w)); });
      setDColWidths(next);
      localStorage.setItem("vmr-cols:device:findings:v2", JSON.stringify(next));
    } catch {}
  }
  const [reloadKey, setReloadKey] = useState(0);
  const [rescanLoading, setRescanLoading] = useState(false);
  const [remFindingId, setRemFindingId] = useState("");
  // OS finding KB prompt — the shared modal (same as findings queue + dashboard).
  const [kbPrompt, setKbPrompt] = useState<any | null>(null);
  const [rollbackOpen, setRollbackOpen] = useState(false);
  const [rollbackReason, setRollbackReason] = useState("operator rollback");
  // Which task the operator is rolling back. Empty means "not chosen yet" -
  // the old code read that as "the first success row", so an ambiguous host
  // silently rolled back an arbitrary task. See lib/device-rollback.ts.
  const [rollbackTaskId, setRollbackTaskId] = useState("");
  const [rebootOpen, setRebootOpen] = useState(false);
  // Snapshot is a write (it creates a task), and Rollback/Reboot confirm;
  // one-click Snapshot was the odd action out.
  const [snapOpen, setSnapOpen] = useState(false);
  const [rebootDelay, setRebootDelay] = useState("60");
  const [rebootMessage, setRebootMessage] = useState("VMR scheduled reboot");
  const [excModalOpen, setExcModalOpen] = useState(false);
  const [contextEditOpen, setContextEditOpen] = useState(false);
  // Remediation tasks card is collapsible (long history buries the evidence section)
  const [tasksOpen, setTasksOpen] = useState(false);
  // Installed software is long too (1.8k+ rows) — collapsible, same pattern
  const [swOpen, setSwOpen] = useState(false);
  const [swQuery, setSwQuery] = useState("");

  function setStatusMsg(m: string) {
    setMsg(m);
    setTimeout(() => setMsg(""), 6000);
  }

  // Single task-list refresh shared by every action below (remediate,
  // snapshot, reboot, rollback, audit poll) — one shape, one error path.
  function refreshTasks() {
    fetchApi(`/remediations?deviceId=${deviceId}`)
      .then((d) => { setTasks(d.tasks || []); setTasksTotal(typeof d.total === "number" ? d.total : null); })
      .catch(() => { setTasksError("Failed to load remediation tasks."); });
  }

  async function fetchEvidence(f: any, scroll = true) {
    setEvLoadingId(f.id);
    setEvFor(f.vulnerability?.cveId || f.id);
    setEvError("");
    const done = () => {
      setEvLoadingId(null);
      // Always scroll to the Evidence section — success OR "no evidence" — so
      // the click visibly does something. Mount-time prefetch passes
      // scroll=false so the page doesn't jump on load.
      if (scroll) requestAnimationFrame(() => evidenceRef.current?.scrollIntoView({ behavior: "smooth", block: "start" }));
    };
    try {
      // Server returns 200 + { evidence: null } when nothing was recorded yet
      // (never remediated) — no 404, no legacy fallback (that route never
      // existed; the old fallback fetch was pure console noise).
      const j = await fetchApi(`/reports/evidence/${deviceId}/${f.id}/diff`);
      const ev = j.evidence || null;
      if (ev && hasEvidenceContent(ev)) {
        setEvidence(ev);
        done();
        return;
      }
      setEvidence(null);
      setEvError(NO_EVIDENCE_MSG);
      done();
    } catch {
      setEvidence(null);
      setEvError(NO_EVIDENCE_MSG);
      done();
    }
  }

  useEffect(() => {
    const ctrl = new AbortController();
    const sig = ctrl.signal;
    setNotFound(false);
    setLoadError("");
    setFindingsError("");
    setTasksError("");
    autoEvidenceTried.current = false;
    fetchApi(`/devices/${deviceId}`, { signal: sig })
      .then((d) => { if (!sig.aborted && d) setData(d); })
      .catch((e: any) => {
        if (sig.aborted || e?.name === "AbortError") return;
        if (e?.status === 404) setNotFound(true);
        else setLoadError("Failed to load device. Check the API and retry.");
      });
    // Server-side pagination: the device's finding queue can hold thousands of
    // rows — the unpaginated fetch used to cap at the API's 500-row default and
    // the card showed "FINDINGS (500)" while the true count was 4187. limit/
    // offset page the SERVER's filtered set; server `total` is the real count.
    // Every filterable dimension goes over the wire (same params as /findings):
    // kev, risk_min + severity band, group, status, FirstSeen window, q.
    const p = new URLSearchParams({ deviceId, limit: String(FINDINGS_PAGE_SIZE), offset: String((findingsPage - 1) * FINDINGS_PAGE_SIZE) });
    if (findingsQ.trim()) p.set("q", findingsQ.trim());
    if (dKev) p.set("kev", "true");
    if (dRiskMin > 0) p.set("risk_min", String(dRiskMin));
    if (dGroup) p.set("group", dGroup);
    const sevBands: Record<string, [number, number | null]> = {
      Critical: [90, null],
      High: [70, 89.999],
      Medium: [40, 69.999],
      Low: [0, 39.999],
    };
    if (dSeverity !== "All" && sevBands[dSeverity]) {
      const [lo, hi] = sevBands[dSeverity];
      p.set("risk_min", String(Math.max(lo, dRiskMin)));
      if (hi !== null) p.set("risk_max", String(hi));
    }
    if (dDateFrom) p.set("firstSeen_from", dDateFrom);
    if (dDateTo) p.set("firstSeen_to", dDateTo);
    const dStatusParam = findingStatusRequestParam(dStatus);
    if (dStatusParam) p.set("status", dStatusParam);
    // Every operator-closed status needs the hidden rows asked for explicitly.
    // This used to name only `dismissed`, so the two other closed statuses
    // answered with a server-side default that EXCLUDES them.
    if (isOperatorClosedFindingStatus(dStatus)) p.set("includeDismissed", "true");
    if (dSort && ["risk", "sla", "cve", "status", "firstSeen"].includes(dSort.column)) {
      p.set("sort", dSort.column);
      p.set("dir", dSort.dir);
    }
    fetchApi(`/findings?${p.toString()}`, { signal: sig })
      .then((d) => {
        if (sig.aborted) return;
        const list = d.findings || [];
        setFindings(list);
        setFindingsTotal(typeof d.total === "number" ? d.total : list.length);
        setRemFindingId((cur) => cur || (list[0] ? list[0].id : ""));
        // NOTE: no blind evidence prefetch here (it used to fire a guaranteed
        // 404 on every page load for devices without evidence). See below.
      })
      .catch((e: any) => { if (sig.aborted || e?.name === "AbortError") return; setFindingsError("Failed to load findings for this device."); });
    fetchApi(`/remediations?deviceId=${deviceId}`, { signal: sig })
      .then((d) => { if (!sig.aborted) { setTasks(d.tasks || []); setTasksTotal(typeof d.total === "number" ? d.total : null); } })
      .catch((e: any) => { if (sig.aborted || e?.name === "AbortError") return; setTasksError("Failed to load remediation tasks."); });
    // Latest posture audit (404 = none yet - the card shows the honest
    // empty state; 401/other errors land in the same bucket).
    fetchApi(`/devices/${deviceId}/posture`, { signal: sig })
      .then((p) => { if (!sig.aborted) setPosture(p); })
      .catch((e: any) => { if (sig.aborted || e?.name === "AbortError") return; setPosture(null); });
    // Score history for the sparkline (optional endpoint - failure is
    // silent: the trend hides and the card is otherwise unchanged).
    // Endpoint returns newest-first, so take the newest 20 and reverse to
    // chronological (oldest -> newest left-to-right) for the plot.
    fetchApi(`/posture/devices/${deviceId}/history`, { signal: sig })
      .then((d) => {
        if (sig.aborted) return;
        const raw = Array.isArray(d?.audits) ? d.audits : Array.isArray(d?.history) ? d.history : Array.isArray(d) ? d : [];
        const pts = raw
          .filter((a: any) => a && Number.isFinite(Number(a.score)))
          .slice(0, 20)
          .reverse();
        setPostureHistory(pts);
      })
      .catch(() => {});
    return () => { ctrl.abort(); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [deviceId, reloadKey, findingsPage, findingsQ, dSeverity, dStatus, dRiskMin, dKev, dDateFrom, dDateTo, dGroup, findingsPageSize, dSort]);

  // reset to page 1 whenever any filter changes
  useEffect(() => {
    setFindingsPage(1);
  }, [findingsQ, dSeverity, dStatus, dRiskMin, dKev, dDateFrom, dDateTo, dGroup, findingsPageSize, dSort]);

  // On-demand posture audit: request it via the POSTURE-OWN workflow
  // (PostureAuditRequest - NOT a remediation task: an audit is a read-only
  // measurement), then poll until a NEWER audit appears (Lynis takes minutes,
  // Apotrope ~22s; 40 x 15s = 10 min cap, then the operator refreshes).
  const runPostureAudit = async () => {
    if (postureBusy || !deviceId) return;
    setPostureBusy(true);
    const startedAt = posture?.createdAt ? new Date(posture.createdAt).getTime() : 0;
    try {
      const j = await fetchApi(`/posture/devices/${deviceId}/audit-request`, {
        method: "POST",
        json: {},
      });
      setStatusMsg(j.duplicate ? "An audit is already in progress on this host." : "Posture audit requested - the card updates when it completes.");
      if (auditPollRef.current) clearInterval(auditPollRef.current);
      let tries = 0;
      const poll = setInterval(() => {
        tries++;
        fetchApi(`/devices/${deviceId}/posture`)
          .then((p) => {
            // Honest-skip payload (out-of-scope OS build): land it immediately -
            // there is no audit row coming, so timestamp polling would never end.
            if (p.skipped) {
              setPosture(p);
              clearInterval(poll);
              if (auditPollRef.current === poll) auditPollRef.current = null;
              setPostureBusy(false);
              return;
            }
            const at = new Date(p.createdAt).getTime();
            if (!startedAt || at > startedAt + 1000) {
              setPosture(p);
              clearInterval(poll);
              if (auditPollRef.current === poll) auditPollRef.current = null;
              setPostureBusy(false);
              refreshTasks();
            }
          })
          .catch(() => {});
        if (tries >= 40) { clearInterval(poll); if (auditPollRef.current === poll) auditPollRef.current = null; setPostureBusy(false); }
      }, 15000);
      auditPollRef.current = poll;
    } catch (e: any) {
      setStatusMsg(e?.status ? `Posture audit failed: ${String(e.message || `error ${e.status}`).slice(0, 120)}` : "Posture audit failed: network error.");
      setPostureBusy(false);
    }
  };

  // Receiving side of findings-page `#evidence` links: scroll the evidence
  // anchor into view when the URL hash is present (runs once data renders).
  useEffect(() => {
    if (!data) return;
    try {
      if (typeof window !== "undefined" && window.location.hash === "#evidence") {
        requestAnimationFrame(() => evidenceRef.current?.scrollIntoView({ behavior: "smooth", block: "start" }));
      }
    } catch {}
  }, [data]);

  // Mount-time evidence prefetch — ONLY when evidence can exist: the finding
  // must be linked to a task that actually reported a result. Otherwise this
  // fires a guaranteed-404 on every page load (console noise, no value).
  const autoEvidenceTried = useRef(false);
  useEffect(() => {
    if (autoEvidenceTried.current || !findings.length) return;
    if (!tasks.length && !tasksError) return; // tasks still loading — wait
    autoEvidenceTried.current = true;
    const withResult = new Set(
      tasks.filter((t: any) => {
        let r: any = t?.resultJson;
        if (typeof r === "string") { try { r = JSON.parse(r); } catch { return false; } }
        return !!r && typeof (r as any).exitCode === "number";
      }).map((t: any) => t.findingId).filter(Boolean),
    );
    const target = findings.find((f: any) => withResult.has(f.id));
    if (target) fetchEvidence(target, false);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [findings, tasks, tasksError]);

  // No window keydown Esc closer: the rollback + reboot overlays below are
  // HeroUI Modals with onOpenChange — RAC already dismisses on Esc.

  async function handleRescan() {
    setRescanLoading(true);
    try {
      const j = await fetchApi("/scans/trigger", {
        method: "POST",
        json: { deviceId: deviceId, full: true },
      });
      setStatusMsg(`Rescan triggered: ${j.message || `${j.scans?.length} scan(s)`} — agent will re-collect and correlate`);
      // refresh through the paginated fetch (keeps server total + page correct)
      setTimeout(() => setReloadKey((k) => k + 1), 1500);
    } catch (e: any) {
      setStatusMsg(e?.status ? `Rescan failed: ${String(e.message || e.status).slice(0, 80)}` : `Rescan error: ${String(e?.message || e).slice(0, 80)}`);
    }
    setRescanLoading(false);
  }

  // Remediation target: operator picks which finding (dropdown, default first).
  // Actionable (not settled, non-OS) findings first; fall back to the full list
  // minus OS findings (a pkg_update task can never fix an OS build).
  //
  // DERIVED, and the old hand-typed array was WRONG, not merely duplicated: it
  // excluded only `dismissed`, `verified` and `verified_fixed`, so a finding an
  // operator had marked `false_positive` or had `risk_accepted` was still
  // offered here as a patching target. The server will not move a closed
  // finding, so the task that follows can only fail - and the operator is the
  // one who has to explain it. `isSettledFindingStatus` is the server's own
  // `FINDING_SETTLED`, which covers all three operator-closed statuses.
  //
  // The FALLBACK still admits a settled finding when no actionable one exists,
  // and that is now visible rather than silent: the Remediate button beside it
  // is gated by the same predicate the other pages use, so picking one shows a
  // disabled control with the server's own reason instead of a 409.
  const remOptions = findings.filter((f: any) => !isSettledFindingStatus(f.status) && !(f?.evidenceJson?.os));
  const remList = remOptions.length ? remOptions : findings.filter((f: any) => !(f?.evidenceJson?.os));
  const remTarget = remList.find((f: any) => f.id === remFindingId) || remList[0];

  // The device's task list, with the coverage the predicate needs. `null` when
  // the response carried no `total` (or the read failed), which the predicate
  // reports as `openTask: "unknown"` — NOT as "this finding has no open task".
  const taskSource = remediationTaskSource(
    tasksTotal === null ? null : { tasks, total: tasksTotal },
  );
  // MERGED (FE-038 x FE-010): `does` is the per-control consequence clause —
  // the only fact the shared ACTION_DOES table cannot know. The predicate folds
  // it into the ONE composed sentence, so the role half of every Remediate
  // refusal on this page is still DERIVED and still names this host, while the
  // gate also knows the finding's own state and the device's live task state.
  const kbConsequence = (f: any) =>
    `installs Windows build ${f?.evidenceJson?.os?.fixedBuild} on ${f?.hostname || d?.hostname || "this host"}, fixing ${f?.vulnerability?.cveId || "this finding"}`;
  const packageConsequence = (f: any) =>
    `dispatches a remediation task to ${f?.hostname || d?.hostname || "this host"} so its agent applies the fix for ${f?.vulnerability?.cveId || "this finding"}`;
  const consequenceFor = (f: any) => (f?.evidenceJson?.os ? kbConsequence(f) : packageConsequence(f));
  // MERGED: the device row's refusals carried NO `subject`, so their accessible
  // name was the bare string "Remediate KB…" / "Remediate" while the sentence
  // beside them named a build, a host and a CVE — a refusal that shares no word
  // with its own control's name explains nothing, which is the same defect
  // FE-010 fixes everywhere else. The dashboard and the queue already pass the
  // subject (`actionSubject`); this page now answers to the same convention, so
  // one reader-facing rule holds across all three Remediate surfaces.
  const rowSubject = (f: any) => {
    const cve = f?.vulnerability?.cveId;
    const host = String(f?.hostname || d?.hostname || "this host");
    return cve ? `${cve} on ${host}` : host;
  };
  const eligibilityFor = (f: any, does?: string) =>
    canCreateRemediationForFinding(f, role, taskSource, does);
  // The page-level button acts on whatever the dropdown holds, so its
  // consequence is the one the dropdown's target implies — and it names the
  // SELECTED finding, because this control carries no `subject` of its own and
  // `unavailable-action.tsx` requires the subject in the explanation as well as
  // in the control's name. It says "this host" rather than reading the loaded
  // device record.
  const remEligibility = remTarget
    ? eligibilityFor(
        remTarget,
        remTarget?.evidenceJson?.os
          ? `installs Windows build ${remTarget?.evidenceJson?.os?.fixedBuild} on this host, fixing ${remTarget?.vulnerability?.cveId || "the selected finding"}`
          : `creates a remediation task for ${remTarget?.vulnerability?.cveId || "the selected finding"} and dispatches it to this host's agent`,
      )
    : null;

  // ── Ask AI page context + deterministic action chips ──────────────────
  // `data` can still belong to the previous route until its request resolves.
  // Publish/register only when the loaded identity matches this route.
  const d = data?.device || data || null;
  const deviceLoadedForRoute = !!d && String(d.id) === deviceId;
  const routeFindings = deviceLoadedForRoute
    ? findings.filter((finding: any) => String(finding.deviceId) === deviceId)
    : [];
  const aiTaskSource = tasks.every((task: any) => String(task.deviceId) === deviceId) ? taskSource : null;
  const aiPackageTarget = deviceLoadedForRoute && remTarget && String(remTarget.deviceId) === deviceId ? remTarget : null;
  const aiKbTarget = routeFindings.find((finding: any) => {
    const os = finding?.evidenceJson?.os;
    return !!os?.fixedBuild && os.fixedBuild !== "*" &&
      canCreateRemediationForFinding(finding, role, aiTaskSource).allowed;
  }) || null;
  const aiRemediationTarget = aiPackageTarget && canCreateRemediationForFinding(aiPackageTarget, role, aiTaskSource).allowed
    ? aiPackageTarget
    : aiKbTarget;
  const aiPointer = deviceLoadedForRoute && !notFound
    ? { type: "device" as const, id: deviceId, label: String(d.hostname || deviceId) }
    : null;
  const aiActions = buildAiActions({
    pointer: aiPointer,
    role,
    available: {
      remediation: aiRemediationTarget ? (aiRemediationTarget.evidenceJson?.os ? "kb" : "package") : null,
      findings: deviceLoadedForRoute && !notFound,
    },
  });
  const aiDeviceRef = useRef<{ deviceId: string; role: string | null; target: any | null; taskSource: typeof taskSource } | null>(null);
  useLayoutEffect(() => {
    aiDeviceRef.current = aiPointer ? { deviceId, role, target: aiRemediationTarget, taskSource: aiTaskSource } : null;
    return () => { aiDeviceRef.current = null; };
  });
  const aiHandlers: Record<string, () => void> = {};
  if (aiActions.some((action) => action.id === "device-remediate")) {
    aiHandlers["device-remediate"] = () => {
      const current = aiDeviceRef.current;
      if (!current?.target || !capabilityFor(current.role, "dispatch").allowed) return;
      const finding = current.target;
      const os = finding?.evidenceJson?.os;
      if (os && (!os.fixedBuild || os.fixedBuild === "*")) return;
      if (!canCreateRemediationForFinding(finding, current.role, current.taskSource).allowed) return;
      if (os) setKbPrompt(finding);
      else {
        setRemFindingId(finding.id);
        void handleRemediate(finding);
      }
    };
  }
  if (aiActions.some((action) => action.id === "device-findings")) {
    aiHandlers["device-findings"] = () => {
      const current = aiDeviceRef.current;
      if (!current || !capabilityFor(current.role, "use_ai_assistant").allowed) return;
      router.push(`/findings?deviceId=${current.deviceId}`);
    };
  }
  useSetPageContext(aiPointer);
  useRegisterAiActions(pathname, aiActions, aiHandlers);

  /**
   * One row's Remediate cell.
   *
   * The gate used to be `canApprove` for the whole cell, so this page's row
   * action offered a live Remediate on a `dismissed` / `risk_accepted` /
   * `verified_fixed` / `in_progress` finding while the dropdown four lines up
   * (which DOES filter settled findings) hid them — one page, two answers to
   * the same question, which is the shape of every restated expression in this
   * repo's history. It now asks the one predicate, and takes its task state
   * from the device's own list, which is the only task scope on any console
   * page small enough for the coverage check to usually succeed.
   */
  const deviceRowRemediation = (f: any) => {
    const subject = rowSubject(f);
    const osRow = !!f?.evidenceJson?.os;
    const osPatchable = !!(f?.evidenceJson?.os?.fixedBuild && f?.evidenceJson?.os?.fixedBuild !== "*");
    if (osRow && !osPatchable) {
      return unavailableAction({
        label: "OS Upgrade",
        subject,
        reason: `OS Upgrade: no patch exists for ${f?.vulnerability?.cveId || "this CVE"} — this host runs ${f?.device?.os || d?.os || "an OS"} build ${f?.device?.osBuild || d?.osBuild || "?"}, which is end of life, so Windows Update cannot deliver the fix. Replace the OS or apply a compensating control.`,
        variant: "ghost",
        iconOnly: true,
        icon: <ArrowUpCircle size={14} className="shrink-0" />,
      });
    }
    const elig = eligibilityFor(f, consequenceFor(f));
    if (!elig.allowed) {
      return unavailableAction({
        label: osRow ? "Remediate KB…" : "Remediate",
        subject,
        reason: elig.reason,
        variant: "ghost",
        iconOnly: true,
        icon: osRow ? <Package size={14} className="shrink-0" /> : <Wrench size={14} className="shrink-0" />,
      });
    }
    if (osRow) {
      return (
        <Tooltip>
          <Button variant="ghost" size="sm" aria-label="Remediate KB…" onClick={() => setKbPrompt(f)} title="Remediate KB…"><Package size={14} className="shrink-0" /></Button>
          <Tooltip.Content>Remediate KB…</Tooltip.Content>
        </Tooltip>
      );
    }
    return (
      <Tooltip>
        <Button variant="ghost" size="sm" aria-label="Remediate" onClick={() => { setRemFindingId(f.id); handleRemediate(f); }} title="Remediate"><Wrench size={14} className="shrink-0" /></Button>
        <Tooltip.Content>Remediate this finding</Tooltip.Content>
      </Tooltip>
    );
  };

  // F2 operator refresh: re-ask the agent for fresh facts (inventory incl.
  // manager capabilities) without waiting for the 6h cycle or crafting a
  // scan elsewhere. The server pushes a lightweight run_scan; the agent
  // reports on its next heartbeat.
  async function handleRefreshInventory() {
    try {
      await fetchApi("/scans/trigger", {
        method: "POST",
        json: { deviceId: deviceId },
      });
      setStatusMsg("Inventory refresh requested — fresh facts land on the next heartbeat");
    } catch (e: any) {
      setStatusMsg(e?.status ? `Refresh failed: ${String(e.message || e.status).slice(0, 80)}` : `Refresh error: ${String(e?.message || e).slice(0, 80)}`);
    }
  }

  async function handleRemediate(target?: any) {    const f = target || remTarget;
    if (actionBusy) return;
    if (!f) {
      setStatusMsg("No findings to remediate");
      return;
    }
    setActionBusy("remediate");
    try {
      // Single routing contract shared with dashboard + findings queue
      // (components/remediation-actions.ts) — KB/OS/lang handling lives there.
      setStatusMsg(await submitRemediationTask(f));
      refreshTasks();
    } catch (e: any) {
      setStatusMsg(e?.status ? `Remediate failed: ${String(e.message || e.status).slice(0, 80)}` : `Remediate error: ${String(e?.message || e).slice(0, 80)}`);
    }
    setActionBusy(null);
  }

  // Rollback target: the operator's explicit choice, or blocked. The old
  // `tasks.find(success) || tasks[0]` picked an arbitrary row on a host with
  // more than one remediation.
  const rollback = resolveRollbackTarget(tasks, rollbackTaskId);

  // Single-flight: Remediate / Snapshot / Reboot each mint a FRESH
  // Idempotency-Key per call and the server does not dedupe, so a double-click
  // created two pending_approval tasks - two approval cycles and two patch
  // attempts on the host. The Findings page and the dashboard already guard
  // this; the device page did not.
  const [actionBusy, setActionBusy] = useState<string | null>(null);

  async function confirmRollback() {
    if (actionBusy) return;
    const { task, blocked } = rollback;
    if (!task) {
      setStatusMsg(blocked || "No remediation to rollback");
      setRollbackOpen(false);
      return;
    }
    const reason = rollbackReason.trim() || "operator rollback";
    setRollbackOpen(false);
    setActionBusy("rollback");
    try {
      // Name the task in the confirmation, so the audit trail of the click and
      // the POST agree on which task moved.
      const j = await fetchApi(`/remediations/${task.id}/rollback`, {
        method: "POST",
        json: { reason },
      });
      setStatusMsg(`Rollback dispatched for ${rollbackTargetLabel(task)} → ${j.rollbackTask?.id || j.task?.id}`);
      refreshTasks();
    } catch (e: any) {
      setStatusMsg(e?.status ? `Rollback failed: ${String(e.message || e.status).slice(0, 80)}` : `Rollback error: ${String(e?.message || e).slice(0, 80)}`);
    }
    setActionBusy(null);
  }

  async function handleSnapshot() {
    if (actionBusy) return;
    setActionBusy("snapshot");
    try {
      const j = await fetchApi("/remediations", {
        method: "POST",
        json: { deviceId: deviceId, action: "snapshot_create", params: {} },
      });
      setStatusMsg(`Snapshot task created (${j.task.id}) — approve it in the Remediations queue.`);
      refreshTasks();
    } catch (e: any) {
      setStatusMsg(e?.status ? `Snapshot failed: ${String(e.message || e.status).slice(0, 80)}` : "Network error — couldn't reach the API (is backend on :3001?)");
    }
    setActionBusy(null);
    setTimeout(() => setStatusMsg(""), 6000);
  }

  async function confirmReboot() {
    if (actionBusy) return;
    const delay = Math.max(0, Math.min(3600, Number(rebootDelay) || 0));
    setRebootOpen(false);
    setActionBusy("reboot");
    try {
      const j = await fetchApi("/remediations", {
        method: "POST",
        json: { deviceId: deviceId, action: "system_reboot", params: { delaySeconds: delay, message: rebootMessage.trim() || "VMR scheduled reboot" } },
      });
      setStatusMsg(`Reboot task created (${j.task.id}) — approve it in the Remediations queue.`);
      refreshTasks();
    } catch {
      setStatusMsg("Network error — couldn't reach the API (is backend on :3001?)");
    }
    setActionBusy(null);
    setTimeout(() => setStatusMsg(""), 6000);
  }

  if (!deviceId || notFound) {
    return (
      <Shell active="/devices">
        <PageHeader title="Device not found" subtitle="No device with this ID" />
        <Content>
          <ErrorState message={`404 — no device found for ID "${deviceId || "?"}"`} onRetry={() => setReloadKey((k) => k + 1)} />
        </Content>
      </Shell>
    );
  }

  if (loadError && !data) {
    return (
      <Shell active="/devices">
        <PageHeader title="Device" subtitle={`Loading ${deviceId}…`} />
        <Content>
          <ErrorState message={loadError} onRetry={() => setReloadKey((k) => k + 1)} />
        </Content>
      </Shell>
    );
  }

  if (!data) {
    return (
      <Shell active="/devices">
        <PageHeader title="Device" subtitle={`Loading ${deviceId}…`} />
        <Content>
          <div className="mono text-sm text-text-muted p-6">Loading device {deviceId}…</div>
        </Content>
      </Shell>
    );
  }

  const sw = data.software || [];
  // Ports/services ride on the device payload (inventory/routes.ts). They were
  // collected (and osquery-enriched) all along but never rendered, so a host
  // with osquery looked identical to one without it.
  const ports: any[] = Array.isArray(d.ports) ? d.ports : [];
  const services: any[] = Array.isArray(d.services) ? d.services : [];
  // A collapsible list of 1,300+ packages is a wall, not an inventory. Search
  // over name/version/CPE and sort by name, so "is openssl installed, and at
  // which version" is answerable without scanning the list by eye.
  const swFiltered = (() => {
    const q = swQuery.trim().toLowerCase();
    const rows = q
      ? sw.filter((s: any) => `${s.name ?? ""} ${s.version ?? ""} ${s.cpe ?? ""}`.toLowerCase().includes(q))
      : sw;
    return [...rows].sort((a: any, b: any) => String(a.name ?? "").localeCompare(String(b.name ?? "")));
  })();
  // Human-friendly identity: lastSeen as plain "17s ago", IP shown as a real
  // address (strip IPv6-mapped ::ffff: prefix).
  const ip = String(d.ip || d.ipAddress || "").replace(/^::ffff:/, "") || null;
  // ONE online truth for the whole card (dot + label + chip): prefer the
  // server's heartbeat verdict, else the freshest of heartbeat/lastSeen.
  // (The old code colored the dot by lastSeen but labeled from d.online,
  // which the detail endpoint never sent — green dot next to "Offline".)
  const hbMs = d.lastHeartbeat ? new Date(d.lastHeartbeat).getTime() : 0;
  const seenMs = d.lastSeen ? new Date(d.lastSeen).getTime() : 0;
  const lastActiveMs = Math.max(hbMs, seenMs);
  const online = typeof d.online === "boolean"
    ? d.online
    : (lastActiveMs > 0 && (Date.now() - lastActiveMs) < 5 * 60 * 1000);
  const onlineLabel = online ? "Online" : "Offline";
  const lastActiveIso = lastActiveMs > 0 ? new Date(lastActiveMs).toISOString() : null;
  // Inventory staleness (uses ONLY already-returned fields: heartbeatAgeSeconds,
  // lastHeartbeat, lastSeen). Stale when the heartbeat is older than 120s or
  // the last contact is older than 5 min - the operator should rescan.
  const hbAgeSecs = typeof d.heartbeatAgeSeconds === "number" && Number.isFinite(d.heartbeatAgeSeconds)
    ? d.heartbeatAgeSeconds
    : (hbMs > 0 ? Math.round((Date.now() - hbMs) / 1000) : null);
  const lastActiveAgeMs = lastActiveMs > 0 ? Date.now() - lastActiveMs : Number.POSITIVE_INFINITY;
  const isStaleInventory = (hbAgeSecs != null && hbAgeSecs > 120) || lastActiveAgeMs > 5 * 60 * 1000;
  const staleMsg = hbAgeSecs != null
    ? `Inventory stale - last heartbeat ${hbAgeSecs}s ago, rescan`
    : (lastActiveIso ? `Inventory stale - last seen ${timeAgo(lastActiveIso)}, rescan` : "Inventory stale - no heartbeat yet, rescan");

  return (
    <Shell active="/devices">
      <PageHeader
        title="Device details"
        subtitle="Host inventory, findings and remediation history"
        actions={
          <div className="flex items-center gap-2 flex-wrap">
            {canApprove ? (
              <Button variant="secondary" onClick={handleRescan} loading={rescanLoading}>
                <Radar size={14} className="shrink-0" />Rescan now
              </Button>
            ) : (
              unavailableAction({ label: "Rescan now", reason: refused("asks this host's agent to run a vulnerability scan now, and applies the result to the findings queue"), icon: <Radar size={14} className="shrink-0" /> })
            )}
            {canApprove && remList.length > 0 && (
              <Select
                value={remTarget?.id || ""}
                onChange={v => setRemFindingId(v == null ? "" : String(v))}
                aria-label="Pick which finding to remediate"
                className="w-[260px] max-w-[260px] min-w-[260px]"
              >
                <Select.Trigger className="bg-[var(--bg-input)] border border-[var(--border-default)] rounded-md px-2 py-1.5 mono text-xs text-text-primary max-w-full">
                  <Select.Value />
                  <Select.Indicator />
                </Select.Trigger>
                <Select.Popover>
                  <ListBox>
                    {remList.map((f: any) => (
                      <ListBox.Item key={f.id} id={f.id} textValue={`${f.vulnerability?.cveId || f.id} · risk ${f.riskScore ?? "—"}`}>
                        {(f.vulnerability?.cveId || f.id) + ` · risk ${f.riskScore ?? "—"}`}
                        <ListBox.ItemIndicator />
                      </ListBox.Item>
                    ))}
                  </ListBox>
                </Select.Popover>
              </Select>
            )}
            {/* The page-level Remediate targets whatever the dropdown holds, so
                its gate is the predicate applied to THAT finding — the same
                one the row action beside it uses, and the same one the
                dashboard and the queue use. It used to ask only `canApprove`,
                so a host whose every finding was `verified_fixed` or
                `in_progress` still handed the operator an enabled Remediate
                and a 409. The dropdown's fallback list still admits such a
                finding when no actionable one exists, and now the button says
                why instead of pretending.
                Three distinct reasons, because they are three different
                operator situations: no finding at all, a role that may not
                write, and a finding the server will refuse. */}
            {remEligibility && remEligibility.allowed ? (
              <Button variant="primary" onClick={() => handleRemediate()} disabled={!remTarget || !!actionBusy}>
                <Wrench size={14} className="shrink-0" />Remediate
              </Button>
            ) : !remTarget ? (
              unavailableAction({
                label: "Remediate",
                // Names the ACTION it is refusing, which a subject-shaped reason
                // must: the sentence sits on a control announced as "Remediate",
                // and a refusal sharing no word with its own control's name
                // explains nothing (`unavailable-action.tsx`).
                reason: "Remediate: no finding on this host can take a package task — every finding here is an OS one, and a package update cannot fix an OS build. Use the KB remediation flow for those.",
                variant: "primary",
                icon: <Wrench size={14} className="shrink-0" />,
              })
            ) : (
              unavailableAction({
                label: "Remediate",
                // MERGED (FE-038 x FE-010): the GATE is the eligibility
                // predicate over the SELECTED finding, not the role — this page
                // used to answer "may this be remediated?" from `canApprove`
                // alone, so a host whose every finding was `verified_fixed` or
                // `in_progress` still handed the operator an enabled Remediate
                // and a 409. The SENTENCE is still derived: the predicate
                // composes it through `refusalSentence` from PERM_MAP plus the
                // per-control consequence clause passed at the call site below.
                reason: remEligibility!.reason,
                variant: "primary",
                icon: <Wrench size={14} className="shrink-0" />,
              })
            )}
            {canApprove ? (
              <Button variant="ghost" onClick={() => { setRollbackTaskId(""); setRollbackOpen(true); }} disabled={!rollback.options.length || !!actionBusy}>
                <Undo2 size={14} className="shrink-0" />Rollback
              </Button>
            ) : (
              unavailableAction({ label: "Rollback", reason: refused("orders this host to reinstall the package version it was patched away from"), variant: "ghost", icon: <Undo2 size={14} className="shrink-0" /> })
            )}
            {canApprove ? (
              <Button variant="ghost" onClick={handleRefreshInventory}>
                <RefreshCw size={14} className="shrink-0" />Refresh
              </Button>
            ) : (
              unavailableAction({ label: "Refresh", reason: refused("asks the agent for a fresh package inventory and replaces what the console shows"), variant: "ghost", icon: <RefreshCw size={14} className="shrink-0" /> })
            )}
            {canApprove ? (
              <Button variant="secondary" onClick={() => setSnapOpen(true)} disabled={!!actionBusy}>
                <Camera size={14} className="shrink-0" />Snapshot
              </Button>
            ) : (
              unavailableAction({ label: "Snapshot", reason: refused("captures the installed package list as evidence that can be attached to a finding"), icon: <Camera size={14} className="shrink-0" /> })
            )}
            {canApprove ? (
              <Button variant="ghost" onClick={() => setRebootOpen(true)} disabled={!!actionBusy}>
                <Power size={14} className="shrink-0" />Reboot
              </Button>
            ) : (
              unavailableAction({ label: "Reboot", reason: refused("restarts this host so a pending remediation takes effect, which drops every session on it"), variant: "ghost", icon: <Power size={14} className="shrink-0" /> })
            )}
          </div>
        }
      />
      <Content>
        {loadError && <div className="mb-3"><ErrorState message={loadError} onRetry={() => setReloadKey((k) => k + 1)} /></div>}
        {/* Pending-reboot signal from the device payload (graceful when the
            backend doesn't send it — nothing renders). Device detail only. */}
        {d?.pendingReboot?.flag ? (
          <Alert status="warning">
            <Alert.Indicator />
            <Alert.Content>
              <Alert.Title className="text-xs font-semibold">Pending reboot</Alert.Title>
              <Alert.Description className="text-xs">
                This host reported that a reboot is required
                {typeof d.pendingReboot.reason === "string" && d.pendingReboot.reason ? ` — ${d.pendingReboot.reason}` : " (for example, staged updates)"}
                {d.pendingReboot.since && !Number.isNaN(new Date(d.pendingReboot.since).getTime()) ? ` · since ${new Date(d.pendingReboot.since).toLocaleString()}` : ""}.
                Schedule one with the Reboot action above.
              </Alert.Description>
            </Alert.Content>
          </Alert>
        ) : null}
        {/* Hotfix-coverage plausibility (backend heuristic): a Windows host
            reporting very few KB rows against many open OS findings means the
            collector is missing cumulative updates — treat patch state with
            suspicion. Renders nothing when the backend sends no field. */}
        {d?.hotfixCoverage?.implausible ? (
          <Alert status="warning">
            <Alert.Indicator />
            <Alert.Content>
              <Alert.Title className="text-xs font-semibold">Hotfix inventory looks incomplete</Alert.Title>
              <Alert.Description className="text-xs">
                {d.hotfixCoverage.reason || "Only a few KB hotfixes were reported for this Windows host."}
                {" "}Findings may overstate real exposure — check the agent&apos;s hotfix collector.
              </Alert.Description>
            </Alert.Content>
          </Alert>
        ) : null}
        {isStaleInventory ? (
          <Alert status="warning" className="border-warning">
            <Alert.Indicator />
            <Alert.Content>
              <Alert.Title className="text-xs font-semibold">Inventory stale</Alert.Title>
              <Alert.Description className="text-xs">{staleMsg}</Alert.Description>
            </Alert.Content>
          </Alert>
        ) : null}

        {/* Identity + vendor support side by side: the two summary cards share
            one row on wide screens and stack on narrow ones. */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 items-start">
        <Card>
          <Link href="/devices" className="mono text-xs text-accent hover:underline inline-flex items-center gap-1 mb-2">
            <ArrowLeft size={14} className="shrink-0" />All devices
          </Link>
          <div className="flex items-center gap-3 flex-wrap">
            <div className="flex items-center gap-3 flex-wrap">
              <span className={`inline-block h-2.5 w-2.5 rounded-full ${online ? "bg-[var(--success)]" : "bg-[var(--vermilion)]"}`} aria-hidden />
              <span className="display text-xl font-bold">{d.hostname}</span>
              <Chip color="default" variant="soft" size="sm">{d.group || "default"}</Chip>
              <Chip color={online ? "success" : "danger"} variant="soft" size="sm">{onlineLabel}</Chip>
              {isStaleInventory && (
                // The Chip is not interactive, so Tooltip.Trigger IS the right
                // contract here (HeroUI's non-interactive trigger) - it just
                // needed a stable accessible name, which it never had.
                <Tooltip>
                  <Tooltip.Trigger aria-label={`Inventory is stale - ${staleMsg}`}>
                    <span className="inline-flex"><Chip color="warning" variant="soft" size="sm">{staleMsg}</Chip></span>
                  </Tooltip.Trigger>
                  <Tooltip.Content>Inventory is older than 120s (heartbeat) or 5 min (last seen) - use Rescan now</Tooltip.Content>
                </Tooltip>
              )}
              {d.provisionHealth && (
                <Chip color="warning" variant="soft" size="sm">Manager {d.provisionHealth.kind} failing ×{d.provisionHealth.consecutiveFailures}</Chip>
              )}
              {d.certFingerprint && <Chip color="default" variant="soft" size="sm" className="font-mono text-2xs">Certificate verified</Chip>}
              {canEditDeviceContext && (
                <Button variant="ghost" onClick={() => setContextEditOpen(true)}>Edit details</Button>
              )}
              {canDeleteDevice && (
                <DeleteDeviceButton
                  deviceId={String(d.id)}
                  hostname={d.hostname || String(d.id)}
                  online={online}
                  findingCount={findingsTotal}
                  compact
                  onDeleted={() => { router.push("/devices"); }}
                />
              )}
            </div>
          </div>
          <dl className="text-sm text-text-secondary mt-2 space-y-1">
            <div className="flex gap-2"><dt className="text-text-muted w-36 shrink-0">Operating system</dt><dd>{prettyOs(d.os, d.osVersion)}</dd></div>
            <div className="flex gap-2"><dt className="text-text-muted w-36 shrink-0">Architecture</dt><dd>{d.arch}</dd></div>
            <div className="flex gap-2"><dt className="text-text-muted w-36 shrink-0">Criticality</dt><dd>tier {d.criticality}</dd></div>
            <div className="flex gap-2"><dt className="text-text-muted w-36 shrink-0">Owner</dt><dd>{d.owner || "Unassigned"}</dd></div>
            <div className="flex gap-2"><dt className="text-text-muted w-36 shrink-0">Environment</dt><dd>{d.environment || "Unknown"}</dd></div>
            <div className="flex gap-2"><dt className="text-text-muted w-36 shrink-0">Internet-facing</dt><dd>{d.internetFacing === true ? "Yes — operator asserted" : d.internetFacing === false ? "No — operator asserted" : "Unknown — not asserted"}</dd></div>
            <div className="flex gap-2"><dt className="text-text-muted w-36 shrink-0">Risk model</dt><dd>{d.riskModel?.enabled ? "Risk model v2 — context is scored" : "Risk model v1 — context is not scored"}</dd></div>
            <div className="flex gap-2"><dt className="text-text-muted w-36 shrink-0">Exposure</dt><dd>{d.assetExposure ? `exposure ${d.assetExposure.exposure}/10 via ${d.assetExposure.source}` : "unknown"}</dd></div>
            <div className="flex gap-2"><dt className="text-text-muted w-36 shrink-0">Last seen</dt><dd>{lastActiveIso ? <>{timeAgo(lastActiveIso)} ({fmtDateTime(lastActiveIso)})</> : "never"}</dd></div>
            <div className="flex gap-2"><dt className="text-text-muted w-36 shrink-0">IP address</dt><dd>{ip || "unknown"}</dd></div>
          </dl>
          <div className="mono text-2xs text-text-muted mt-2 pt-2 border-t border-[var(--border-default)] flex flex-wrap gap-x-4 gap-y-1">
            <span title="Stable, human-readable host identity">Host ID: {d.hostId || "—"}</span>
            <span title="Internal device key used by URLs and tasks">Device key: {d.id}</span>
            <span>TLS fingerprint: {d.certFingerprint ? shortHash(d.certFingerprint) : "—"}</span>
          </div>
        </Card>

        {/* Lifecycle card — human sentences, not raw field dumps */}
        <Card
          title="Vendor support"
          subtitle="How long this operating system still receives security updates"
          actions={
            <Link href={`/eol?state=${encodeURIComponent(d.lifecycle?.state || "unknown")}`} className="mono text-xs text-accent hover:underline">
              Open Lifecycle page →
            </Link>
          }
        >
          <div className="flex items-center gap-3 flex-wrap">
            <EolStateBadge state={d.lifecycle?.state} />
            <span className="text-sm text-text-secondary">
              {d.lifecycle?.state === "eol" && eolDateFromDaysSince(d.lifecycle?.daysSinceEol)
                ? <>Support ended <strong>{eolDateFromDaysSince(d.lifecycle?.daysSinceEol)}</strong> — about {d.lifecycle?.daysSinceEol} days ago. The vendor issues no security fixes for this release anymore, including paid programs. Replace the OS or isolate the host.</>
                : EOL_DATE_STATES.includes(d.lifecycle?.state) && eolDateFromDaysSince(d.lifecycle?.daysSinceEol)
                  ? <>Standard support ended <strong>{eolDateFromDaysSince(d.lifecycle?.daysSinceEol)}</strong> — about {d.lifecycle?.daysSinceEol} days ago. Security fixes now arrive only through paid extended support — verify this host is enrolled, otherwise treat it as unpatched.</>
                  : d.lifecycle?.state === "approaching_eol"
                    ? "Approaching end of life — plan the upgrade now; see the Lifecycle page for exact dates."
                    : d.lifecycle?.state === "supported"
                      ? "Fully supported by the vendor — receiving regular security updates."
                      : "Support status could not be determined for this operating system."}
            </span>
          </div>
          <div className="mt-2 flex items-center gap-3 flex-wrap">
            {d.lifecycle?.exception ? (
              <span className="inline-flex items-center gap-2">
                {/* color="accent": valid HeroUI v3 Chip color → brand --accent (globals.css). */}
                <Chip color="accent" variant="soft" size="sm">{exceptionStateLabel(d.lifecycle.exception.state)}</Chip>
                <span className="text-xs text-text-secondary">
                  An approved exception keeps this host exempt from EOL SLA rules for {d.lifecycle.exception.daysLeft} more days (until {fmtDateTime(d.lifecycle.exception.expiresAt)}).
                </span>
              </span>
            ) : (
              <span className="text-xs text-text-muted">No exception has been requested for this host.</span>
            )}
          </div>
          <div className="mt-2 flex items-center gap-3 flex-wrap">
            {canApprove ? (
              <Button variant="secondary" onClick={() => setExcModalOpen(true)}><FilePlus2 size={14} className="shrink-0" />Request exception</Button>
            ) : (
              unavailableAction({ label: "Request exception", reason: refused("records a time-boxed exception to this host's end-of-life date, so the fleet report stops counting it as an unapproved risk"), icon: <FilePlus2 size={14} className="shrink-0" /> })
            )}
            {/* Link moved to the card corner (actions) — see above. */}
          </div>
        </Card>
        </div>

        <Card
          title={`Network & services (${ports.length} port${ports.length === 1 ? "" : "s"} · ${services.length} service${services.length === 1 ? "" : "s"})`}
          subtitle="Latest agent snapshot — osquery enriches it on Linux when the mirrored .deb is installed"
        >
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
            <div className="min-w-0">
              <div className="text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Listening ports</div>
              {ports.length ? (
                <ScrollShadow className="max-h-[220px] divide-y divide-[var(--border-default)]">
                  {ports.map((p: any, i: number) => {
                    const proc = portProcessLabel(p.process);
                    return (
                      <div key={`${p.port}-${p.proto}-${i}`} className="py-1.5 text-xs min-w-0">
                        <div className="flex items-center gap-2 min-w-0">
                          <span className="mono text-text-primary font-medium shrink-0">{portLabel(p)}</span>
                          <span className="mono text-2xs text-text-muted truncate" title={String(p.local || "")}>{p.local || ""}</span>
                          <span className="ml-auto shrink-0 text-2xs mono uppercase text-text-muted">{String(p.state || p.status || "listen")}</span>
                        </div>
                        {proc && <div className="mono text-2xs text-text-muted truncate" title={String(p.process || "")}>{proc}</div>}
                      </div>
                    );
                  })}
                </ScrollShadow>
              ) : (
                <div className="text-xs text-text-muted py-3">No port snapshot yet — the agent reports one with each inventory.</div>
              )}
            </div>
            <div className="min-w-0">
              <div className="text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Running services</div>
              {services.length ? (
                <ScrollShadow className="max-h-[220px] divide-y divide-[var(--border-default)]">
                  {services.map((s: any, i: number) => (
                    <div key={`${s.name}-${i}`} className="py-1.5 flex items-center justify-between gap-2 text-xs">
                      <span className="mono truncate" title={String(s.name || "")}>{s.name || "—"}</span>
                      <Chip color={/running/i.test(String(s.status)) ? "success" : "default"} variant="soft" size="sm" className="shrink-0">{String(s.status || "unknown")}</Chip>
                    </div>
                  ))}
                </ScrollShadow>
              ) : (
                <div className="text-xs text-text-muted py-3">No service snapshot yet — the agent reports one with each inventory.</div>
              )}
            </div>
          </div>
        </Card>

        {/* Posture card - configuration hardening (Lynis on Linux/macOS,
            Apotrope on Windows). Read-only auditor output; the platform
            never executes the tools' own remediation commands. */}
        <Card
          title="Security posture"
          subtitle="Configuration hardening audit - read-only (Lynis on Linux, Apotrope on Windows)"
          actions={
            <div className="flex items-center gap-2">
              <Link href="/posture" className="mono text-xs text-accent hover:underline">Open Posture page →</Link>
              {/* Same gate as app/posture/page.tsx (`canAct`). Requesting an
                  audit is a write (POST /posture/devices/:id/audit-request) and
                  every sibling action on this page is gated — a Viewer saw an
                  enabled button here and ate "Posture audit failed: 403". */}
              {canApprove ? (
                <Button variant="secondary" disabled={postureBusy} onClick={runPostureAudit}>
                  <Radar size={14} className="shrink-0" />{postureBusy ? "Requested..." : "Run audit now"}
                </Button>
              ) : (
                unavailableAction({ label: "Run audit now", reason: refused("asks the agent to run a Lynis/Apotrope posture audit and files the result against this host"), icon: <Radar size={14} className="shrink-0" /> })
              )}
            </div>
          }
        >
          {posture?.skipped ? (
            <Alert status="warning" className="text-xs">
              <Alert.Indicator />
              <Alert.Content>
                <Alert.Description>
                  This host cannot be audited: {String(posture.reason || "the auditor is out of scope for this OS build")}.
                  {" No score will ever appear here until the OS reaches the auditor's supported floor (Apotrope needs Windows 10 21H2 or later)."}
                </Alert.Description>
              </Alert.Content>
            </Alert>
          ) : posture ? (
            <div className="space-y-3">
              <div className="flex items-center gap-4 flex-wrap">
                <div className="flex items-baseline gap-2">
                  <span className="display text-3xl font-bold">{posture.score}</span>
                  <span className="text-xs text-text-muted">/ 100</span>
                </div>
                {(() => {
                  const meta: Record<string, { color: any; label: string }> = {
                    A: { color: "success", label: "Excellent" },
                    B: { color: "accent", label: "Good" },
                    C: { color: "warning", label: "Fair" },
                    D: { color: "warning", label: "Poor" },
                    F: { color: "danger", label: "Critical" },
                  };
                  const m = meta[String(posture.grade || "").toUpperCase()] || { color: "default" as const, label: "ungraded" };
                  return <Chip color={m.color} variant="soft">{posture.grade || "?"} · {m.label}</Chip>;
                })()}
                <div className="text-xs text-text-secondary space-y-0.5">
                  <div>{posture.tool === "lynis" ? "Lynis" : posture.tool === "apotrope" ? "Apotrope" : "Auditor"} {posture.toolVersion || ""}{posture.createdAt ? ` · ${fmtDateTime(posture.createdAt)}` : ""}</div>
                  <div>{posture.failedCount ?? 0} failed · {posture.warnedCount ?? 0} warnings · {posture.passedCount ?? 0} passed</div>
                </div>
              </div>
              {/* Score trend sparkline (last 20 audits, pure SVG, no new
                  deps). Absent when the history endpoint is missing or
                  there are fewer than 2 points - the card is unchanged. */}
              {postureHistory.length >= 2 ? (() => {
                const W = 220;
                const H = 48;
                const PAD = 4;
                const scores = postureHistory.map((a: any) => {
                  const s = Number(a.score);
                  return Math.max(0, Math.min(100, Number.isFinite(s) ? s : 0));
                });
                const n = scores.length;
                const xy = scores.map((s: number, i: number) => {
                  const x = n === 1 ? W / 2 : PAD + (i / (n - 1)) * (W - PAD * 2);
                  const y = H - PAD - (s / 100) * (H - PAD * 2);
                  return `${x.toFixed(1)},${y.toFixed(1)}`;
                });
                const last = scores[n - 1];
                const first = scores[0];
                const lastXY = xy[n - 1].split(",");
                return (
                  <div>
                    <div className="text-2xs text-text-muted">Score trend (last {n} audits): {first} -&gt; {last}</div>
                    <svg width={W} height={H} viewBox={`0 0 ${W} ${H}`} role="img" aria-label={`Posture score trend, last ${n} audits`}>
                      <polyline points={xy.join(" ")} fill="none" stroke="var(--accent)" strokeWidth="2" strokeLinejoin="round" strokeLinecap="round" />
                      <circle cx={lastXY[0]} cy={lastXY[1]} r="3" fill="var(--accent)" />
                    </svg>
                  </div>
                );
              })() : null}
              {posture.findings?.length ? (
                <ScrollShadow className="max-h-64 border border-[var(--border-default)] rounded-lg">
                  <ul className="divide-y divide-[var(--border-default)]">
                    {posture.findings.map((f: any) => (
                      <li key={f.id || f.checkId} className="px-3 py-2 flex items-start gap-2 text-xs">
                        <Chip color={f.status === "fail" ? "danger" : "warning"} variant="soft" size="sm" className="shrink-0 uppercase">{f.status === "fail" ? "fail" : "warn"}</Chip>
                        <div className="min-w-0">
                          <span className="mono text-text-muted">{f.checkId}</span>
                          {f.cisId ? <span className="mono text-text-muted"> · CIS {f.cisId}</span> : null}
                          <span className="text-text-secondary"> — {f.title || f.detail || "check reported a weakness"}</span>
                          {f.suggestion && f.suggestion !== "-" ? <div className="text-text-muted mt-0.5">Fix: {f.suggestion}</div> : null}
                        </div>
                      </li>
                    ))}
                  </ul>
                </ScrollShadow>
              ) : (
                <p className="text-xs text-text-muted">The latest audit found no failed or warning checks.</p>
              )}
            </div>
          ) : (
            <p className="text-xs text-text-muted">
              No posture audit yet. Run one now — the agent provisions Lynis (Linux) or Apotrope (Windows) from this server, runs it read-only, and reports the score here.
              {" "}Apotrope requires Windows 10 21H2+; older Windows builds report an explicit skip instead of an audit.
            </p>
          )}
        </Card>

        {/* Findings first, full width: the table needs the same horizontal
            room as the Findings page (it was squeezed into a half-width
            column before). Installed software follows below. */}
        <div className="space-y-5">
          <Card title={`Findings (${findingsTotal.toLocaleString()})`} subtitle="Vulnerabilities detected on this host — same layout as the Findings page">
            {/* Search + pagination run SERVER-side: the queue can hold
                thousands of rows and the old unpaginated fetch capped at the
                API's 500-row default (card showed the wrong count and only a
                truncated slice). Search hits cveId/description/aliases. */}
            {/* Filters — SAME bar as the Findings page (same order, same labels,
                same server params), minus the Device dropdown: this card is
                already scoped to this host. Sort label mirrors the Findings
                page (KEV first · risk desc · SLA asc). */}
            <div className="flex items-center justify-between gap-3 flex-wrap mb-2">
              <span className="text-xs font-semibold uppercase tracking-wide">Filters</span>
              <span className="mono text-2xs text-text-muted">KEV first · risk desc · SLA asc</span>
            </div>
            <div className="vmr-filter-row flex flex-wrap gap-x-4 gap-y-3 items-start mb-2">
              <div className="flex-1 min-w-[180px]">
                <SearchField
                  value={findingsQInput}
                  onChange={setFindingsQInput}
                  onSubmit={() => { setFindingsQ(findingsQInput); setFindingsPage(1); }}
                  name="findings-search"
                  aria-label="Search findings"
                >
                  <Label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Search CVE</Label>
                  <SearchField.Group>
                    <SearchField.SearchIcon />
                    <SearchField.Input placeholder="CVE ID or description keyword" className="mono text-xs" />
                    <SearchField.ClearButton />
                  </SearchField.Group>
                </SearchField>
              </div>
              <div className="min-w-[140px]">
                <Select
                  value={dGroup || "__all"}
                  onChange={(v) => { const key = v == null ? "" : String(v); setDGroup(key === "__all" ? "" : key); }}
                  placeholder="All groups"
                  aria-label="Group"
                >
                  <Label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Group</Label>
                  <Select.Trigger>
                    <Select.Value />
                    <Select.Indicator />
                  </Select.Trigger>
                  <Select.Popover>
                    <ListBox>
                      <ListBox.Item id="__all" textValue="All groups">All groups<ListBox.ItemIndicator /></ListBox.Item>
                      {(d.group ? [d.group] : []).map((g: string) => (
                        <ListBox.Item key={g} id={g} textValue={g}>{g}<ListBox.ItemIndicator /></ListBox.Item>
                      ))}
                    </ListBox>
                  </Select.Popover>
                </Select>
              </div>
              <div className="min-w-[140px]">
                <Select
                  value={dSeverity}
                  onChange={(v) => setDSeverity(v == null ? "All" : String(v))}
                  placeholder="All"
                  aria-label="Severity"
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
              <div className="flex items-start gap-x-4">
                <div className="date-field-col">
                  <Label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">FirstSeen from</Label>
                  <DatePicker
                    aria-label="First seen from"
                    className="w-full"
                    value={dDateFrom ? parseDate(dDateFrom) : null}
                    onChange={(v) => setDDateFrom(v ? v.toString() : "")}
                  >
                    <DateField.Group fullWidth className="rounded-md border border-[var(--border-default)] bg-[var(--bg-input)] px-2.5">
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
                  <Label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">FirstSeen to</Label>
                  <DatePicker
                    aria-label="First seen to"
                    className="w-full"
                    value={dDateTo ? parseDate(dDateTo) : null}
                    onChange={(v) => setDDateTo(v ? v.toString() : "")}
                  >
                    <DateField.Group fullWidth className="rounded-md border border-[var(--border-default)] bg-[var(--bg-input)] px-2.5">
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
              {/* FE-C006: `whitespace-nowrap` tabs cannot shrink, so without an
                  overflow region the tail is silently clipped off the card at
                  tablet/mobile widths. `min-w-0` on the column plus an
                  `overflow-x-auto` region keeps every status reachable - focusing a
                  tab scrolls it into view - instead of pushing the whole filter bar
                  past the card edge.

                  The tab ids are DERIVED from the one server vocabulary
                  (lib/finding-status.ts). The hand-written list here was SIX of the
                  ten statuses, so on this page a finding that was `in_progress`,
                  `remediation_approved`, `false_positive` or `risk_accepted` could
                  not be isolated at all: the row was visible under "All" and under
                  no tab whatsoever, which is how an analyst ends up reporting "the
                  device page is missing my false positives" when the filter strip
                  simply never had one. */}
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
                    selectedKey={dStatus === FINDING_STATUS_ALL ? FINDING_STATUS_ALL : dStatus.toLowerCase()}
                    onSelectionChange={(k) => setDStatus(String(k))}
                  >
                    <Tabs.ListContainer>
                      <Tabs.List aria-label="Status">
                        {[FINDING_STATUS_ALL, ...FINDING_STATUS_TABS].map(tab => (
                          <Tabs.Tab key={tab} id={tab} className="capitalize mono text-xs whitespace-nowrap">
                            {humanStatus(tab)}
                            <Tabs.Indicator />
                          </Tabs.Tab>
                        ))}
                      </Tabs.List>
                    </Tabs.ListContainer>
                    {[FINDING_STATUS_ALL, ...FINDING_STATUS_TABS].map(tab => <Tabs.Panel key={tab} id={tab}>{null}</Tabs.Panel>)}
                  </Tabs>
                </div>
              </div>
              <div className="ml-auto min-w-[160px]">
                <Label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Risk min: {dRiskMin}</Label>
                <Slider
                  aria-label="Risk min"
                  minValue={0}
                  maxValue={100}
                  step={1}
                  value={dRiskMin}
                  onChange={(v) => setDRiskMin(Array.isArray(v) ? v[0] : v)}
                  className="w-full"
                >
                  <Slider.Track>
                    <Slider.Fill />
                    <Slider.Thumb />
                  </Slider.Track>
                </Slider>
                <div className="flex justify-between mono text-2xs text-text-muted"><span>0</span><span>100</span></div>
              </div>
              <div className="flex flex-col gap-1">
                <span className="block text-2xs font-mono uppercase tracking-wide text-text-muted">KEV only</span>
                <div className="relative -top-2 flex h-10 items-center">
                  <Switch
                    isSelected={dKev}
                    onChange={(v) => setDKev(v)}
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
            <ScrollShadow className="max-h-[420px]">
              <Table>
                  <Table.ResizableContainer onResizeEnd={handleDResizeEnd}>
                  <Table.Content
                    aria-label="Device findings"
                    className="min-w-[760px]"
                    sortDescriptor={dSort ? { column: dSort.column, direction: dSort.dir === "desc" ? "descending" : "ascending" } : undefined}
                    onSortChange={handleDSort}
                  >
                    {/* Same columns/order as the Findings page table, minus
                        the Device column (we're ON the device) and the bulk
                        checkbox (no cross-device selection here). */}
                    <Table.Header className="sticky top-0 z-10">
                      <Table.Column id="package" defaultWidth={dColWidths.package ?? "2fr"} minWidth={150}>
                        Package
                        <Table.ColumnResizer />
                      </Table.Column>
                      <Table.Column allowsSorting id="cve" isRowHeader defaultWidth={dColWidths.cve ?? "1fr"} minWidth={130}>
                        {({ sortDirection }: any) => (
                          <>
                            <Table.SortableColumnHeader sortDirection={sortDirection}>CVE</Table.SortableColumnHeader>
                            <Table.ColumnResizer />
                          </>
                        )}
                      </Table.Column>
                      <Table.Column id="description" defaultWidth={dColWidths.description ?? "2fr"} minWidth={200}>
                        Description
                        <Table.ColumnResizer />
                      </Table.Column>
                      <Table.Column allowsSorting id="risk" defaultWidth={dColWidths.risk ?? "1fr"} minWidth={70}>
                        {({ sortDirection }: any) => (
                          <>
                            <Table.SortableColumnHeader sortDirection={sortDirection}>Risk</Table.SortableColumnHeader>
                            <Table.ColumnResizer />
                          </>
                        )}
                      </Table.Column>
                      <Table.Column allowsSorting id="status" defaultWidth={dColWidths.status ?? "1fr"} minWidth={110}>
                        {({ sortDirection }: any) => (
                          <>
                            <Table.SortableColumnHeader sortDirection={sortDirection}>Status</Table.SortableColumnHeader>
                            <Table.ColumnResizer />
                          </>
                        )}
                      </Table.Column>
                      <Table.Column allowsSorting id="sla" defaultWidth={dColWidths.sla ?? "1fr"} minWidth={110}>
                        {({ sortDirection }: any) => (
                          <>
                            <Table.SortableColumnHeader sortDirection={sortDirection}>SLA due</Table.SortableColumnHeader>
                            <Table.ColumnResizer />
                          </>
                        )}
                      </Table.Column>
                      <Table.Column>Actions</Table.Column>
                    </Table.Header>
                    <Table.Body
                      renderEmptyState={() => (
                        <div className="text-center py-3 text-text-muted text-xs">
                          {!findings.length && !findingsError && <>{findingsQ ? "No findings match the search." : "No findings on this host."}</>}
                          {findingsError && !findings.length && <>Failed to load findings. <Button variant="ghost" size="sm" className="h-auto px-1 underline" onPress={() => setReloadKey((k) => k + 1)}>Retry</Button></>}
                        </div>
                      )}
                    >
                      {findings.map((f: any) => (
                        <Table.Row key={f.id} id={f.id}>
                          <Table.Cell>
                            <span className="block truncate mono text-2xs text-text-secondary max-w-[160px]" title={pkgOf(f)}>{pkgOf(f)}</span>
                          </Table.Cell>
                          <Table.Cell>
                            <div className="flex items-center gap-1.5 flex-wrap">
                              <span className="mono text-xs font-semibold">{f.vulnerability?.cveId ?? "—"}</span>
                              {f.vulnerability?.kev && <Chip color="danger" variant="soft" size="sm">KEV</Chip>}
                            </div>
                          </Table.Cell>
                          <Table.Cell>
                            {/* line-clamp mechanics inline: the `block`
                                utility beats line-clamp-2's display rule in
                                the cascade (same specificity, order wins),
                                which silently unclamped this cell. Inline
                                style always wins; title keeps full text. */}
                            <span
                              className="text-xs text-text-secondary max-w-[380px]"
                              style={{ display: "-webkit-box", WebkitBoxOrient: "vertical", WebkitLineClamp: 2, overflow: "hidden" }}
                              title={f.vulnerability?.description ?? undefined}
                            >{f.vulnerability?.description ?? "—"}</span>
                          </Table.Cell>
                          <Table.Cell>
                            <span className="mono text-xs">{f.riskScore}</span>
                          </Table.Cell>
                          <Table.Cell>
                            <Chip
                              color={statusChipColor(f.status)}
                              variant="soft"
                              size="sm"
                            >
                              {humanStatus(f.status)}
                            </Chip>
                          </Table.Cell>
                          <Table.Cell>
                            <span className="mono text-xs">{f.slaDue ? new Date(f.slaDue).toLocaleDateString() : "—"}</span>
                          </Table.Cell>
                          <Table.Cell>
                            {/* FE-C010: the enabled row actions put the real Button
                                straight under <Tooltip> (HeroUI's documented contract
                                for an interactive trigger) instead of nesting it in a
                                role="button" Tooltip.Trigger. The unavailable one keeps
                                a genuine disabled Button and adds exactly ONE named
                                focusable control that explains it. */}
                            <div className="flex items-center gap-1">
                              {deviceRowRemediation(f)}
                              <Tooltip>
                                <Button variant="ghost" size="sm" aria-label="Evidence" onClick={() => fetchEvidence(f)} loading={evLoadingId === f.id} className="text-accent" title="Evidence"><FileText size={14} className="shrink-0" /></Button>
                                <Tooltip.Content>Evidence</Tooltip.Content>
                              </Tooltip>
                            </div>
                          </Table.Cell>
                        </Table.Row>
                      ))}
                    </Table.Body>
                  </Table.Content>
                  </Table.ResizableContainer>
              </Table>
            </ScrollShadow>
            <div className="pt-2 border-t border-[var(--border-default)]">
              <Pager
                page={findingsPage}
                totalPages={Math.max(1, Math.ceil(findingsTotal / FINDINGS_PAGE_SIZE))}
                pageSize={FINDINGS_PAGE_SIZE}
                pageSizes={[20, 50, 100]}
                total={findingsTotal}
                onPage={(p) => setFindingsPage(p)}
                onPageSize={(s) => { setFindingsPageSize(s); setFindingsPage(1); }}
              />
              <div className="mono text-[11px] text-text-muted pt-1">
                Sorted KEV-first, risk desc — <Link href={`/findings?deviceId=${deviceId}`} className="text-accent underline underline-offset-2">view all in Findings</Link>
              </div>
            </div>
          </Card>

          <Card
            title={`Installed software (${sw.length})`}
            subtitle="Everything the agent inventoried on this host"
            actions={
              <Button variant="ghost" size="sm" onClick={() => setSwOpen((v) => !v)}>
                {swOpen ? <>Hide <ChevronUp size={14} className="shrink-0" /></> : <>Show all <ChevronDown size={14} className="shrink-0" /></>}
              </Button>
            }
          >
            {swOpen && (
            <>
            <SearchField
              value={swQuery}
              onChange={(v: string) => setSwQuery(v || "")}
              aria-label="Search installed software"
              className="mb-2"
            >
              <SearchField.Group>
                <SearchField.SearchIcon />
                <SearchField.Input placeholder="Filter by package name, version or CPE" className="mono text-xs" />
                <SearchField.ClearButton />
              </SearchField.Group>
            </SearchField>
            <div className="text-2xs mono text-text-muted mb-1">
              {swFiltered.length === sw.length
                ? `${sw.length.toLocaleString()} packages`
                : `${swFiltered.length.toLocaleString()} of ${sw.length.toLocaleString()} packages`}
            </div>
            <ScrollShadow className="max-h-[260px] divide-y divide-[var(--border-default)] mono text-xs">
              {swFiltered.map((s: any, i: number) => {
                // "Scanner says patched": this package is installed but the
                // host's trivy run reported it clean (Ubuntu backports) or it
                // carries only resolved findings — no re-flagging needed.
                const patched = (data.scannerPatchedNames || []).includes(String(s.name).toLowerCase());
                return (
                <div key={`${s.name}-${s.version}-${i}`} className="py-1.5 flex justify-between gap-3">
                  <span className="min-w-0 flex-1 break-words">
                    {s.name} {s.version}
                    {patched && <span className="ml-1.5 text-2xs px-1 rounded bg-teal-500/10 text-teal-600 dark:text-teal-400 border border-teal-500/30" title="Installed, but the host scanner reported it clean (distro backport) or its findings were resolved — no action needed">scanner: patched</span>}
                  </span>
                  <span className="text-text-muted truncate max-w-[45%] shrink-0" title={s.cpe || undefined}>
                    {s.cpe || ""}
                  </span>
                </div>
                );
              })}
              {!swFiltered.length && <div className="text-text-muted py-2">{sw.length ? "No package matches that filter." : "No software inventoried"}</div>}
            </ScrollShadow>
            </>
            )}
          </Card>
        </div>

        <Card
          title={`Remediation tasks (${tasks.length})`}
          subtitle="Remediation actions dispatched to this host — approve in the Remediations queue, verify after execution"
          actions={
            <Button variant="ghost" size="sm" onClick={() => setTasksOpen((v) => !v)}>
              {tasksOpen ? <>Hide <ChevronUp size={14} className="shrink-0" /></> : <>Show all <ChevronDown size={14} className="shrink-0" /></>}
            </Button>
          }
        >
          {tasksOpen && (
          <div className="overflow-auto">
            <Table variant="secondary">
              <Table.ScrollContainer>
                <Table.Content aria-label="Remediation tasks" className="min-w-[700px]">
                  <Table.Header>
                    <Table.Column isRowHeader>ID</Table.Column>
                    <Table.Column>Action</Table.Column>
                    <Table.Column>Status</Table.Column>
                      <Table.Column>Created</Table.Column>
                    <Table.Column>Params</Table.Column>
                  </Table.Header>
                  <Table.Body
                    renderEmptyState={() => (
                      <>
                        {!tasks.length && !tasksError && (
                          <div className="text-center py-3 text-text-muted text-xs">No remediation tasks</div>
                        )}
                        {tasksError && !tasks.length && (
                          <div className="py-3">
                            <Alert status="danger">
                              <Alert.Indicator />
                              <Alert.Content>
                                <Alert.Description className="text-xs text-center">Failed to load remediation tasks. <Button variant="ghost" size="sm" className="h-auto px-1 underline" onPress={() => setReloadKey((k) => k + 1)}>Retry</Button></Alert.Description>
                              </Alert.Content>
                            </Alert>
                          </div>
                        )}
                      </>
                    )}
                  >
                    {tasks.map((t: any) => (
                      <Table.Row key={t.id} id={t.id}>
                        <Table.Cell><span className="mono text-2xs" title={t.id}><span aria-hidden>{t.id.slice(-10)}</span><span className="sr-only">{t.id}</span></span></Table.Cell>
                        <Table.Cell>
                          <Tooltip>
                            <Tooltip.Trigger aria-label={`${humanAction(t.action)} (raw action: ${t.action})`}><span>{humanAction(t.action)}</span></Tooltip.Trigger>
                            <Tooltip.Content>{t.action}</Tooltip.Content>
                          </Tooltip>
                        </Table.Cell>
                        <Table.Cell>
                          <Chip color={statusChipColor(t.status)} variant="soft" size="sm">
                            {humanStatus(t.status)}
                          </Chip>
                          {/* Offline-wait telemetry: a scheduled task waiting on a device
                              that has been offline since before it was scheduled. */}
                          {t.status === "scheduled" && !d?.online && d?.lastHeartbeat && t.createdAt && new Date(d.lastHeartbeat).getTime() < new Date(t.createdAt).getTime() && (
                            <Tooltip>
                              <Tooltip.Trigger aria-label="Delivery pending - agent offline"><span className="ml-1 text-2xs text-text-muted underline decoration-dotted">delivery pending</span></Tooltip.Trigger>
                              <Tooltip.Content>Agent offline since {new Date(d.lastHeartbeat).toLocaleString()} — the task dispatches when the agent checks in</Tooltip.Content>
                            </Tooltip>
                          )}
                        </Table.Cell>
                        <Table.Cell><span className="mono text-2xs">{fmtDateTime(t.createdAt)}</span></Table.Cell>
                        <Table.Cell>
                          {/* Labelled facts, not a truncated JSON blob. The raw
                              object stays available on hover for forensics. */}
                          <Tooltip>
                            <Tooltip.Trigger>
                              <span className="mono text-2xs text-text-secondary inline-block max-w-[260px] truncate">
                                {taskParamSummary(t.paramsJson)}
                              </span>
                            </Tooltip.Trigger>
                            <Tooltip.Content>
                              <pre className="mono text-2xs whitespace-pre-wrap max-w-[380px]">{JSON.stringify(t.paramsJson, null, 2)}</pre>
                            </Tooltip.Content>
                          </Tooltip>
                        </Table.Cell>
                      </Table.Row>
                    ))}
                  </Table.Body>
                </Table.Content>
              </Table.ScrollContainer>
            </Table>
          </div>
          )}
        </Card>

        <div ref={evidenceRef} id="evidence" className="scroll-mt-4">
          <h3 className="text-sm font-semibold mb-2">Evidence{evFor ? <span className="text-text-muted font-normal"> — {evFor}</span> : null}</h3>
          {evLoadingId && <div className="mono text-xs text-text-muted mb-2">Loading evidence…</div>}
          {evError && <div className="mono text-xs text-text-secondary border border-[var(--border-default)] bg-[var(--bg-code)] rounded px-2 py-1.5 mb-2">{evError}</div>}
          <EvidenceDiff {...evidenceDiffProps(evidence, { hostname: d?.hostname })} />
          {!evidence && !evError && <div className="mono text-xs text-text-muted mt-2">Select a finding and choose “View evidence” (or run verify) to load the before/after diff.</div>}
        </div>
      </Content>
      {/* Rollback reason modal (audited) */}
      <Modal.Backdrop isOpen={rollbackOpen} onOpenChange={(open) => { if (!open) setRollbackOpen(false); }}>
        <Modal.Container>
          <Modal.Dialog aria-label="Rollback reason" className="sm:max-w-md">
            <Modal.CloseTrigger />
            <Modal.Header>
              <Modal.Heading>Rollback remediation</Modal.Heading>
            </Modal.Header>
            <Modal.Body>
              <div className="space-y-3">
                {/* The task that will be rolled back, NAMED. This modal used to
                    carry no task identity at all while the POST targeted
                    `tasks.find(success) || tasks[0]` - a rollback is a
                    state-changing audited action, not a guess. */}
                {rollback.options.length ? (
                  rollback.ambiguous ? (
                    <div>
                      <Label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Task to roll back *</Label>
                      <Select
                        aria-label="Task to roll back"
                        selectedKey={rollbackTaskId || null}
                        onSelectionChange={(k: any) => setRollbackTaskId(String(k ?? ""))}
                      >
                        <Select.Popover>
                          <ListBox>
                            {rollback.options.map((o) => (
                              <ListBox.Item key={o.id} id={o.id} textValue={o.label}>
                                {o.label}
                                <ListBox.ItemIndicator />
                              </ListBox.Item>
                            ))}
                          </ListBox>
                        </Select.Popover>
                      </Select>
                    </div>
                  ) : (
                    <div className="text-xs text-text-secondary">
                      <span className="font-mono uppercase text-2xs text-text-muted mr-1">Task</span>
                      <span className="mono">{rollbackTargetLabel(rollback.task)}</span>
                    </div>
                  )
                ) : null}
                {rollback.blocked && (
                  <p className="text-2xs mono text-danger">{rollback.blocked}</p>
                )}
                <div>
                <Label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Reason (audited) *</Label>
                <TextField value={rollbackReason} onChange={setRollbackReason} className="w-full">
                  <Input
                    placeholder="operator rollback"
                    className="w-full bg-[var(--bg-input)] border border-[var(--border-default)] rounded-md px-2.5 py-1.5 mono text-xs text-text-primary placeholder:text-text-muted focus:border-accent outline-none"
                  />
                </TextField>
                </div>
              </div>
            </Modal.Body>
            <Modal.Footer>
              <Button variant="secondary" onClick={() => setRollbackOpen(false)}>Cancel</Button>
              <Button variant="primary" onClick={confirmRollback} disabled={!rollbackReason.trim() || !!rollback.blocked || !!actionBusy}><Check size={14} className="shrink-0" />Confirm</Button>
            </Modal.Footer>
          </Modal.Dialog>
        </Modal.Container>
      </Modal.Backdrop>
      {/* Reboot confirm modal — a reboot is disruptive, never one click */}
      <Modal.Backdrop isOpen={rebootOpen} onOpenChange={(open) => { if (!open) setRebootOpen(false); }}>
        <Modal.Container>
          <Modal.Dialog aria-label="Reboot host" className="sm:max-w-md">
            <Modal.CloseTrigger />
            <Modal.Header>
              <Modal.Heading>Reboot {d.hostname}?</Modal.Heading>
            </Modal.Header>
            <Modal.Body>
              <div className="space-y-3">
                <p className="text-xs text-text-secondary">The agent schedules a controlled reboot after the grace period. Unsaved work on the host will be lost.</p>
                <div>
                  <Label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Grace period (seconds, 0–3600)</Label>
                  <TextField value={rebootDelay} onChange={setRebootDelay} className="w-full">
                    <Input
                      placeholder="60"
                      inputMode="numeric"
                      className="w-full bg-[var(--bg-input)] border border-[var(--border-default)] rounded-md px-2.5 py-1.5 mono text-xs text-text-primary placeholder:text-text-muted focus:border-accent outline-none"
                    />
                  </TextField>
                </div>
                <div>
                  <Label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Message shown on the host</Label>
                  <TextField value={rebootMessage} onChange={setRebootMessage} className="w-full">
                    <Input
                      placeholder="VMR scheduled reboot"
                      className="w-full bg-[var(--bg-input)] border border-[var(--border-default)] rounded-md px-2.5 py-1.5 mono text-xs text-text-primary placeholder:text-text-muted focus:border-accent outline-none"
                    />
                  </TextField>
                </div>
              </div>
            </Modal.Body>
            <Modal.Footer>
              <Button variant="secondary" onClick={() => setRebootOpen(false)}>Cancel</Button>
              <Button variant="primary" onClick={confirmReboot} disabled={!!actionBusy}><Power size={14} className="shrink-0" />Reboot host</Button>
            </Modal.Footer>
          </Modal.Dialog>
        </Modal.Container>
      </Modal.Backdrop>
      {/* Snapshot confirm modal — a snapshot task is a write, and its
          neighbours (Rollback/Reboot) confirm; one click used to create it. */}
      <Modal.Backdrop isOpen={snapOpen} onOpenChange={(open) => { if (!open) setSnapOpen(false); }}>
        <Modal.Container>
          <Modal.Dialog aria-label="Capture snapshot" className="sm:max-w-md">
            <Modal.CloseTrigger />
            <Modal.Header>
              <Modal.Heading>Capture a snapshot of {d.hostname}?</Modal.Heading>
            </Modal.Header>
            <Modal.Body>
              <p className="text-xs text-text-secondary">
                Creates a <span className="mono">snapshot_create</span> task that captures the installed package list as evidence.
                It waits for approval in the Remediations queue — nothing runs on the host until then.
              </p>
            </Modal.Body>
            <Modal.Footer>
              <Button variant="secondary" onClick={() => setSnapOpen(false)}>Cancel</Button>
              <Button variant="primary" onClick={() => { setSnapOpen(false); handleSnapshot(); }} disabled={!!actionBusy}><Camera size={14} className="shrink-0" />Create snapshot task</Button>
            </Modal.Footer>
          </Modal.Dialog>
        </Modal.Container>
      </Modal.Backdrop>
      <DeviceContextModal
        isOpen={contextEditOpen}
        payload={d}
        canEdit={canApprove}
        onClose={() => setContextEditOpen(false)}
        onSaved={(updated: any) => {
          setData((current: any) => current ? { ...current, device: { ...(current.device || current), ...updated } } : current);
          setStatusMsg("Device details saved.");
        }}
      />
      {/* EOL exception request modal (shared with the Lifecycle page) */}
      {excModalOpen && (
        <EolExceptionModal
          deviceId={String(d.id)}
          hostname={d.hostname}
          onClose={() => setExcModalOpen(false)}
          onDone={(exception: any) => {
            setExcModalOpen(false);
            if (exception?.active) {
              setStatusMsg(`Exception recorded — it is active until ${exception.expiresAt ? new Date(exception.expiresAt).toLocaleDateString() : "—"}.`);
            } else {
              setStatusMsg("Exception recorded — a second approver must confirm it before it takes effect.");
            }
            setReloadKey((k) => k + 1); // re-fetch device payload to pick up lifecycle.exception
          }}
        />
      )}
      <RemediateKbModal
        finding={kbPrompt}
        canAct={canApprove}
        onClose={() => setKbPrompt(null)}
        onCreated={(message) => { setStatusMsg(message); refreshTasks(); }}
      />
      <PopupToast message={msg} onClose={() => setMsg("")} />
    </Shell>
  );
}
