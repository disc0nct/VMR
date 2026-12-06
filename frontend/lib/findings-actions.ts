import { useEffect, useRef, useState } from "react";
import type { Dispatch, MutableRefObject, SetStateAction } from "react";
import { fetchApi, requireArrayField } from "../components/api";
import { submitRemediationTask } from "../components/remediation-actions";
import { hasEvidenceRecord } from "./evidence-view";
import {
  MIN_JUSTIFICATION_CHARS,
  isOperatorClosedStatus,
  triageBlocker,
  triageOpeningStatus,
  type MitigationDraft,
} from "./findings-triage";
import { remediationTaskSource } from "./remediation-eligibility";
import { capabilityFor } from "../components/rbac";
import { AI_CONFIG_CHANGED_EVENT, isAiConfig, notifyAiOpen } from "./ai-types";

export const ASSIGNEE_DIRECTORY_LIMIT = 500;

export function assigneeLabel(assigneeId: string | null | undefined, assignees: any[], directoryComplete: boolean): string {
  if (!assigneeId) return "Unassigned";
  const match = assignees.find((user: any) => String(user.id) === String(assigneeId));
  if (match?.email) return String(match.email);
  return directoryComplete ? "Disabled user" : "Assignee unavailable";
}

type FindingsActionsInput = {
  role: string | null | undefined;
  can: (action: string) => boolean;
  findingsRef: MutableRefObject<any[]>;
  setFindings: Dispatch<SetStateAction<any[]>>;
  ensurePage: (page: number, reset: boolean, manual?: boolean) => Promise<void>;
  page: number;
};

export function useFindingsActions(input: FindingsActionsInput) {
  const { role, can, findingsRef, setFindings, ensurePage, page } = input;
  const [selected, setSelected] = useState<any | null>(null);
  // The drawer's Ask AI action closes the drawer but keeps the selected record
  // available to the assistant until another finding is opened.
  const [pinnedFinding, setPinnedFinding] = useState<any | null>(null);
  const activeFinding = selected ?? pinnedFinding;
  const canUseAi = capabilityFor(role, "use_ai_assistant").allowed;
  const [assistantAvailable, setAssistantAvailable] = useState(false);
  const [aiConfigVersion, setAiConfigVersion] = useState(0);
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

  function askAiAboutSelected(): void {
    if (!selected || !canUseAi || !assistantAvailable) return;
    // Pin before clearing the drawer selection so the page-context layout
    // effect publishes the same finding on the very next render.
    setPinnedFinding(selected);
    setSelected(null);
    setDescExpanded(false);
    notifyAiOpen();
  }
  const [descExpanded, setDescExpanded] = useState(false);
  const [triageTarget, setTriageTarget] = useState<any | null>(null);
  const [bulkBusy, setBulkBusy] = useState(false);
  const [bulkDismissOpen, setBulkDismissOpen] = useState(false);
  const [bulkReason, setBulkReason] = useState("");
  const [checked, setChecked] = useState<Set<string>>(new Set());
  const [triageStatus, setTriageStatus] = useState("triaged");
  const [triageReason, setTriageReason] = useState("");
  const [triageUntil, setTriageUntil] = useState("");
  const [triageControlType, setTriageControlType] = useState("waf");
  const [triageReference, setTriageReference] = useState("");
  const [triageNotes, setTriageNotes] = useState("");
  const [assignees, setAssignees] = useState<any[]>([]);
  const [assigneesLoaded, setAssigneesLoaded] = useState(false);
  const [assignMsg, setAssignMsg] = useState("");
  const [triageMsg, setTriageMsg] = useState("");
  const [triageLoading, setTriageLoading] = useState(false);
  const [triageSiblings, setTriageSiblings] = useState<any[]>([]);
  const [remMsg, setRemMsg] = useState("");
  const [remBusyId, setRemBusyId] = useState<string | null>(null);
  const [kbPrompt, setKbPrompt] = useState<any | null>(null);
  const [evTarget, setEvTarget] = useState<any | null>(null);
  const [evData, setEvData] = useState<any | null>(null);
  const [evLoading, setEvLoading] = useState(false);
  const [evMsg, setEvMsg] = useState("");
  const [linkedTasks, setLinkedTasks] = useState<any[] | null>(null);
  const [linkedLoading, setLinkedLoading] = useState(false);
  const evReqRef = useRef(0);

  useEffect(() => {
    let alive = true;
    fetchApi("/findings/assignees")
      .then((body) => {
        if (!alive) return;
        setAssignees(requireArrayField(body, "users", "/findings/assignees"));
        setAssigneesLoaded(true);
      })
      .catch(() => {
        if (alive) {
          setAssignees([]);
          setAssigneesLoaded(false);
        }
      });
    return () => { alive = false; };
  }, []);

  async function handleRemediate(finding: any, kbOverride?: string) {
    if (remBusyId) return;
    setRemBusyId(finding.id);
    try {
      setRemMsg(await submitRemediationTask(finding, kbOverride));
    } catch (error: any) {
      setRemMsg(error?.status
        ? `Couldn't create the remediation task: ${String(error.message || `error ${error.status}`).slice(0, 80)}.`
        : String(error?.message || "Network error — couldn't reach the API (is backend on :3001?)").slice(0, 140));
    } finally {
      setRemBusyId(null);
    }
    setTimeout(() => setRemMsg(""), 6000);
  }

  async function openEvidence(finding: any) {
    const request = ++evReqRef.current;
    const alive = () => evReqRef.current === request;
    setEvTarget(finding);
    setEvData(null);
    setEvLoading(true);
    setEvMsg("");
    try {
      const body = await fetchApi(`/reports/evidence/${finding.deviceId}/${finding.id}/diff`);
      if (!alive()) return;
      const evidence = body.evidence || null;
      if (hasEvidenceRecord(evidence)) setEvData(evidence);
      else setEvMsg("No evidence recorded yet for this finding — run a remediation and verify to generate a before/after attestation.");
    } catch (error: any) {
      if (!alive()) return;
      setEvMsg(error?.status
        ? `Failed to load evidence: ${String(error.message || `error ${error.status}`).slice(0, 80)}`
        : `Failed to load evidence: ${String(error?.message || error).slice(0, 80)}`);
    }
    if (alive()) setEvLoading(false);
  }

  const selectedId: string | null = activeFinding?.id ? String(activeFinding.id) : null;
  // Re-run the linked-task read when the SAME id changes source (selected →
  // pinned), because the drawer selection effect's cleanup would otherwise
  // leave an in-flight read retired after the pin.
  const activeFindingKey = selectedId ? `${selected ? "selected" : "pinned"}:${selectedId}` : null;
  const linkedTaskSource = remediationTaskSource(
    linkedTasks === null || !selectedId
      ? null
      : {
          tasks: linkedTasks.map((task: any) => ({ id: task?.id, status: task?.status, findingId: selectedId })),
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
      .then((body) => {
        if (!alive) return;
        const tasks = body?.finding?.linkedTasks;
        setLinkedTasks(Array.isArray(tasks) ? tasks : null);
      })
      .catch(() => { if (alive) setLinkedTasks(null); })
      .finally(() => { if (alive) setLinkedLoading(false); });
    return () => { alive = false; };
    // `activeFinding` is a state-owned object (selected or pinned), stable
    // until one of those states changes. Including it re-reads tasks when a
    // refreshed row replaces the pinned snapshot.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activeFindingKey, activeFinding]);

  // Keep the pinned snapshot current with refreshed rows and mutations without
  // stealing the drawer selection. findingsRef is replaced on every reload
  // (query hook + assignTo), so its identity is the refresh signal.
  // eslint-disable-next-line react-hooks/refs -- the array identity IS the effect's refresh signal; reading it only inside the effect would drop the reload-only re-run (see findings-actions.test.tsx)
  const findingsList = findingsRef.current;
  useEffect(() => {
    if (!pinnedFinding) return;
    const fresh = findingsList.find((finding: any) => String(finding.id) === String(pinnedFinding.id));
    if (fresh && fresh !== pinnedFinding) setPinnedFinding(fresh);
  }, [findingsList, pinnedFinding]);

  async function bulkTriage(action: "dismiss" | "reopen", reason?: string) {
    const ids = [...checked];
    if (!ids.length) return;
    setBulkBusy(true);
    try {
      const body = await fetchApi("/findings/bulk", { method: "POST", json: { ids, action, reason } });
      const errors = (body.results || []).filter((result: any) => !result.ok);
      setRemMsg(body.failed
        ? `${body.ok} finding${body.ok === 1 ? "" : "s"} ${action === "dismiss" ? "dismissed" : "reopened"}, ${body.failed} refused${errors.length ? ` (${errors.slice(0, 2).map((result: any) => String(result.error || "no reason given")).join("; ")})` : ""}.`
        : `${action === "dismiss" ? "Dismissed" : "Reopened"} ${body.ok} finding${body.ok === 1 ? "" : "s"}.`);
      setChecked(new Set());
      void ensurePage(page, true);
    } catch (error: any) {
      setRemMsg(error?.status
        ? `Couldn't ${action === "dismiss" ? "dismiss" : "reopen"} the selected findings: ${String(error.message || `error ${error.status}`).slice(0, 80)}.`
        : "Network error — couldn't reach the API (is backend on :3001?)");
    }
    setBulkBusy(false);
    setTimeout(() => setRemMsg(""), 6000);
  }

  function confirmBulkDismiss() {
    const reason = bulkReason.trim();
    if (reason.length < MIN_JUSTIFICATION_CHARS || !can("approve")) return;
    setBulkDismissOpen(false);
    void bulkTriage("dismiss", reason);
  }

  async function bulkRemediate() {
    const ids = [...checked].map(String).filter((id) => !id.startsWith("pkg:"));
    if (!ids.length) return;
    setBulkBusy(true);
    try {
      const body = await fetchApi("/remediations/bulk-create", { method: "POST", json: { findingIds: ids } });
      const skipped = (body.skipped || []).length;
      setRemMsg(body.created?.length
        ? `${body.created.length} task${body.created.length === 1 ? "" : "s"} queued for approval${skipped ? ` — ${skipped} skipped (first reason: ${String(body.skipped[0]?.reason || "").slice(0, 60)})` : ""}.`
        : `Nothing to queue (${skipped} skipped — see remediation flows for OS-level findings).`);
      setChecked(new Set());
      void ensurePage(page, true);
    } catch (error: any) {
      setRemMsg(error?.status
        ? `Bulk remediation failed: ${String(error.message || `error ${error.status}`).slice(0, 80)}.`
        : "Network error — couldn't reach the API (is backend on :3001?)");
    }
    setBulkBusy(false);
    setTimeout(() => setRemMsg(""), 8000);
  }

  async function handleTriage() {
    if (!triageTarget) return;
    const mitigation: MitigationDraft = {
      controlType: triageControlType,
      reference: triageReference,
      notes: triageNotes,
      expiresAt: triageUntil || undefined,
    };
    const blocker = triageBlocker(role, triageStatus, triageReason, mitigation);
    if (blocker) {
      setTriageMsg(blocker);
      return;
    }
    setTriageLoading(true);
    setTriageMsg("");
    try {
      const body = await fetchApi(`/findings/${triageTarget.id}/triage`, {
        method: "POST",
        json: {
          status: triageStatus,
          dismissedReason: triageReason,
          dismissedUntil: triageUntil ? `${triageUntil}T23:59:59.999Z` : undefined,
          mitigation: triageStatus === "mitigated" ? mitigation : undefined,
          expectedStatus: triageTarget.status,
        },
      });
      const siblings = Array.isArray(body.siblings) ? body.siblings : [];
      if (siblings.length && isOperatorClosedStatus(triageStatus)) {
        setTriageSiblings(siblings);
        setTriageMsg(`Finding marked. This package has ${siblings.length} more open finding${siblings.length === 1 ? "" : "s"} on this device - apply the same decision to all?`);
        void ensurePage(page, true);
      } else {
        setTriageMsg(`Finding marked as ${triageStatus === "dismissed" ? "dismissed" : triageStatus}.`);
        setTriageTarget(null);
        setTriageReason("");
        setTriageUntil("");
        setTriageControlType("waf");
        setTriageReference("");
        setTriageNotes("");
        void ensurePage(page, true);
        setTimeout(() => setTriageMsg(""), 3000);
      }
    } catch (error: any) {
      setTriageMsg(error?.status
        ? error.message || `Couldn't save the triage status (error ${error.status}).`
        : "Network error — cannot reach API (is backend on :3001?)");
      if (error?.status === 409) {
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
      const body = await fetchApi("/findings/bulk", {
        method: "POST",
        json: {
          ids: triageSiblings.map((sibling: any) => sibling.id),
          action: triageStatus === "dismissed" ? "dismiss" : triageStatus,
          reason: triageReason || "inherited package-level operator decision",
          dismissedUntil: triageUntil ? `${triageUntil}T23:59:59.999Z` : undefined,
        },
      });
      setTriageMsg(`Package decision applied to ${body.ok}/${triageSiblings.length} sibling finding${triageSiblings.length === 1 ? "" : "s"}.`);
    } catch (error: any) {
      setTriageMsg(error?.status
        ? error.message || `Couldn't apply the package decision (error ${error.status}).`
        : "Network error — cannot reach API (is backend on :3001?)");
    } finally {
      setTriageSiblings([]);
      setTriageTarget(null);
      setTriageLoading(false);
      void ensurePage(page, true);
      setTimeout(() => setTriageMsg(""), 5000);
    }
  }

  function openTriageFor(finding: any) {
    setTriageSiblings([]);
    setTriageTarget(finding);
    setTriageStatus(triageOpeningStatus(finding.status));
    setTriageReason(finding.dismissedReason || "");
    setTriageUntil(finding.mitigationExpiresAt
      ? String(finding.mitigationExpiresAt).slice(0, 10)
      : finding.dismissedUntil ? String(finding.dismissedUntil).slice(0, 10) : "");
    setTriageControlType(finding.mitigation?.controlType || "waf");
    setTriageReference(finding.mitigation?.reference || "");
    setTriageNotes(finding.mitigation?.notes || "");
  }

  async function assignTo(finding: any, assigneeId: string) {
    if (!finding) return;
    const requestedAssigneeId = assigneeId.trim() || null;
    setAssignMsg("");
    try {
      const body = await fetchApi(`/findings/${finding.id}/assign`, {
        method: "PATCH",
        json: { assigneeId: requestedAssigneeId, expectedStatus: finding.status },
      });
      const updated = body?.finding;
      const valid = updated &&
        String(updated.id) === String(finding.id) &&
        Object.prototype.hasOwnProperty.call(updated, "assigneeId") &&
        (updated.assigneeId === null || (typeof updated.assigneeId === "string" && updated.assigneeId.length > 0)) &&
        updated.assigneeId === requestedAssigneeId;
      if (!valid) {
        setAssignMsg("Assignment could not be confirmed. Refresh and try again.");
        return;
      }
      findingsRef.current = findingsRef.current.map((row: any) => row.id === updated.id ? { ...row, ...updated } : row);
      setFindings((prev) => prev.map((row: any) => row.id === updated.id ? { ...row, ...updated } : row));
      setSelected((prev: any) => prev && prev.id === updated.id ? { ...prev, ...updated } : prev);
      setAssignMsg(updated.assigneeId ? "Assigned." : "Unassigned.");
      setTimeout(() => setAssignMsg(""), 3000);
    } catch (error: any) {
      setAssignMsg(error?.status
        ? error.message || `Couldn't assign (error ${error.status}).`
        : "Network error — cannot reach API (is backend on :3001?)");
    }
  }

  return {
    selected, setSelected, pinnedFinding, setPinnedFinding, activeFinding,
    canUseAi, assistantAvailable, askAiAboutSelected,
    descExpanded, setDescExpanded, triageTarget, setTriageTarget,
    bulkBusy, bulkDismissOpen, setBulkDismissOpen, bulkReason, setBulkReason, checked, setChecked,
    triageStatus, setTriageStatus, triageReason, setTriageReason, triageUntil, setTriageUntil,
    triageControlType, setTriageControlType, triageReference, setTriageReference, triageNotes, setTriageNotes,
    assignees, assigneesLoaded, assignMsg, triageMsg, triageLoading, triageSiblings, setTriageSiblings,
    remMsg, setRemMsg, remBusyId, kbPrompt, setKbPrompt, evTarget, setEvTarget, evData, evLoading, evMsg,
    linkedTasks, linkedLoading, linkedTaskSource, handleRemediate, openEvidence, bulkTriage,
    confirmBulkDismiss, bulkRemediate, handleTriage, applyTriageToSiblings, openTriageFor, assignTo,
  };
}

export type FindingsActionsModel = ReturnType<typeof useFindingsActions>;
