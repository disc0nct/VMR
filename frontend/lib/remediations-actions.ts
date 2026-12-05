import { useState } from "react";
import { fetchApi, fetchRaw } from "../components/api";
import { fallbackResolveError } from "./fallback-resolve";
import { dispatchOutcome } from "./remediation-contract";
import { MIN_JUSTIFICATION_CHARS } from "./findings-triage";
import type { SelectionSetter } from "./remediation-selection";

export function useRemediationsActions(input: {
  selected: Set<string>;
  setSelected: SelectionSetter;
  load: (manual?: boolean) => Promise<void>;
  role: string | null | undefined;
}) {
  void input.role;
  const { selected, setSelected, load } = input;
  const [busyId, setBusyId] = useState<string | null>(null);
  const [msg, setMsg] = useState("");
  const [fallbackBundles, setFallbackBundles] = useState<Record<string, any>>({});
  const [fallbackBusyId, setFallbackBusyId] = useState<string | null>(null);
  const [bulkBusy, setBulkBusy] = useState(false);
  const [bulkRejectOpen, setBulkRejectOpen] = useState(false);
  const [bulkDeleteOpen, setBulkDeleteOpen] = useState(false);
  const [rollbackTarget, setRollbackTarget] = useState<any | null>(null);
  const [rollbackReason, setRollbackReason] = useState("operator rollback");
  const [rejectTarget, setRejectTarget] = useState<any | null>(null);
  const [rejectReason, setRejectReason] = useState("");
  const [cancelTarget, setCancelTarget] = useState<any | null>(null);
  const [cancelReason, setCancelReason] = useState("");

  function flash(message: string) {
    setMsg(message);
    setTimeout(() => setMsg(""), 6000);
  }

  async function act(id: string, verb: string, body: object = {}) {
    setBusyId(id + verb);
    try {
      const response = await fetchRaw(`/remediations/${id}/${verb}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      const result = await response.json().catch(() => ({}));
      if (!response.ok) {
        const error = typeof result.error === "string" ? result.error : JSON.stringify(result.error || response.status);
        const fix = typeof result.fixPath === "string" && result.fixPath.trim() ? ` Fix: ${result.fixPath.slice(0, 160)}` : "";
        flash(`Couldn't ${verb === "approve" ? "approve" : verb === "reject" ? "reject" : verb === "verify" ? "verify" : verb === "schedule" ? "dispatch" : "roll back"} the task${error && error !== "{}" ? `: ${error.slice(0, 90)}` : ""}.${fix}`);
      } else if (verb === "approve") {
        const need = result.task?.status === "pending_approval" ? " One more approval is needed (KEV rule)." : "";
        const gatePreview = result.gatePreview || {};
        const blocks: string[] = [];
        if (gatePreview.managers && gatePreview.managers.ok === false) blocks.push("manager gate would block dispatch");
        if (gatePreview.kb && gatePreview.kb.ok === false) blocks.push("KB gate would block dispatch");
        if (gatePreview.candidate && gatePreview.candidate.ok === false) blocks.push("candidate gate would block dispatch");
        const blocker = [gatePreview.candidate, gatePreview.managers, gatePreview.kb].find((gate: any) => gate && gate.ok === false) as any;
        const blockerFix = typeof blocker?.fixPath === "string" && blocker.fixPath.trim() ? ` Fix: ${blocker.fixPath.slice(0, 160)}` : "";
        flash(`Task approved.${need}${blocks.length ? ` Warning: ${blocks.join("; ")} (${blocker?.reason || "see task"}).${blockerFix}` : ""}`);
      } else if (verb === "reject") {
        flash("Task rejected. This is final — the finding stays open.");
      } else if (verb === "cancel") {
        flash("Task cancelled — queued work will not start. Work already executing on the host runs out (no remote abort); the finding is back open.");
      } else if (verb === "verify") {
        flash(result.task?.status === "verified_fixed" ? "Verified — the fix is confirmed on the host." : "Verification ran.");
      } else if (verb === "rollback") {
        flash("Rollback started — the task returns to the queue.");
      } else if (verb === "schedule") {
        flash(dispatchOutcome(result, response.status).message);
      } else {
        flash(`${verb[0].toUpperCase()}${verb.slice(1)} done.`);
      }
      await load();
    } catch {
      flash("Network error — cannot reach API (is backend on :3001?)");
    }
    setBusyId(null);
  }

  function openRollback(task: any) {
    setRollbackTarget(task);
    setRollbackReason("operator rollback");
  }

  async function resolveFallback(task: any) {
    setFallbackBusyId(task.id);
    try {
      const response = await fetchRaw(`/remediations/${task.id}/fallback-resolve`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{}",
      });
      const result = await response.json().catch(() => ({}));
      if (!response.ok) {
        flash(fallbackResolveError(response.status, result));
      } else {
        const bundle = { ...(result.params || {}), ...(result.bundle || {}), ...(result.taskId ? { taskId: result.taskId } : {}) };
        setFallbackBundles((prev) => ({ ...prev, [task.id]: bundle }));
        flash("Fallback bundle resolved - review origin, URL and SHA256 below, then create the offline install task.");
      }
    } catch {
      flash("Network error - cannot reach API (is backend on :3001?)");
    }
    setFallbackBusyId(null);
  }

  async function createOfflineTask(task: any) {
    const bundle = fallbackBundles[task.id];
    if (!bundle) return;
    const pinned = typeof bundle.targetVersion === "string" ? bundle.targetVersion.trim() : "";
    if (!pinned || pinned === "latest") {
      flash("Cannot create the offline install task - the bundle has no pinned version (offline bundles require an exact upstream version, not 'latest'). Resolve again from a task with a pinned targetVersion.");
      return;
    }
    setFallbackBusyId(task.id + "create");
    try {
      const params = { pkg: bundle.pkg, kind: bundle.kind, sha256: bundle.sha256, url: bundle.url, targetVersion: pinned };
      const body: any = { deviceId: task.deviceId, action: "offline_pkg_install", params };
      if (task.findingId) body.findingId = task.findingId;
      const result = await fetchApi("/remediations", { method: "POST", json: body });
      const newId = result && result.task && result.task.id;
      setFallbackBundles((prev) => { const next = { ...prev }; delete next[task.id]; return next; });
      flash(newId ? `Offline install task ${newId} created (pending approval) - approve it in the queue, then dispatch.` : "Offline install task created (pending approval) - approve it in the queue, then dispatch.");
      await load();
    } catch (error: any) {
      if (error && (error.status === 403 || error.status === 422)) flash(`Could not create the offline install task (${error.status})${error.message ? `: ${String(error.message).slice(0, 120)}` : ""}.`);
      else if (error && error.status) flash(`Could not create the offline install task (${error.status})${error.message ? `: ${String(error.message).slice(0, 100)}` : ""}.`);
      else flash("Network error - cannot reach API (is backend on :3001?)");
    }
    setFallbackBusyId(null);
  }

  function dismissFallbackBundle(taskId: string) {
    setFallbackBundles((prev) => { const next = { ...prev }; delete next[taskId]; return next; });
  }

  function confirmRollback() {
    if (!rollbackTarget) return;
    const id = rollbackTarget.id;
    const reason = rollbackReason.trim() || "operator rollback";
    setRollbackTarget(null);
    void act(id, "rollback", { reason });
  }

  function openReject(task: any) {
    setRejectTarget(task);
    setRejectReason("");
  }

  function openCancel(task: any) {
    setCancelTarget(task);
    setCancelReason("");
  }

  async function bulkAct(verb: "approve" | "reject" | "delete" | "dispatch", body: object = {}) {
    const ids = [...selected];
    if (!ids.length) return;
    setBulkBusy(true);
    try {
      const result = await fetchApi("/remediations/bulk", { method: "POST", json: { ids, action: verb, ...body } });
      const errors = (result.results || []).filter((entry: any) => !entry.ok);
      const verbPast = verb === "approve" ? "approved" : verb === "reject" ? "rejected" : verb === "dispatch" ? "dispatched" : "deleted";
      const busyCount = typeof result.busy === "number" ? result.busy : (result.results || []).filter((entry: any) => !entry.ok && entry.busy).length;
      const refused = errors.filter((entry: any) => !entry.busy);
      flash(result.failed
        ? `${result.ok} task${result.ok === 1 ? "" : "s"} ${verbPast}${busyCount ? `, ${busyCount} busy (still scheduled — retry or wait for the auto-dispatch tick)` : ""}${refused.length ? `, ${refused.length} refused${refused.length ? ` (${refused.slice(0, 2).map((entry: any) => String(entry.error || "no reason given")).join("; ")})` : ""}` : ""}.`
        : `${result.ok} task${result.ok === 1 ? "" : "s"} ${verbPast}.`);
      setSelected(new Set());
      await load();
    } catch (error: any) {
      if (error?.status) {
        const message = error.message || `error ${error.status}`;
        flash(`Couldn't ${verb === "approve" ? "approve" : verb === "reject" ? "reject" : verb === "dispatch" ? "dispatch" : "delete"} the selected tasks: ${String(message).slice(0, 90)}.`);
      } else flash("Network error — cannot reach API (is backend on :3001?)");
    }
    setBulkBusy(false);
  }

  function confirmBulkReject() {
    const reason = rejectReason.trim();
    if (reason.length < MIN_JUSTIFICATION_CHARS) return;
    setBulkRejectOpen(false);
    void bulkAct("reject", { reason });
  }

  function confirmReject() {
    if (!rejectTarget) return;
    const reason = rejectReason.trim();
    if (reason.length < MIN_JUSTIFICATION_CHARS) return;
    const id = rejectTarget.id;
    setRejectTarget(null);
    void act(id, "reject", { reason });
  }

  function confirmCancel() {
    if (!cancelTarget) return;
    const reason = cancelReason.trim();
    if (reason.length < MIN_JUSTIFICATION_CHARS) return;
    const id = cancelTarget.id;
    setCancelTarget(null);
    void act(id, "cancel", { reason });
  }

  return {
    selected, busyId, msg, setMsg, fallbackBundles, fallbackBusyId, bulkBusy, bulkRejectOpen, setBulkRejectOpen,
    bulkDeleteOpen, setBulkDeleteOpen, rollbackTarget, setRollbackTarget, rollbackReason, setRollbackReason,
    rejectTarget, setRejectTarget, rejectReason, setRejectReason, cancelTarget, setCancelTarget,
    cancelReason, setCancelReason, act, openRollback, resolveFallback, createOfflineTask,
    dismissFallbackBundle, confirmRollback, openReject, openCancel, bulkAct, confirmBulkReject,
    confirmReject, confirmCancel,
  };
}

export type RemediationsActionsModel = ReturnType<typeof useRemediationsActions>;
