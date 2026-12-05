import type { ReactNode } from "react";
import { Tooltip } from "@heroui/react";
import { BadgeCheck, Ban, Check, RotateCcw, Send, Undo2, X } from "lucide-react";
import { Button as UiButton } from "../ui";
import { reasonText, unavailableAction, unavailableReason } from "../../lib/unavailable-action";
import { canVerifyTask } from "../../lib/remediation-verify";
import { isFallbackCandidate } from "../remediation-fallback";
import type { RemediationsActionsModel } from "../../lib/remediations-actions";
import type { Capability } from "../rbac";

export type RemediationCapabilities = {
  approve: Capability;
  reject: Capability;
  dispatch: Capability;
  cancel: Capability;
  verify: Capability;
  rollback: Capability;
  retry: Capability;
  fallback: Capability;
  bulk: Capability;
};

type QueueBtnVariant = "primary" | "secondary" | "danger" | "ghost";

/** A refused row action, drawn by the ONE unavailable-action helper: a real
 *  disabled control plus a sibling, singly-named "why" stop. The previous
 *  local composition wrapped the disabled button in a focusable span inside
 *  a Tooltip.Trigger - three tab stops for one action, and axe's
 *  nested-interactive rule on every row. */
function refusedAction(cap: Capability, label: string, icon: ReactNode, variant: QueueBtnVariant = "ghost", iconOnly = true) {
  return unavailableAction({ label, reason: cap, icon, variant, iconOnly });
}

/** The one text-labelled refusal (Resolve fallback): same sibling pattern,
 *  but the button keeps its aria-label because its visible text is the label
 *  a test (and an operator searching by name) looks up. */
function refusedTextAction(cap: Capability, label: string) {
  return (
    <span className="inline-flex items-center gap-1.5">
      <UiButton variant="secondary" size="sm" disabled aria-label={label}>{label}</UiButton>
      {unavailableReason(label, reasonText(label, cap))}
    </span>
  );
}

export function renderRemediationTaskActions(options: {
  task: any;
  actions: RemediationsActionsModel;
  caps: RemediationCapabilities;
  silentOver60: boolean;
}): ReactNode {
  const { task, actions, caps, silentOver60 } = options;
  const busy = (verb: string) => actions.busyId === task.id + verb;
  // Enabled actions sit STRAIGHT under <Tooltip> (lib/unavailable-action.tsx
  // rule 1): no Tooltip.Trigger div around a real button.
  return (
    <div className="flex gap-1 flex-wrap">
      {task.status === "pending_approval" ? (
        <>
          {caps.approve.allowed ? <Tooltip><UiButton variant="primary" isIconOnly aria-label="Approve" loading={busy("approve")} onClick={() => actions.act(task.id, "approve")}><Check size={14} className="shrink-0" /></UiButton><Tooltip.Content>Approve</Tooltip.Content></Tooltip>
            : refusedAction(caps.approve, "Approve", <Check size={14} className="shrink-0" />, "primary")}
          {caps.reject.allowed ? <Tooltip><UiButton variant="secondary" isIconOnly aria-label="Reject" loading={busy("reject")} onClick={() => actions.openReject(task)}><X size={14} className="shrink-0" /></UiButton><Tooltip.Content>Reject</Tooltip.Content></Tooltip>
            : refusedAction(caps.reject, "Reject", <X size={14} className="shrink-0" />, "secondary")}
        </>
      ) : task.status === "scheduled" ? (
        <>
          {caps.dispatch.allowed ? <Tooltip><UiButton variant="primary" isIconOnly aria-label="Dispatch now" loading={busy("schedule")} onClick={() => actions.act(task.id, "schedule", { windowId: "immediate" })}><Send size={14} className="shrink-0" /></UiButton><Tooltip.Content>Dispatch now</Tooltip.Content></Tooltip>
            : refusedAction(caps.dispatch, "Dispatch now", <Send size={14} className="shrink-0" />, "primary")}
          {caps.cancel.allowed ? <Tooltip><UiButton variant="ghost" isIconOnly aria-label="Cancel task" loading={busy("cancel")} onClick={() => actions.openCancel(task)}><Ban size={14} className="shrink-0" /></UiButton><Tooltip.Content>Cancel — prevents dispatch (queued work will not start)</Tooltip.Content></Tooltip>
            : refusedAction(caps.cancel, "Cancel task", <Ban size={14} className="shrink-0" />)}
        </>
      ) : task.status === "dispatched" || task.status === "executing" ? (
        silentOver60 ? (
          <span className="flex items-center gap-1.5">
            <span className="mono text-2xs text-vermilion self-center">agent silent &gt;60s</span>
            {caps.dispatch.allowed ? <Tooltip><UiButton variant="secondary" isIconOnly aria-label="Retry dispatch" loading={busy("schedule")} onClick={() => actions.act(task.id, "schedule", { windowId: "immediate" })}><Send size={14} className="shrink-0" /></UiButton><Tooltip.Content>Re-dispatch immediately</Tooltip.Content></Tooltip>
              : refusedAction(caps.dispatch, "Retry dispatch", <Send size={14} className="shrink-0" />, "secondary")}
            {caps.cancel.allowed ? <Tooltip><UiButton variant="ghost" isIconOnly aria-label="Cancel task" loading={busy("cancel")} onClick={() => actions.openCancel(task)}><Ban size={14} className="shrink-0" /></UiButton><Tooltip.Content>Cancel — stops (re)delivery; work already handed to an online agent may still run (result discarded)</Tooltip.Content></Tooltip>
              : refusedAction(caps.cancel, "Cancel task", <Ban size={14} className="shrink-0" />)}
          </span>
        ) : (
          <span className="flex items-center gap-1.5">
            <span className="mono text-2xs text-text-muted self-center">waiting for agent (≤60s)</span>
            {caps.cancel.allowed ? <Tooltip><UiButton variant="ghost" isIconOnly aria-label="Cancel task" loading={busy("cancel")} onClick={() => actions.openCancel(task)}><Ban size={14} className="shrink-0" /></UiButton><Tooltip.Content>Cancel — stops (re)delivery; work already handed to an online agent may still run (result discarded)</Tooltip.Content></Tooltip>
              : refusedAction(caps.cancel, "Cancel task", <Ban size={14} className="shrink-0" />)}
          </span>
        )
      ) : task.status === "success" ? (
        <>
          {!canVerifyTask(task) ? <span className="mono text-2xs text-text-muted self-center">—</span>
            : caps.verify.allowed ? <Tooltip><UiButton variant="primary" isIconOnly aria-label="Verify" loading={busy("verify")} onClick={() => actions.act(task.id, "verify")}><BadgeCheck size={14} className="shrink-0" /></UiButton><Tooltip.Content>Verify</Tooltip.Content></Tooltip>
              : refusedAction(caps.verify, "Verify", <BadgeCheck size={14} className="shrink-0" />, "primary")}
          {caps.rollback.allowed ? <Tooltip><UiButton variant="ghost" isIconOnly aria-label="Rollback" loading={busy("rollback")} onClick={() => actions.openRollback(task)}><Undo2 size={14} className="shrink-0" /></UiButton><Tooltip.Content>Rollback</Tooltip.Content></Tooltip>
            : refusedAction(caps.rollback, "Rollback", <Undo2 size={14} className="shrink-0" />)}
        </>
      ) : task.status === "verified" ? (
        caps.rollback.allowed ? <Tooltip><UiButton variant="ghost" isIconOnly aria-label="Rollback" loading={busy("rollback")} onClick={() => actions.openRollback(task)}><Undo2 size={14} className="shrink-0" /></UiButton><Tooltip.Content>Rollback</Tooltip.Content></Tooltip>
          : refusedAction(caps.rollback, "Rollback", <Undo2 size={14} className="shrink-0" />)
      ) : task.status === "failed" ? (
        <>
          {caps.retry.allowed ? <Tooltip><UiButton variant="secondary" isIconOnly aria-label="Retry" loading={busy("retry")} onClick={() => actions.act(task.id, "retry")}><RotateCcw size={14} className="shrink-0" /></UiButton><Tooltip.Content>Retry as a fresh task (failed tasks stay terminal)</Tooltip.Content></Tooltip>
            : refusedAction(caps.retry, "Retry", <RotateCcw size={14} className="shrink-0" />, "secondary")}
          {isFallbackCandidate(task) ? caps.fallback.allowed ? <Tooltip><UiButton variant="secondary" size="sm" aria-label="Resolve fallback" loading={actions.fallbackBusyId === task.id} onPress={() => actions.resolveFallback(task)}>Resolve fallback</UiButton><Tooltip.Content>Resolve an offline package bundle for this locate/version failure (third-party bytes - needs tenant opt-in)</Tooltip.Content></Tooltip>
            : refusedTextAction(caps.fallback, "Resolve fallback") : null}
          {caps.rollback.allowed ? <Tooltip><UiButton variant="ghost" isIconOnly aria-label="Rollback" loading={busy("rollback")} onClick={() => actions.openRollback(task)}><Undo2 size={14} className="shrink-0" /></UiButton><Tooltip.Content>Rollback</Tooltip.Content></Tooltip>
            : refusedAction(caps.rollback, "Rollback", <Undo2 size={14} className="shrink-0" />)}
        </>
      ) : <span className="mono text-2xs text-text-muted">—</span>}
    </div>
  );
}
