import type { ReactNode } from "react";
import { Tooltip } from "@heroui/react";
import { Check, Send, Trash2, X } from "lucide-react";
import { Button as UiButton } from "../ui";
import { unavailableAction } from "../../lib/unavailable-action";
import type { RemediationsActionsModel } from "../../lib/remediations-actions";
import type { RemediationSelection } from "../../lib/remediation-selection";
import type { Capability } from "../rbac";

export function renderRemediationBulkBar(options: {
  actions: RemediationsActionsModel;
  selection: RemediationSelection;
  statusFilter: string;
  capBulk: Capability;
}): ReactNode {
  const { actions, selection, statusFilter, capBulk } = options;
  if (selection.selected.size === 0) return null;
  return (
    <div className="flex flex-wrap items-center gap-2 px-3 py-2 border-b border-[var(--border-default)] bg-[var(--bg-app)]">
      <span className="mono text-2xs text-text-primary font-medium">{selection.selected.size} selected</span>
      {capBulk.allowed ? (
        <>
          {(statusFilter === "All" || statusFilter === "pending_approval") && <UiButton variant="primary" className="button--approve" loading={actions.bulkBusy} onClick={() => actions.bulkAct("approve")}><Check size={14} className="shrink-0" />Approve</UiButton>}
          {(statusFilter === "All" || statusFilter === "pending_approval") && <UiButton variant="secondary" className="button--reject" onClick={() => { actions.setRejectReason(""); actions.setBulkRejectOpen(true); }}><X size={14} className="shrink-0" />Reject</UiButton>}
          {(statusFilter === "All" || statusFilter === "scheduled") && (
            <Tooltip><UiButton variant="primary" loading={actions.bulkBusy} onClick={() => actions.bulkAct("dispatch")}><Send size={14} className="shrink-0" />Dispatch</UiButton><Tooltip.Content>Dispatch all selected — busy rows stay scheduled for the next tick</Tooltip.Content></Tooltip>
          )}
          {(statusFilter === "All" || statusFilter === "success" || statusFilter === "verified" || statusFilter === "failed" || statusFilter === "verify_failed" || statusFilter === "rolled_back" || statusFilter === "rejected" || statusFilter === "cancelled") && <UiButton variant="danger" onClick={() => actions.setBulkDeleteOpen(true)}><Trash2 size={14} className="shrink-0" />Delete</UiButton>}
        </>
      ) : (
        unavailableAction({ label: "Bulk actions", reason: capBulk, variant: "secondary", iconOnly: false, icon: <Trash2 size={14} className="shrink-0" /> })
      )}
      <UiButton variant="secondary" onPress={() => selection.setSelected(new Set())}><X size={14} className="shrink-0" />Clear selection</UiButton>
    </div>
  );
}
