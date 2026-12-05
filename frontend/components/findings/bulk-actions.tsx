import type { ReactNode } from "react";
import { Button, ButtonGroup, Spinner } from "@heroui/react";
import { EyeOff, RotateCcw, Wrench, X } from "lucide-react";
import { capabilityFor } from "../rbac";
import { unavailableAction } from "../../lib/unavailable-action";
import type { FindingsActionsModel } from "../../lib/findings-actions";

export function renderFindingsBulkActions(options: {
  actions: FindingsActionsModel;
  role: string | null | undefined;
  canTriage: boolean;
  canApprove: boolean;
}): ReactNode {
  const { actions, role, canTriage, canApprove } = options;
  if (actions.checked.size === 0) return null;
  const count = actions.checked.size;
  const dismissRefusal = capabilityFor(role, "dismiss_finding", `closes ${count} selected finding${count === 1 ? "" : "s"} and writes ${count === 1 ? "the dismissal" : "each dismissal"} with your justification to the audit trail`);
  const reopenRefusal = capabilityFor(role, "reopen", `clears the dismissal on ${count} selected finding${count === 1 ? "" : "s"} and returns it to the open queue, where it counts against its SLA again`);

  return (
    <>
      <span className="mono text-2xs text-text-primary font-medium">{count} selected</span>
      <ButtonGroup>
        {canApprove ? (
          <>
            <Button variant="secondary" size="sm" isPending={actions.bulkBusy} onPress={actions.bulkRemediate}><Wrench size={14} className="shrink-0" />Remediate</Button>
            <Button variant="secondary" size="sm" onPress={() => { actions.setBulkReason(""); actions.setBulkDismissOpen(true); }}><EyeOff size={14} className="shrink-0" />Dismiss</Button>
          </>
        ) : unavailableAction({ label: "Bulk dismiss", reason: dismissRefusal, icon: <EyeOff size={14} className="shrink-0" /> })}
        {canTriage ? (
          <Button variant="ghost" size="sm" isPending={actions.bulkBusy} onPress={() => actions.bulkTriage("reopen")}>
            {actions.bulkBusy ? <span className="inline-flex items-center gap-1.5"><Spinner color="current" size="sm" />Reopen</span> : <><RotateCcw size={14} className="shrink-0" />Reopen</>}
          </Button>
        ) : unavailableAction({
          label: "Reopen",
          reason: reopenRefusal,
          variant: "ghost",
          icon: <RotateCcw size={14} className="shrink-0" />,
        })}
      </ButtonGroup>
      <Button variant="ghost" size="sm" className="h-auto px-1 underline" onPress={() => actions.setChecked(new Set())}><X size={14} className="shrink-0" />Clear</Button>
    </>
  );
}
