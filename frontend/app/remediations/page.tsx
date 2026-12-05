"use client";
import { Suspense } from "react";
import { Shell, PageHeader, Content } from "../../components/shell";
import { PopupToast } from "../../components/toast";
import { capabilityFor, useRole } from "../../components/rbac";
import { QueryParamsReader } from "../../lib/filter-query";
import { useRemediationsQuery } from "../../lib/remediations-query";
import { useAutoRemediationSetting } from "../../lib/remediation-auto-setting";
import { useRemediationDigest } from "../../lib/remediation-digest";
import { useRemediationSelection } from "../../lib/remediation-selection";
import { useRemediationsActions } from "../../lib/remediations-actions";
import { renderRemediationDigest, renderRemediationQueueHeader } from "../../components/remediations/queue-header";
import { renderRemediationTaskTable } from "../../components/remediations/task-table";
import { renderRemediationActionModals } from "../../components/remediations/action-modals";
import type { RemediationCapabilities } from "../../components/remediations/task-actions";

export default function RemediationsPage() {
  const { is, role } = useRole();
  const autoRem = useAutoRemediationSetting({ canAutoRem: is("SuperAdmin"), role });
  const digest = useRemediationDigest();
  const selection = useRemediationSelection();
  const query = useRemediationsQuery({ syncAutoRem: autoRem.sync });
  const actions = useRemediationsActions({ selected: selection.selected, setSelected: selection.setSelected, load: query.load, role });
  const cap = (action: string, does?: string) => capabilityFor(role, action, does);
  const caps: RemediationCapabilities = {
    approve: cap("approve", "authorises this queued task so the agent may run it on the host"),
    reject: cap("reject_remediation", "closes this queued task without running it, and records your reason"),
    dispatch: cap("dispatch", "sends this task to the host's agent, which applies the change"),
    cancel: cap("cancel_remediation", "stops this task before it reaches the host, and reopens its finding"),
    verify: cap("verify_remediation", "re-checks the host against the finding and records the evidence that it is fixed"),
    rollback: cap("rollback", "orders this host to reinstall the version it was patched away from"),
    retry: cap("retry_remediation", "clones this failed task into a fresh one you can dispatch again"),
    fallback: cap("resolve_fallback", "pins the failed package into an offline bundle you can dispatch yourself"),
    bulk: cap("bulk_remediation", "runs this action over every selected task in one request"),
  };

  return (
    <Shell active="/remediations">
      <PageHeader title="Remediations" subtitle="Operator queue - approve, dispatch, verify, roll back. Agents execute signed commands." />
      <PopupToast message={autoRem.autoRemMsg} />
      <Suspense fallback={null}><QueryParamsReader onParams={query.applyParams} /></Suspense>
      {renderRemediationDigest(digest)}
      <Content>
        {renderRemediationQueueHeader({ query, autoRem, role })}
        {renderRemediationTaskTable({ query, actions, selection, digest: digest.digest, caps })}
        {renderRemediationActionModals(actions)}
      </Content>
      <PopupToast message={actions.msg} onClose={() => actions.setMsg("")} />
    </Shell>
  );
}
