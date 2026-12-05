"use client";
import { Suspense } from "react";
import { Shell, PageHeader, Content } from "../../components/shell";
import { PopupToast } from "../../components/toast";
import { FindingEvidenceModal } from "../../components/finding-evidence-modal";
import { RemediateKbModal } from "../../components/remediate-kb-modal";
import { useRole } from "../../components/rbac";
import { QueryParamsReader, useFindingsQuery } from "../../lib/findings-query";
import { useFindingsTable } from "../../lib/findings-table";
import { useFindingsActions } from "../../lib/findings-actions";
import { renderFindingsFilterBar } from "../../components/findings/filter-bar";
import { renderFindingsTable } from "../../components/findings/table";
import { renderFindingDetailDrawer } from "../../components/findings/detail-drawer";
import { renderFindingsBulkDismissModal, renderFindingsTriageModal } from "../../components/findings/triage-modal";

export { pageWindow } from "../../components/pager";

export default function FindingsPage() {
  const { can, role } = useRole();
  const query = useFindingsQuery();
  const table = useFindingsTable({
    findings: query.findings,
    deviceNameById: query.deviceNameById,
    view: query.view,
    page: query.page,
    pageSize: query.pageSize,
    serverTotal: query.serverTotal,
    exhausted: query.exhausted,
    filterKey: query.filterKey,
  });
  const actions = useFindingsActions({
    role,
    can,
    findingsRef: query.findingsRef,
    setFindings: query.setFindings,
    ensurePage: query.ensurePage,
    page: query.page,
  });
  const canTriage = can("triage");
  const canApprove = can("approve");
  const canRemediate = can("dispatch");

  return (
    <Shell active="/findings">
      <PageHeader title="Findings" subtitle={`Global queue — ${query.statsLine}${query.scopedLine}`} />
      <Content>
        <Suspense fallback={null}><QueryParamsReader onParams={query.applyParams} /></Suspense>
        {renderFindingsFilterBar(query)}
        {renderFindingsTable({ query, actions, table, role, canTriage, canApprove })}
        {renderFindingDetailDrawer({ query, actions, role, canTriage })}
        {renderFindingsTriageModal({ actions, deviceNameById: query.deviceNameById })}
        {renderFindingsBulkDismissModal({ actions, canApprove })}
        <FindingEvidenceModal
          target={actions.evTarget}
          data={actions.evData}
          loading={actions.evLoading}
          message={actions.evMsg}
          deviceLabel={actions.evTarget ? query.deviceNameById[actions.evTarget.deviceId] || "" : ""}
          onClose={() => actions.setEvTarget(null)}
        />
        <PopupToast message={actions.remMsg} onClose={() => actions.setRemMsg("")} />
        <RemediateKbModal
          finding={actions.kbPrompt}
          canAct={canRemediate}
          onClose={() => actions.setKbPrompt(null)}
          onCreated={(message, ms) => { actions.setRemMsg(message); setTimeout(() => actions.setRemMsg(""), ms); }}
        />
      </Content>
    </Shell>
  );
}
