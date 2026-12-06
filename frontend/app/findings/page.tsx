"use client";
import { Suspense, useLayoutEffect, useRef } from "react";
import { usePathname, useRouter } from "next/navigation";
import { Shell, PageHeader, Content } from "../../components/shell";
import { PopupToast } from "../../components/toast";
import { FindingEvidenceModal } from "../../components/finding-evidence-modal";
import { RemediateKbModal } from "../../components/remediate-kb-modal";
import { capabilityFor, useRole } from "../../components/rbac";
import { useAiActionRegistry, useRegisterAiActions, useSetPageContext } from "../../components/page-context";
import { buildAiActions } from "../../lib/ai-actions";
import { canCreateRemediationForFinding, type RemediationTaskSource } from "../../lib/remediation-eligibility";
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
  const pathname = usePathname();
  const router = useRouter();

  // ── Ask AI page context + deterministic action chips ──────────────────
  // Only the pointer crosses the assistant boundary. The selected record and
  // every handler stay page-local; the registry receives descriptors only.
  const activeFinding = actions.activeFinding;
  const aiPointer = activeFinding?.id
    ? {
        type: "finding" as const,
        id: String(activeFinding.id),
        label: String(activeFinding.vulnerability?.cveId || activeFinding.id),
      }
    : null;
  const aiOsRow = !!activeFinding?.evidenceJson?.os;
  const aiOsPatchable = !aiOsRow || (!!activeFinding.evidenceJson.os.fixedBuild && activeFinding.evidenceJson.os.fixedBuild !== "*");
  const aiRemediationAllowed = !!activeFinding && aiOsPatchable &&
    canCreateRemediationForFinding(activeFinding, role, actions.linkedTaskSource).allowed;
  const aiActions = buildAiActions({
    pointer: aiPointer,
    role,
    available: {
      triage: canTriage,
      remediation: activeFinding && aiRemediationAllowed
        ? (activeFinding.evidenceJson?.os ? "kb" : "package")
        : null,
      evidence: !!activeFinding,
      device: !!activeFinding?.deviceId,
    },
  });
  // A click can land before the registration effect has replaced closures.
  // Read the current render's subject/role/task scope from this ref so a stale
  // descriptor can never act on the previously selected (or pinned) finding.
  const aiFindingRef = useRef<{ finding: any; role: string | null; taskSource: RemediationTaskSource | null } | null>(null);
  useLayoutEffect(() => {
    aiFindingRef.current = activeFinding ? { finding: activeFinding, role, taskSource: actions.linkedTaskSource } : null;
    return () => { aiFindingRef.current = null; };
  });
  const aiHandlers: Record<string, () => void> = {};
  if (aiActions.some((action) => action.id === "finding-triage")) {
    aiHandlers["finding-triage"] = () => {
      const current = aiFindingRef.current;
      if (!current || !capabilityFor(current.role, "triage").allowed) return;
      actions.openTriageFor(current.finding);
    };
  }
  if (aiActions.some((action) => action.id === "finding-remediate")) {
    aiHandlers["finding-remediate"] = () => {
      const current = aiFindingRef.current;
      if (!current || !capabilityFor(current.role, "dispatch").allowed) return;
      const finding = current.finding;
      const osRow = !!finding?.evidenceJson?.os;
      if (osRow && (!finding.evidenceJson.os.fixedBuild || finding.evidenceJson.os.fixedBuild === "*")) return;
      if (!canCreateRemediationForFinding(finding, current.role, current.taskSource).allowed) return;
      if (osRow) actions.setKbPrompt(finding);
      else void actions.handleRemediate(finding);
    };
  }
  if (aiActions.some((action) => action.id === "finding-evidence")) {
    aiHandlers["finding-evidence"] = () => {
      const current = aiFindingRef.current;
      if (!current || !capabilityFor(current.role, "use_ai_assistant").allowed) return;
      void actions.openEvidence(current.finding);
    };
  }
  if (aiActions.some((action) => action.id === "finding-device")) {
    aiHandlers["finding-device"] = () => {
      const current = aiFindingRef.current;
      if (!current?.finding.deviceId || !capabilityFor(current.role, "use_ai_assistant").allowed) return;
      router.push(`/devices/${current.finding.deviceId}`);
    };
  }
  useSetPageContext(aiPointer);
  useRegisterAiActions(pathname, aiActions, aiHandlers);
  const { actions: registeredAiActions, run: runRegisteredAiAction } = useAiActionRegistry();

  return (
    <Shell active="/findings">
      <PageHeader title="Findings" subtitle={`Global queue — ${query.statsLine}${query.scopedLine}`} />
      <Content>
        <Suspense fallback={null}><QueryParamsReader onParams={query.applyParams} /></Suspense>
        {renderFindingsFilterBar(query)}
        {renderFindingsTable({ query, actions, table, role, canTriage, canApprove })}
        {renderFindingDetailDrawer({ query, actions, role, canTriage, registeredAiActions, onRunAiAction: runRegisteredAiAction })}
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
