import type { ReactNode } from "react";
import { Button, Chip, Tooltip } from "@heroui/react";
import { ArrowUpCircle, Package, Wrench } from "lucide-react";
import { humanAction } from "../format";
import { unavailableAction } from "../../lib/unavailable-action";
import { canCreateRemediationForFinding } from "../../lib/remediation-eligibility";
import type { FindingsActionsModel } from "../../lib/findings-actions";

const WEAK_MATCH_TIP = "CVE matched by alias, not by exact package evidence — please confirm this finding applies to the host before remediating.";

export function isWeakMatch(finding: any): boolean {
  let evidence = finding?.evidenceJson;
  if (typeof evidence === "string") {
    try { evidence = JSON.parse(evidence); } catch { return false; }
  }
  return !!evidence && typeof evidence === "object" && evidence.matchedAlias === true;
}

export function renderWeakMatchChip() {
  return (
    <Tooltip>
      <Tooltip.Trigger aria-label="Weak match: this CVE matched by alias, not by exact package evidence">
        <span className="inline-flex"><Chip color="warning" variant="soft" size="sm" className="font-mono text-2xs">Weak match</Chip></span>
      </Tooltip.Trigger>
      <Tooltip.Content>{WEAK_MATCH_TIP}</Tooltip.Content>
    </Tooltip>
  );
}

export function findingHost(finding: any, deviceNameById: Record<string, string>): string {
  return finding?.device?.hostname || deviceNameById[String(finding?.deviceId)] || (finding?.deviceId ? String(finding.deviceId).slice(-8) : "");
}

export function findingActionSubject(finding: any, deviceNameById: Record<string, string>): string {
  const cve = finding?.vulnerability?.cveId;
  return cve ? `${cve} on ${findingHost(finding, deviceNameById)}` : findingHost(finding, deviceNameById);
}

function noPatchFor(finding: any): string {
  return `OS upgrade: no patch exists for ${finding?.vulnerability?.cveId || "this CVE"} — this host runs ${finding?.device?.os || "an OS"} build ${finding?.device?.osBuild || "?"}, which is end of life, so Windows Update cannot deliver the fix. Replace the OS or apply a compensating control.`;
}

type RemediationActionOptions = {
  actions: FindingsActionsModel;
  role: string | null | undefined;
  deviceNameById: Record<string, string>;
  drawer?: boolean;
};

export function renderFindingRemediationAction(finding: any, options: RemediationActionOptions): ReactNode {
  if (!finding) return null;
  const { actions, role, deviceNameById, drawer = false } = options;
  const subject = findingActionSubject(finding, deviceNameById);
  const host = findingHost(finding, deviceNameById);
  const osRow = !!finding?.evidenceJson?.os;
  const osPatchable = !!(finding?.evidenceJson?.os?.fixedBuild && finding?.evidenceJson?.os?.fixedBuild !== "*");
  if (osRow && !osPatchable) {
    return unavailableAction({
      label: "OS upgrade for",
      subject,
      reason: noPatchFor(finding),
      variant: drawer ? "secondary" : "ghost",
      iconOnly: !drawer,
      icon: <ArrowUpCircle size={14} className={drawer ? "shrink-0" : undefined} />,
    });
  }

  const consequence = finding?.evidenceJson?.os
    ? `queues a Windows update to install build ${finding?.evidenceJson?.os?.fixedBuild} on ${host}, fixing ${finding?.vulnerability?.cveId || "this finding"}`
    : `dispatches a ${humanAction(finding?.evidenceKind || "package_update")} task to ${host} so its agent applies the fix for ${finding?.vulnerability?.cveId || "this finding"}`;
  const eligibility = canCreateRemediationForFinding(finding, role, drawer ? actions.linkedTaskSource : null, consequence);
  if (!eligibility.allowed) {
    return unavailableAction({
      label: osRow ? "Remediate knowledge base for" : "Remediate",
      subject,
      reason: eligibility.reason,
      variant: drawer ? "secondary" : "ghost",
      iconOnly: !drawer,
      icon: osRow
        ? <ArrowUpCircle size={14} className={drawer ? "shrink-0" : undefined} />
        : <Wrench size={14} className={drawer ? "shrink-0" : undefined} />,
    });
  }

  if (osRow) {
    return (
      <Tooltip>
        <Button
          variant={drawer ? "secondary" : "ghost"}
          size="sm"
          isIconOnly={!drawer}
          aria-label={drawer ? undefined : `Remediate knowledge base for ${subject}`}
          onPress={() => actions.setKbPrompt(finding)}
        >
          <Package size={14} className={drawer ? "shrink-0" : undefined} />
          {drawer ? "Remediate KB…" : null}
        </Button>
        <Tooltip.Content>{drawer
          ? `Remediate this OS CVE via a Windows update (KB) — installed build ${finding?.evidenceJson?.os?.fullBuild || "?"}, fixed in ${finding?.evidenceJson?.os?.fixedBuild || "?"}`
          : `Installs Windows build ${finding?.evidenceJson?.os?.fixedBuild} on ${host}, fixing ${finding?.vulnerability?.cveId || "this finding"}.`}</Tooltip.Content>
      </Tooltip>
    );
  }

  return (
    <Tooltip>
      <Button
        variant={drawer ? "secondary" : "ghost"}
        size="sm"
        isIconOnly={!drawer}
        aria-label={drawer ? undefined : `Remediate ${subject}`}
        onPress={() => actions.handleRemediate(finding)}
        isPending={actions.remBusyId === finding.id}
        isDisabled={actions.remBusyId !== null}
      >
        <Wrench size={14} className={drawer ? "shrink-0" : undefined} />
        {drawer ? "Remediate" : null}
      </Button>
      <Tooltip.Content>{drawer
        ? `Dispatches a ${humanAction(finding?.evidenceKind || "package_update")} task to ${host} so its agent applies the fix for ${finding?.vulnerability?.cveId || "this finding"}.`
        : `Dispatches a ${humanAction(finding?.evidenceKind || "package_update")} task to ${host} so its agent applies the fix for ${finding?.vulnerability?.cveId || "this finding"}.`}</Tooltip.Content>
    </Tooltip>
  );
}
