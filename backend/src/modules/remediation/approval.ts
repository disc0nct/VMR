/**
 * Approval governance - KEV + critical-asset two-approvals
 * Pure logic for testing + used by remediation/routes.ts approve handler
 */

export type TwoApprovalReason = 'kev' | 'critical-asset';

export interface FindingForApproval {
  vulnerability?: { kev?: boolean; cveId?: string } | null;
  kev?: boolean;
  riskScore?: number;
  risk_score?: number;
  assetCriticality?: number;
  asset_criticality?: number;
  criticality?: number;
  device?: { criticality?: number } | null;
}

export interface PolicyForApproval {
  kevRequiresTwoApprovals?: boolean;
  riskThreshold?: number;
  requireApproval?: boolean;
  risk_threshold?: number;
  criticalAssetsRequireTwoApprovals?: boolean;
}

function kevTriggersTwoApprovals(
  finding: FindingForApproval,
  policyConfig: PolicyForApproval
): boolean {
  const kev = !!(finding?.vulnerability?.kev ?? finding?.kev);
  if (!kev) return false;
  if (!policyConfig?.kevRequiresTwoApprovals) return false;
  const risk = finding?.riskScore ?? finding?.risk_score ?? 0;
  const threshold = policyConfig?.riskThreshold ?? policyConfig?.risk_threshold ?? 90;
  return risk >= threshold;
}

function getAssetCriticality(finding: FindingForApproval): number | null {
  if (!finding || typeof finding !== 'object') return null;
  const raw =
    finding.assetCriticality ??
    finding.asset_criticality ??
    finding.criticality ??
    finding.device?.criticality ??
    null;
  if (raw === null || raw === undefined) return null;
  const n = Number(raw);
  return Number.isFinite(n) ? n : null;
}

function criticalAssetTriggersTwoApprovals(
  finding: FindingForApproval,
  policyConfig: PolicyForApproval
): boolean {
  // Secure default: the critical-asset gate is ON unless policy explicitly opts out.
  if (policyConfig?.criticalAssetsRequireTwoApprovals === false) return false;
  const c = getAssetCriticality(finding);
  return c !== null && c >= 4;
}

export function twoApprovalReason(
  finding: FindingForApproval,
  policyConfig: PolicyForApproval
): TwoApprovalReason | null {
  if (kevTriggersTwoApprovals(finding, policyConfig)) return 'kev';
  if (criticalAssetTriggersTwoApprovals(finding, policyConfig)) return 'critical-asset';
  return null;
}

export function requiresTwoApprovals(
  finding: FindingForApproval,
  policyConfig: PolicyForApproval
): boolean {
  return twoApprovalReason(finding, policyConfig) !== null;
}

export function evaluateApproval(opts: {
  approvals: string[];
  status: string;
  finding: FindingForApproval;
  policyConfig: PolicyForApproval;
  approverId: string;
}): { approvals: string[]; newStatus: string; needsTwo: boolean; reason: TwoApprovalReason | null } {
  const reason = twoApprovalReason(opts.finding, opts.policyConfig);
  const needsTwo = reason !== null;
  let approvals = [...(opts.approvals || [])];
  // idempotent: don't duplicate same approver
  if (!approvals.includes(opts.approverId)) {
    approvals.push(opts.approverId);
  }
  let newStatus: string;
  if (needsTwo) {
    newStatus = approvals.length >= 2 ? "scheduled" : "pending_approval";
  } else {
    newStatus = "scheduled";
  }
  return { approvals, newStatus, needsTwo, reason };
}
