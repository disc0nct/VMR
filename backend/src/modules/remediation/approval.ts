/**
 * Approval governance — KEV two-approvals
 * Pure logic for testing + used by remediation/routes.ts approve handler
 */

export interface FindingForApproval {
  vulnerability?: { kev?: boolean; cveId?: string } | null;
  kev?: boolean;
  riskScore?: number;
  risk_score?: number;
}

export interface PolicyForApproval {
  kevRequiresTwoApprovals?: boolean;
  riskThreshold?: number;
  requireApproval?: boolean;
  risk_threshold?: number;
}

export function requiresTwoApprovals(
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

export function evaluateApproval(opts: {
  approvals: string[];
  status: string;
  finding: FindingForApproval;
  policyConfig: PolicyForApproval;
  approverId: string;
}): { approvals: string[]; newStatus: string; needsTwo: boolean } {
  const needsTwo = requiresTwoApprovals(opts.finding, opts.policyConfig);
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
  return { approvals, newStatus, needsTwo };
}
