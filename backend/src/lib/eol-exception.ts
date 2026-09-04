/**
 * Canonical EOL-exception activation predicate — single source of truth for
 * "unexpired + quorum-met" (accepted-risk needs a second distinct-identity
 * approval; compensated/scheduled-replacement activate on create).
 *
 * Consumers: lifecycle/routes.ts (exceptionView + GET /summary coverage),
 * inventory/routes.ts (device payload), worker/slaChecker.ts (SLA suppression).
 * One definition so all surfaces agree on "active".
 */

export interface EolExceptionLike {
  state: string;
  expiresAt: Date | string;
  approvalsJson?: string | null;
}

export function exceptionActiveState(
  row: EolExceptionLike,
  now: number = Date.now()
): { expired: boolean; quorumMet: boolean; active: boolean } {
  // Malformed/non-array approvalsJson fails closed: quorum counts as unmet, so
  // the exception never suppresses (SLA pressure stays on). Never throws.
  let approvals: Array<{ sub?: string }> = [];
  try {
    const parsed = JSON.parse(row.approvalsJson || '[]');
    if (Array.isArray(parsed)) approvals = parsed;
  } catch {
    approvals = [];
  }
  const expired = new Date(row.expiresAt).getTime() <= now;
  const distinctSubs = new Set(approvals.map((a) => a?.sub).filter((s): s is string => typeof s === 'string'));
  const quorumMet = row.state !== 'accepted-risk' || distinctSubs.size >= 2;
  return { expired, quorumMet, active: !expired && quorumMet };
}
