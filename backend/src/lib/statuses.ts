/**
 * Single source of truth for Finding.status vocabulary (production readiness
 * 2026-09-15). The three vocabularies (Prisma comment, shared/types.ts, and
 * scattered route lists) used to diverge; every backend consumer must import
 * from here instead of restating literals.
 *
 * open -> triaged -> remediation_approved -> in_progress
 *      -> verified_fixed | failed | operator-closed (dismissed/false_positive/risk_accepted)
 *
 * Scanner-driven reopen only ever fires from verified_fixed|failed (see
 * FINDING_REOPENABLE_STATUSES in inventory/routes.ts); operator-closed rows
 * are terminal decisions a rescan must never silently overturn.
 */

/** Operator terminal decisions: hidden by default, never auto-reopened. */
export const FINDING_OPERATOR_CLOSED: readonly string[] = ['dismissed', 'false_positive', 'risk_accepted'];

/** Remediation-verified states (fixed and proven). Subset of SETTLED that
 * excludes operator-closed rows — used by MTTR/burndown/verify math. */
export const FINDING_VERIFIED: readonly string[] = ['verified_fixed', 'verified'];

/** All statuses that are DONE for SLA/report math (fixed or operator-closed).
 * NOT 'rolled_back' - that is a TASK status; a rolled-back finding is set back
 * to 'open' by the rollback route, so it must keep counting as OPEN here. */
export const FINDING_SETTLED: readonly string[] = ['verified_fixed', 'verified', ...FINDING_OPERATOR_CLOSED];

/** Statuses an automation may promote (never overwriting an operator decision). */
export const FINDING_AUTOMATION_MUTABLE: readonly string[] = ['open', 'triaged', 'failed', 'remediation_approved', 'in_progress'];

/** Full vocabulary, ordered for UI rendering. */
export const FINDING_STATUSES: readonly string[] = [
  'open', 'triaged', 'remediation_approved', 'in_progress',
  'verified_fixed', 'verified', 'failed',
  'dismissed', 'false_positive', 'risk_accepted',
];
