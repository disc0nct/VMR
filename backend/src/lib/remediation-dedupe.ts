import { FINDING_OPERATOR_CLOSED, FINDING_VERIFIED } from './statuses.js';
import { VmrError } from './errors.js';
import { CREATE_REFUSAL_DUPLICATE, CREATE_REFUSAL_NOT_REMEDIABLE, OPEN_TASK_STATUSES, isOpenTaskStatus } from './remediation-contract.js';

/**
 * FE-002 - ONE rule for "may this finding get another remediation task?".
 *
 * The single-create path (`POST /remediations`) had no per-finding dedupe
 * and no closed-status guard, while the bulk path
 * (`POST /remediations/bulk-create`) already had both. The client's
 * `Idempotency-Key` is minted FRESH per call
 * (`components/remediation-actions.ts`), so it protects nothing across
 * requests: two tabs, a retry, or a reconnecting client each created their
 * own `pending_approval` task, and two approvals meant TWO patch attempts
 * against the same host for the same finding.
 *
 * This module is the rule, so the two paths cannot drift. It mirrors the
 * existing `targetPkg` dedupe convention (AGENTS.md: one
 * `software_remove{purge:true}` per package, deduped on `targetPkg`) rather
 * than inventing a second mechanism, and it deliberately refuses only what
 * is genuinely refused:
 *
 *   REFUSED  a finding that already has an OPEN task (pending_approval |
 *            scheduled | dispatched | executing) - the duplicate that caused
 *            the double patch attempt.
 *   REFUSED  a finding an operator has closed (dismissed / false_positive /
 *            risk_accepted) or that is already verified_fixed. These are
 *            terminal decisions; queueing work on them is the "re-run a
 *            remediation that already ran" anti-pattern.
 *   ALLOWED  everything else, and in particular the two legitimate re-runs:
 *            a `failed` task (re-run after a failure) and a `rolled_back`
 *            one - neither is open, and the rollback route puts the finding
 *            back to `open` so a fresh create is available.
 *
 * Deliberately NOT a status allowlist. A broad allowlist on the single-create
 * path would strand an operator whose previous task was `cancelled` or
 * `rejected` while the finding sat at `remediation_approved`. "No open
 * task, not a closed finding" is the rule that closes the duplicate without
 * closing the door on a genuine retry.
 */

/**
 * Task states that mean work is queued or running for this finding.
 *
 * NOT declared here any more. This used to be a hand-typed
 * `['pending_approval','scheduled','dispatched','executing']` in this file, and
 * the console could not reach it (this module imports `VmrError`, i.e. server
 * code), so the only way for the console to answer "does this finding already
 * have work in flight?" was to spell the four literals out AGAIN - a fifth copy
 * of a list the server owns. It is now declared once in
 * `shared/remediation-contract.ts` (the console imports that directly) and
 * MIRRORED into `lib/remediation-contract.ts` (the backend cannot import
 * `shared/`), with the two set-compared by
 * `frontend/lib/remediation-contract.contract.test.ts`. Re-exported here so
 * every existing importer of this module is unchanged.
 */
export { OPEN_TASK_STATUSES, isOpenTaskStatus };

/**
 * Machine codes the refusals answer with (registered in lib/errors.ts).
 *
 * DERIVED, not restated. These used to be the two literals
 * `export const DUPLICATE_OPEN_TASK_CODE = 'DUPLICATE_OPEN_TASK' as const;`
 * sitting in this file, which meant the same two strings were spelled out here,
 * in `lib/errors.ts`'s taxonomy, and twice in the console - four files, no
 * shared declaration, and nothing that could fail if one side renamed. They now
 * come from the server mirror of `shared/remediation-contract.ts`, the same
 * declaration the console reads, set-compared against it (together with the
 * refusal this module actually returns) by
 * `frontend/lib/remediation-contract.contract.test.ts`.
 *
 * The old names are kept because `modules/remediation/routes.ts` imports them.
 */
export const DUPLICATE_OPEN_TASK_CODE = CREATE_REFUSAL_DUPLICATE;
export const FINDING_NOT_REMEDIABLE_CODE = CREATE_REFUSAL_NOT_REMEDIABLE;

export type DuplicateGuardDb = {
  remediationTask: { findFirst(args: any): Promise<any> };
  finding: { findFirst(args: any): Promise<any> };
};

export type OpenDuplicate = { id: string; status: string; action: string };

/** A refusal, shaped exactly as the route will send it. */
export type DuplicateRefusal = {
  status: number;
  body: { error: string; code: typeof DUPLICATE_OPEN_TASK_CODE | typeof FINDING_NOT_REMEDIABLE_CODE; details: unknown };
};

/**
 * The open task already queued for this finding, or null.
 *
 * Keyed on `findingId` alone: the question is "is this finding already
 * being worked on", which is a property of the finding, not of the action
 * chosen for it. A `patch_install` queued for a finding must also refuse a
 * `pkg_update` for the same finding - two tasks on one finding is two patch
 * attempts regardless of which action each carries.
 */
export async function findOpenTaskForFinding(db: any, findingId: string): Promise<OpenDuplicate | null> {
  const row = await db.remediationTask.findFirst({
    where: { findingId, status: { in: [...OPEN_TASK_STATUSES] } },
    select: { id: true, status: true, action: true },
    orderBy: { createdAt: 'asc' },
  });
  return row ? { id: String(row.id), status: String(row.status), action: String(row.action || '') } : null;
}

/**
 * The rule, in NON-throwing form: the refusal this create must answer with,
 * or null when the create may proceed.
 *
 * Non-throwing on purpose. The create route runs inside `withDb`, whose
 * fallback fires on ANY throw - so a refusal raised as an exception inside
 * the transaction would be swallowed and the request would fall through to
 * the in-memory store, quietly creating the very duplicate task this module
 * exists to prevent. A refusal is a VALUE here, never an exception.
 *
 * `db` is a parameter (Prisma or a transaction client) so the check can run
 * INSIDE the creating transaction, where a second writer cannot slip past
 * between the read and the insert.
 */
export async function duplicateTaskRefusal(
  db: DuplicateGuardDb,
  findingId: string | null | undefined,
): Promise<DuplicateRefusal | null> {
  // Tasks with no finding (a device-level run_scan, a manual reboot) have no
  // finding to duplicate, and this door must keep serving them.
  if (!findingId) return null;

  const open = await findOpenTaskForFinding(db, findingId);
  if (open) {
    const err = new VmrError(
      DUPLICATE_OPEN_TASK_CODE,
      `A remediation task for this finding is already ${humanTaskState(open.status)} (${open.id}) - approve or cancel it instead of queueing a second one, or two patch attempts will run against the host.`,
      { findingId, existingTask: open },
    );
    return { status: err.status, body: { error: err.message, code: DUPLICATE_OPEN_TASK_CODE, details: err.details } };
  }

  const finding = await db.finding.findFirst({ where: { id: findingId }, select: { id: true, status: true } });
  if (!finding) return null; // existence is the caller's problem (see the route's other gates)
  const status = String(finding.status || '');
  const closed = FINDING_OPERATOR_CLOSED.includes(status);
  const verified = FINDING_VERIFIED.includes(status);
  if (closed || verified) {
    const err = new VmrError(
      FINDING_NOT_REMEDIABLE_CODE,
      closed
        ? `This finding was ${humanFindingState(status)} - that is a terminal operator decision, so no remediation task will be queued for it.`
        : `This finding is already ${humanFindingState(status)} - re-running a remediation on it would patch a host for a fix that is already proven.`,
      { findingId, findingStatus: status, operatorClosed: closed },
    );
    return { status: err.status, body: { error: err.message, code: FINDING_NOT_REMEDIABLE_CODE, details: err.details } };
  }
  return null;
}

/** Throwing form of `duplicateTaskRefusal`, for callers that want an exception. */
export async function assertNoDuplicateTask(db: DuplicateGuardDb, findingId: string | null | undefined): Promise<void> {
  const refusal = await duplicateTaskRefusal(db, findingId);
  if (!refusal) return;
  throw new VmrError(refusal.body.code, refusal.body.error, refusal.body.details);
}

/**
 * The create, with the rule applied in the same transaction, as ONE call.
 *
 * A single function on purpose. Splitting "check" and "insert" across two
 * exports let a caller wire them together wrongly - and one such wiring
 * returned a refusal in a different shape from the check's own, so the
 * losing writer of a genuine race fell through as if it had created
 * something. A discriminated union makes "did I create it or was I refused"
 * un-mis-answerable at the type level.
 *
 * The loser of a Postgres write conflict (P2034) becomes the same refusal:
 * without a unique index a truly simultaneous pair cannot be closed any
 * tighter, and both sides are told the truth. (Closing that last window
 * needs a migration - recorded as the residual gap, not hidden.)
 */
export async function createTaskGuarded<T>(
  db: any,
  findingId: string | null | undefined,
  create: (tx: any) => Promise<T>,
): Promise<{ created: T } | { refusal: DuplicateRefusal }> {
  const run = async (tx: any): Promise<{ created: T } | { refusal: DuplicateRefusal }> => {
    const refusal = await duplicateTaskRefusal(tx, findingId);
    if (refusal) return { refusal };
    return { created: await create(tx) };
  };
  if (typeof db?.$transaction !== 'function') return run(db);
  const isPg = !String(process.env.DATABASE_URL || '').startsWith('file:');
  try {
    return isPg
      ? await db.$transaction(run, { isolationLevel: 'Serializable' as any })
      : await db.$transaction(run);
  } catch (e: any) {
    if (e?.code === 'P2034') {
      const err = new VmrError(DUPLICATE_OPEN_TASK_CODE, 'A concurrent request created a remediation task for this finding first - reload the queue before trying again.');
      return { refusal: { status: err.status, body: { error: err.message, code: DUPLICATE_OPEN_TASK_CODE, details: null } } };
    }
    throw e;
  }
}

/** Plain-English state for an operator-facing refusal. */
/** Plain-English state for an operator-facing refusal. */
function humanTaskState(status: string): string {
  switch (status) {
    case 'pending_approval': return 'waiting for approval';
    case 'scheduled': return 'scheduled';
    case 'dispatched': return 'dispatched to the host';
    case 'executing': return 'running on the host';
    default: return `in state ${status}`;
  }
}

function humanFindingState(status: string): string {
  switch (status) {
    case 'dismissed': return 'dismissed';
    case 'false_positive': return 'marked a false positive';
    case 'risk_accepted': return 'risk-accepted';
    case 'verified_fixed': return 'verified fixed';
    case 'verified': return 'verified fixed';
    default: return `in status ${status}`;
  }
}
