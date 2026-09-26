/**
 * Which remediation task a device page's "Rollback" button will target.
 *
 * The button used to resolve its target with
 *
 *     const target = tasks.find(t => t.status === "success") || tasks[0];
 *
 * and the confirm modal named no task at all. On a host with more than one
 * remediation in its history that picked whichever row happened to be first in
 * the API's order: the operator read "Rollback remediation", typed a reason,
 * pressed Confirm, and a `POST /remediations/<that row>/rollback` went out
 * against a task they had never seen. A rollback is a state-changing,
 * audited, compensating action on a production host - it cannot be an
 * arbitrary pick from a list the operator cannot see.
 *
 * So the target is explicit:
 *   - zero rollbackable tasks   -> blocked, with the reason;
 *   - exactly one               -> that task, and the modal still NAMES it;
 *   - more than one, no choice  -> blocked until the operator picks;
 *   - more than one, chosen     -> exactly the chosen one.
 */
import { humanAction, humanStatus } from "../components/format";

/**
 * Statuses the SERVER accepts a rollback from
 * (backend/src/modules/remediation/routes.ts `/:id/rollback` → ROLLBACK_FROM).
 * Mirrored, not invented: offering an action the API answers 409/422 for is
 * how this page got here.
 */
export const ROLLBACKABLE_STATUSES = [
  "success",
  "failed",
  "dispatched",
  "executing",
  "verified",
  "verify_failed",
] as const;

/** A task shape as `/remediations?deviceId=` returns it (only what we read). */
export type RollbackTask = {
  id: string;
  status?: string | null;
  action?: string | null;
  targetCve?: string | null;
  targetPkg?: string | null;
  createdAt?: string | null;
};

/** Tasks on this host the server would accept a rollback for, newest first. */
export function rollbackCandidates(tasks: readonly RollbackTask[] | null | undefined): RollbackTask[] {
  const ok = new Set<string>(ROLLBACKABLE_STATUSES);
  return (tasks ?? []).filter((t) => !!t?.id && ok.has(String(t.status ?? "")));
}

/**
 * How the operator identifies the task that will be rolled back. Deliberately
 * carries CVE / package / action / status, because "task 7 of 19" is not an
 * identification.
 */
export function rollbackTargetLabel(task: RollbackTask | null | undefined): string {
  if (!task) return "";
  const cve = String(task.targetCve ?? "").trim();
  const pkg = String(task.targetPkg ?? "").trim();
  const what = cve || pkg || String(task.id);
  const detail = [cve && pkg && cve !== pkg ? `${cve} / ${pkg}` : null, humanAction(String(task.action ?? ""))]
    .filter(Boolean)
    .join(" · ");
  const when = task.createdAt ? new Date(task.createdAt).toISOString().slice(0, 10) : "";
  return [
    what,
    detail ? `(${detail})` : "",
    `· ${humanStatus(String(task.status ?? ""))}`,
    when ? `· ${when}` : "",
  ]
    .filter(Boolean)
    .join(" ");
}

export type RollbackResolution = {
  /** The task that WILL be rolled back, or null when the request is blocked. */
  task: RollbackTask | null;
  /** Set when the request cannot be sent - the reason shown to the operator. */
  blocked: string | null;
  /** True when the modal must offer a choice (more than one candidate). */
  ambiguous: boolean;
  /** Every task the operator may choose from (labels, for the selector). */
  options: { id: string; label: string }[];
};

/**
 * Resolve the rollback target from the host's task list plus the operator's
 * explicit choice. `chosenId` is the Select's value - "" means "not chosen yet",
 * which is the state the old code silently treated as "whatever is first".
 */
export function resolveRollbackTarget(
  tasks: readonly RollbackTask[] | null | undefined,
  chosenId: string | null | undefined,
): RollbackResolution {
  const candidates = rollbackCandidates(tasks);
  const options = candidates.map((t) => ({ id: String(t.id), label: rollbackTargetLabel(t) }));
  const ambiguous = candidates.length > 1;

  if (!candidates.length) {
    const seen = (tasks ?? []).map((t) => String(t?.status ?? "")).filter(Boolean);
    const unique = [...new Set(seen)];
    return {
      task: null,
      ambiguous: false,
      options,
      blocked: (tasks ?? []).length
        ? `No task on this host can be rolled back (present: ${unique.join(", ") || "unknown"}). The API only accepts: ${ROLLBACKABLE_STATUSES.join(", ")}.`
        : "No remediation task on this host yet — nothing to roll back.",
    };
  }

  const wanted = String(chosenId ?? "").trim();
  // A stale choice (the task list moved under an open modal) is a block, not a
  // silent fallback to some other row.
  if (wanted && !candidates.some((t) => String(t.id) === wanted)) {
    return {
      task: null,
      ambiguous,
      options,
      blocked: "That task is no longer rollbackable (the host's task list changed). Reopen the dialog and pick again.",
    };
  }

  if (!wanted && ambiguous) {
    return {
      task: null,
      ambiguous: true,
      options,
      blocked: `${candidates.length} tasks on this host can be rolled back — choose the one to revert before confirming.`,
    };
  }

  const task = candidates.find((t) => String(t.id) === wanted) ?? candidates[0];
  return { task, blocked: null, ambiguous, options };
}
