/**
 * Whether the queue may offer "Verify" for a task.
 *
 * Verification re-correlates the task against a FINDING (or, for the two
 * actions below, against device truth the agent itself reported). A
 * finding-less task such as `precheck` or `run_scan` has nothing to
 * re-correlate: the route used to answer `verified: false` for it, which
 * flipped a command that exited 0 to `failed` and told the operator
 * "The command exited with code 0 and no recognized error pattern."
 *
 * The server now refuses those requests instead of mutating the row, and this
 * is the console's half of the same rule: do not render a button whose only
 * possible outcome is a refusal.
 *
 * MIRRORED, deliberately, and the SERVER is authoritative: the same set lives
 * in `backend/src/modules/remediation/routes.ts` as `FINDINGLESS_VERIFIABLE`.
 * A cross-workspace import would drag backend code into the frontend bundle,
 * and a source-text comparison would be the unfailable test this repo keeps
 * deleting. Drift can only fail in the safe direction - the UI would offer a
 * button the route refuses with 409 `NO_FINDING` - and the backend throws for
 * any action it has not classified, so an action added there cannot be
 * silently treated as verifiable here.
 */
const FINDINGLESS_VERIFIABLE = new Set(["self_update", "offline_pkg_install"]);

export function canVerifyTask(task: any): boolean {
  if (!task) return false;
  if (task.findingId) return true;
  return FINDINGLESS_VERIFIABLE.has(String(task.action || ""));
}
