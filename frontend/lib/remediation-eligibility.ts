/**
 * ONE answer to "may this finding be remediated right now?", and one place
 * that knows why not.
 *
 * WHY THIS FILE IS THE ONLY PLACE THAT ANSWERS
 * --------------------------------------------
 * Four surfaces offer a Remediate action - the dashboard findings table, the
 * findings queue row, the findings detail drawer, and the device-detail
 * action column. Before this module every one of them asked the ROLE question
 * (`auth.can("approve")`) and NONE of them asked the STATE question, so the
 * console offered a live, enabled, one-click Remediate on findings the server
 * refuses by name:
 *
 *   - `dismissed` / `false_positive` / `risk_accepted` - a terminal operator
 *     decision (`FINDING_OPERATOR_CLOSED`). The server answers
 *     `FINDING_NOT_REMEDIABLE`; the operator got an enabled button.
 *   - `verified_fixed` / `verified` - already proven fixed. Same answer.
 *   - `in_progress` - a task is already on the wire for this finding.
 *
 * `GET /findings` HIDES the operator-closed three unless asked
 * (`includeDismissed`), but it returns `verified_fixed` and `in_progress`
 * unfiltered, so all three of those were reachable with the default request on
 * the default page. The device page's remediation DROPDOWN got this right
 * (`isSettledFindingStatus`) while the row button beside it did not - the same
 * page answering one question two ways, which is the shape of every drift in
 * this repo's history.
 *
 * WHAT EACH RULE IS DERIVED FROM, AND WHETHER THAT SOURCE CONTAINS IT
 * ------------------------------------------------------------------
 *   role          `roleCan` -> `PERM_MAP` in components/rbac.tsx. A complete
 *                 table, mirrored from the server's `WRITE_ROLES` plus the
 *                 per-route gates. It DOES contain the answer. The reason text
 *                 comes from `capabilityFor`, i.e. the same table, so the gate
 *                 and the sentence cannot disagree - the console's Remediate
 *                 copy used to say "Requires Operator+" while `approve` has
 *                 been Analyst+ for a while, which told an Analyst the console
 *                 thought it could not do what it allows.
 *
 *   finding status  `FINDING_OPERATOR_CLOSED` + `FINDING_VERIFIED`, imported
 *                 through `lib/finding-status.ts` - the ONE console module
 *                 allowed to reach into `backend/src/lib/statuses.ts`. These
 *                 are the server's own two terminal classes, i.e. exactly the
 *                 two `duplicateTaskRefusal` refuses on, so the console
 *                 predicts the server instead of guessing at it. No status
 *                 literal appears in this file.
 *
 *   live task state  ONLY from a task source that declares its own COVERAGE
 *                 (see `remediationTaskSource`). `GET /remediations` is
 *                 paginated - default `limit` 500, max 1000 - and every
 *                 console list is fetched WITHOUT a limit, so a page can
 *                 easily hold 500 of 501 tasks for its scope. Scanning such a
 *                 page for "is this finding's task there?" and answering "no"
 *                 is the defect this class of module exists to prevent: a
 *                 source that does not contain the fact, read as if it did. So
 *                 an incomplete source yields `openTask: "unknown"`, which is
 *                 NOT a refusal and NOT a clearance - the server answers that
 *                 question authoritatively and names the task when it refuses.
 *
 * THE FLOWS/STOCKS ANSWER, WRITTEN DOWN BECAUSE IT IS EASY TO GET WRONG
 * --------------------------------------------------------------------
 * Eligibility is a STOCK, not a flow. A flow is placed in a window by a row
 * timestamp (a task created, a finding first seen); a stock describes the
 * population as of an instant. "Can this finding be remediated right now?" is
 * the second kind: it is a property of the finding ROW, and scoping it to a
 * report window would understate work an operator is accountable for in
 * exactly the way `docs/decisions/2026-09-25-report-period-contract.md` forbids
 * ("an executive must never see 3 open critical because they picked 7d when
 * the fleet carries 400"). The same decision puts `findings.kev` in
 * `PERIOD_METRIC_KINDS` as a stock for the same reason. Concretely, nothing in
 * this module reads a `period`, a `from`/`to` window, or a report route: give
 * the same finding the same role and the same task source and the answer is
 * byte-identical, which is the property `PERIOD_METRIC_KINDS` calls
 * "period-invariant" and the drift alarm in the test asserts.
 *
 * WHAT IS DELIBERATELY NOT A REFUSAL
 * ----------------------------------
 * `openTask: "unknown"` does not disable the control. Two reasons, and they
 * are different:
 *
 *   1. Refusing on "unknown" would hide a control the server WOULD allow -
 *      the mirror image of the defect this module exists to prevent, and the
 *      judgement the permission table records for `trigger_scan`.
 *   2. It would be unfalsifiable in the operator's hands: a create on a finding
 *      with no open task always succeeds, so refusing it is never right.
 *
 * The server is the authority on the open-task question (it re-reads inside the
 * creating transaction, which is why a console check can never be), and its
 * refusal already names the task id - `lib/remediation-contract.ts`
 * `createRefusal` renders it. So an unknown open-task state costs the operator
 * one 409 with a sentence, and buys the guarantee that the console never
 * claims a clearance it did not read.
 */
import { capabilityFor } from "../components/rbac";
import {
  FINDING_OPERATOR_CLOSED,
  FINDING_SETTLED,
  FINDING_STATUSES,
  FINDING_VERIFIED,
} from "./finding-status";
import { isOpenTaskStatus } from "./remediation-contract";

/**
 * The ONE status literal this module needs, and what it is standing on.
 *
 * A dispatch writes this onto its finding, so a finding that READS it has a
 * command on the wire - which is the server's own `DUPLICATE_OPEN_TASK`
 * condition, stated by a field the console actually has. The argument that
 * makes it a fact about the state machine rather than a guess:
 *
 *   - it is written in exactly one place, `promoteLinkedFinding(task,
 *     'in_progress', ['open','triaged','remediation_approved','failed'])` in
 *     the dispatch core, and never promoted FROM itself;
 *   - every terminal path moves the finding back off it - a result to
 *     `verified_fixed`/`failed`, a cancel to `open`, a failed dispatch to
 *     `remediation_approved`, a task timeout to `failed`;
 *   - so "the finding is in_progress" and "a task for it is live" are the same
 *     statement, which is why this is a refusal and not a hint.
 *
 * The writer half of that is pinned behaviourally by the server suite
 * `backend/src/modules/remediation/finding-status-flow.test.ts` ("approve ->
 * remediation_approved; dispatch -> in_progress; verify -> verified_fixed;
 * rollback -> open"), so the claim is not only prose. The read half is pinned
 * here: the test asserts this literal is a member of `FINDING_STATUSES` and
 * NOT a member of `FINDING_SETTLED`, so a server change that made the status
 * settled (or dropped it) turns this file red instead of silently leaving a
 * refusal that can no longer happen.
 *
 * ONE literal, named, with its writer - which is the difference between a
 * documented single source and the four surfaces independently deciding what
 * "in progress" means, which is the state this task found them in.
 *
 * The residual, recorded rather than hidden: if a promote fails and the task
 * reaches a terminal state without moving the finding, the finding can read
 * `in_progress` with no open task, and this rule refuses a create the server
 * would accept. That is the conservative direction on a mutation a human
 * clicked, it is the direction `remediation-dedupe.ts` takes for the same
 * class, and the way out is the one the server itself offers - the finding's
 * state moves when the task resolves. The open-task rule below still consults
 * the real task rows whenever the page holds them, so this literal is a
 * refusal on the FINDING's own testimony, never a substitute for the rows.
 */
const DISPATCH_WRITTEN_FINDING_STATUS = "in_progress";

/**
 * The statuses that mean work is already on the wire for the finding, derived
 * from `FINDING_STATUSES` so it cannot name a status the server does not have.
 */
export const FINDING_LIVE_WORK_STATUS: readonly string[] = FINDING_STATUSES.filter(
  (s) => s === DISPATCH_WRITTEN_FINDING_STATUS && !FINDING_SETTLED.includes(s),
);

/* ------------------------------------------------------------------ *
 * The rule's answer
 * ------------------------------------------------------------------ */

/**
 * Why the answer is what it is. A closed vocabulary for the same reason
 * `CREATE_REFUSAL_CODES` is: a string code that a caller can switch on, and a
 * new refusal that fails the build until this file says what to render.
 */
export type RemediationEligibilityCode =
  | "ELIGIBLE"
  /** The signed-in role may not create a remediation task. */
  | "NO_PERMISSION"
  /** An operator closed this finding for good. */
  | "OPERATOR_CLOSED"
  /** The finding is already proven fixed. */
  | "VERIFIED"
  /** A task is already dispatched for this finding (its own status says so). */
  | "REMEDIATION_IN_FLIGHT"
  /** A live task for this finding is KNOWN to exist in the source. */
  | "TASK_ALREADY_OPEN"
  /** The status is not in the server's vocabulary, so nothing can be claimed. */
  | "STATUS_NOT_IN_VOCABULARY";

/**
 * What the console actually knows about an open task.
 *
 * `"unknown"` is the load-bearing member: it is what an absent or PAGINATED
 * task source produces, and it must never be read as `"no"`.
 */
export type OpenTaskState = "yes" | "no" | "unknown";

export type RemediationEligibility = {
  allowed: boolean;
  code: RemediationEligibilityCode;
  /** The one sentence a disabled control must show. EMPTY when allowed. */
  reason: string;
  /** Whether an open task is known, proven absent, or simply not knowable here. */
  openTask: OpenTaskState;
  /** The open task's id, when one is known. */
  openTaskId: string | null;
};

/* ------------------------------------------------------------------ *
 * Live task state, with its own coverage rule
 * ------------------------------------------------------------------ */

export type RemediationTaskLike = {
  id?: unknown;
  findingId?: unknown;
  status?: unknown;
};

/**
 * A task list plus the SERVER's own count for the same scope.
 *
 * `total` is `GET /remediations`' `total`: the filtered count taken BEFORE
 * paging, over the same `where` as the rows. That is what makes coverage
 * decidable - `total <= tasks.length` means the page holds the whole scope,
 * and anything larger means it holds a page of it.
 */
export type RemediationTaskSource = {
  tasks: readonly RemediationTaskLike[];
  total: number;
};

/**
 * Build a task source from a response, or `null` when the response cannot
 * support the question.
 *
 * `null` (rather than a source with `total: 0`) is deliberate: a caller that
 * only kept `d.tasks` has thrown away the one number that says whether the
 * list is complete, and inventing `0` would report "no open task" for every
 * finding on the page. `GET /remediations` always sends `total`, so a page that
 * keeps it gets a real answer; a page that drops it gets `unknown`, which is
 * the truth.
 */
export function remediationTaskSource(
  body: { tasks?: unknown; total?: unknown } | null | undefined,
): RemediationTaskSource | null {
  if (!body || typeof body !== "object") return null;
  const tasks = Array.isArray((body as any).tasks) ? ((body as any).tasks as RemediationTaskLike[]) : null;
  const total = (body as any).total;
  if (!tasks || typeof total !== "number" || !Number.isFinite(total)) return null;
  return { tasks, total };
}

/**
 * The open task for a finding, or the honest "cannot tell".
 *
 * The coverage check is the point of this function: a source that is a PAGE of
 * its scope cannot answer "there is no open task", only "there is no open task
 * in these rows". A host with 501 remediation tasks returns 500 of them, and a
 * finding whose task is the 501st would read as clear.
 */
export function remediationOpenTaskFor(
  findingId: string | null | undefined,
  source: RemediationTaskSource | null | undefined,
): { state: OpenTaskState; id: string | null } {
  if (!source) return { state: "unknown", id: null };
  const fid = String(findingId ?? "");
  if (!fid) return { state: "unknown", id: null };
  // Coverage first, and it is the SERVER's count against the rows actually
  // held. Anything above it is a page, and a page is not a scope.
  if (source.total > source.tasks.length) return { state: "unknown", id: null };
  const hit = source.tasks.find((t) => String(t?.findingId ?? "") === fid && isOpenTaskStatus(t?.status));
  if (!hit) return { state: "no", id: null };
  const id = typeof hit?.id === "string" && hit.id.trim() ? hit.id : null;
  return { state: "yes", id };
}

/* ------------------------------------------------------------------ *
 * The predicate
 * ------------------------------------------------------------------ */

const ALLOWED: RemediationEligibility = {
  allowed: true,
  code: "ELIGIBLE",
  reason: "",
  openTask: "unknown",
  openTaskId: null,
};

/** Plain English for each terminal finding status, for the reason sentence. */
function humanClosedState(status: string): string {
  switch (status) {
    case "dismissed": return "dismissed";
    case "false_positive": return "marked a false positive";
    case "risk_accepted": return "risk-accepted";
    default: return `in status ${status}`;
  }
}

/**
 * May a remediation task be created for THIS finding, right now, for THIS
 * role?
 *
 * The gates in the order they are worth anything, and every one of them is
 * derived - no status literal and no role list appears here:
 *
 *   1. role, from `PERM_MAP` (`dispatch`). A read-only role is refused, and the
 *      reason names the minimum the TABLE names.
 *   2. the finding's own status, from the server's two terminal classes plus
 *      the one status a dispatch writes. These are the states
 *      `duplicateTaskRefusal` refuses on, so the console predicts the server's
 *      409 instead of earning it.
 *   3. live task state, but ONLY from a source that holds its whole scope.
 *
 * The order matters for the reason: a Viewer pressing a disabled control needs
 * to hear about the ROLE, because that is the thing they could change, and a
 * dismissal is not an explanation of why their click did nothing.
 *
 * ── WHY `does` IS A PARAMETER AND NOT A CALL-SITE SENTENCE ──────────────
 *
 * FE-010 (merged): a role refusal that names only a role is a non-answer, and
 * the fix for that is NOT a longer literal at each of the four surfaces. The
 * sentence is composed once, in `refusalSentence` inside components/rbac.tsx,
 * from `ACTION_LABEL` + `ACTION_DOES` + PERM_MAP. What a surface legitimately
 * knows and the shared table cannot is the CONSEQUENCE **for this row** — which
 * build it would install, on which host, for which CVE. That is a *clause*, not
 * a sentence, and it is passed here as `does` so it lands inside the ONE
 * composition instead of replacing it.
 *
 * So the ROLE half of a refusal is always derived, on every surface, and the
 * row's consequence reaches it through this one parameter. The STATUS halves
 * below are a different kind of refusal entirely — the cause is the FINDING,
 * not the reader — so they stay plain sentences and `does` does not apply to
 * them; see the call-site composition note in `unavailable-action.tsx`.
 *
 * The key is `dispatch`, not `approve`, and it is worth saying why that is not
 * a permission change: `POST /remediations` creates a task AND the dispatch
 * core is what sends it to the agent, so `dispatch` names what the control
 * actually does; `PERM_MAP.dispatch` and `PERM_MAP.approve` hold the IDENTICAL
 * role array (Analyst, Operator, TenantAdmin, SuperAdmin), so not one role's
 * permissions move and `minRoleFor` still answers "Analyst".
 */
export function canCreateRemediationForFinding(
  finding: { id?: unknown; status?: unknown } | null | undefined,
  role: string | null | undefined,
  taskSource?: RemediationTaskSource | null,
  does?: string,
): RemediationEligibility {
  const capability = capabilityFor(role, "dispatch", does);
  if (!capability.allowed) {
    return { allowed: false, code: "NO_PERMISSION", reason: capability.reason, openTask: "unknown", openTaskId: null };
  }

  const status = String(finding?.status ?? "");
  // Fail CLOSED on a status outside the server's vocabulary, exactly as
  // `roleCan` fails closed on an unknown action. The old surfaces asked only
  // "is this status one of the three I know are terminal?", so anything else -
  // including a brand-new server status this build has never heard of, and
  // including a row that arrived with no status at all - fell through to an
  // enabled Remediate. "Not a status I recognise" is not evidence that the
  // finding needs work, and the alternative is a control handed out on a
  // classification nobody made.
  if (!FINDING_STATUSES.includes(status)) {
    return {
      allowed: false,
      code: "STATUS_NOT_IN_VOCABULARY",
      reason: status
        ? `This finding's status "${status}" is not one this console knows, so no remediation is offered for it.`
        : "This finding arrived with no status, so no remediation is offered for it. Reload the queue and try again.",
      openTask: "unknown",
      openTaskId: null,
    };
  }
  if (FINDING_OPERATOR_CLOSED.includes(status)) {
    return {
      allowed: false,
      code: "OPERATOR_CLOSED",
      reason: `This finding was ${humanClosedState(status)} — a terminal operator decision, so no remediation task is queued for it. Triage it back to open first if it still needs work.`,
      openTask: "unknown",
      openTaskId: null,
    };
  }
  if (FINDING_VERIFIED.includes(status)) {
    return {
      allowed: false,
      code: "VERIFIED",
      reason: "This finding is already verified fixed — re-running a remediation on it would patch a host for a fix that is already proven.",
      openTask: "unknown",
      openTaskId: null,
    };
  }
  if (FINDING_LIVE_WORK_STATUS.includes(status)) {
    return {
      allowed: false,
      code: "REMEDIATION_IN_FLIGHT",
      reason: "A remediation for this finding is already on the wire — its status is in_progress. Approve, wait for the result, or cancel that task instead of queueing a second one.",
      openTask: "yes",
      openTaskId: null,
    };
  }

  const open = remediationOpenTaskFor(
    typeof finding?.id === "string" ? finding.id : null,
    taskSource ?? null,
  );
  if (open.state === "yes") {
    return {
      allowed: false,
      code: "TASK_ALREADY_OPEN",
      reason: `A remediation task for this finding is already open${open.id ? ` (${open.id})` : ""} — approve or cancel it instead of queueing a second one, or two patch attempts will run against the host.`,
      openTask: "yes",
      openTaskId: open.id,
    };
  }

  return { ...ALLOWED, openTask: open.state };
}

/**
 * True for a status the server will never queue a task for.
 *
 * Deliberately NOT exported as a "can remediate" predicate of its own: a
 * boolean loses the reason, and every surface needs the sentence. This is here
 * for the one caller that genuinely has a boolean question - the device page's
 * remediation dropdown, which FILTERS a list rather than disabling a control -
 * and it is derived from the same two classes the predicate uses, so the
 * dropdown and the button beside it cannot disagree.
 */
export function isClosedFindingStatus(status: string | null | undefined): boolean {
  return FINDING_OPERATOR_CLOSED.includes(String(status ?? "")) || FINDING_VERIFIED.includes(String(status ?? ""));
}
