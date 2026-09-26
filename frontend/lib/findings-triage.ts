import { roleCan } from "../components/rbac";
import { FINDING_OPERATOR_CLOSED } from "./finding-status";

/**
 * The findings triage gates, in one place.
 *
 * These used to live inline in `app/findings/page.tsx`'s `handleTriage` and in
 * the modal's `isDisabled`, and the spec that "covered" them
 * (`app/findings/triage.test.tsx`) REDEFINED the helpers locally and asserted
 * them against themselves — a tautology that stayed green while the real
 * gates had no coverage at all. Extracting them is what makes a behavioural
 * test possible; the page now calls the same functions the tests do.
 *
 * The two gates, in the order the page applies them:
 *   1. a WRITTEN JUSTIFICATION is required for the two statuses that accept
 *      risk or dismiss work outright (`dismissed`, `risk_accepted`);
 *      `false_positive` is an Analyst convenience judgement and stays optional;
 *   2. RBAC — changing a finding's status is Analyst+, and the two
 *      risk-accepting statuses are Operator+ (`roleCan(role, "approve")`).
 */

/** Statuses that cannot be applied without a written reason. */
export const WRITTEN_JUSTIFICATION_STATUSES = ["dismissed", "risk_accepted"] as const;

/**
 * The statuses an operator can close a finding with.
 *
 * DERIVED, not restated: this used to be a hand-written
 * `["dismissed", "false_positive", "risk_accepted"]` here, which was a fifth
 * copy of `FINDING_OPERATOR_CLOSED` - and the copy was already at risk,
 * because `GET /findings` hides exactly these three unless the request says
 * `includeDismissed`, so a fourth status added on the server would have made
 * this gate quietly disagree with the server about what is closed. One
 * definition, imported, is the only way that cannot happen.
 */
export const OPERATOR_CLOSED_STATUSES: readonly string[] = FINDING_OPERATOR_CLOSED;

/** Min characters for a dismissal / risk-acceptance justification. */
export const MIN_JUSTIFICATION_CHARS = 5;

/** True when the status demands a written justification. */
export function requiresJustification(status: string): boolean {
  return (WRITTEN_JUSTIFICATION_STATUSES as readonly string[]).includes(String(status));
}

/** The message to show when the justification is too short; null when fine. */
export function triageJustificationError(status: string, reason: string): string | null {
  if (!requiresJustification(status)) return null;
  if (String(reason ?? "").trim().length >= MIN_JUSTIFICATION_CHARS) return null;
  return status === "dismissed"
    ? "Please give a reason of at least 5 characters to dismiss this finding."
    : "Please give a justification of at least 5 characters to accept this risk.";
}

/** True when the triage submit button must stay disabled. */
export function triageSubmitDisabled(status: string, reason: string): boolean {
  return requiresJustification(status) && String(reason ?? "").trim().length < MIN_JUSTIFICATION_CHARS;
}

/**
 * The RBAC refusal for a triage action, or null when the role may do it.
 * Order matches the page: the risk-accepting statuses are Operator+, everything
 * else is Analyst+ (mirrors the backend triage RoleGate).
 */
export function triageRoleRefusal(role: string | null | undefined, status: string): string | null {
  if (requiresJustification(status) && !roleCan(role, "dismiss_finding")) {
    return "Dismissing findings requires the Operator role or higher.";
  }
  if (!roleCan(role, "triage")) {
    return "Changing a finding's status requires the Analyst role or higher.";
  }
  return null;
}

/**
 * The ONE guard: null means the POST is allowed. The page calls this before
 * sending so a doomed request is never made and the operator gets the reason.
 */
export function triageBlocker(role: string | null | undefined, status: string, reason: string): string | null {
  return triageJustificationError(status, reason) ?? triageRoleRefusal(role, status);
}

/** True when a triage action closes the finding for good (sibling prompt). */
export function isOperatorClosedStatus(status: string): boolean {
  return (OPERATOR_CLOSED_STATUSES as readonly string[]).includes(String(status));
}
