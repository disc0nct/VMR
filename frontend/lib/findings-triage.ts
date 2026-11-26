import { roleCan } from "../components/rbac";
import { FINDING_OPERATOR_CLOSED, MITIGATION_CONTROL_TYPES } from "./finding-status";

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
 * F-05: the statuses that are an OPERATOR risk decision (Operator+), as opposed
 * to an analyst triage. `mitigated` joins risk acceptance and dismissal: the
 * control assertion is what suppresses urgency, so it cannot be an Analyst
 * convenience.
 */
export const OPERATOR_DECISION_STATUSES = ["dismissed", "risk_accepted", "mitigated"] as const;

export interface MitigationDraft {
  controlType?: string;
  reference?: string;
  notes?: string;
  /** YYYY-MM-DD or ISO; empty means the control has no review date. */
  expiresAt?: string;
}

/** True when the status is an Operator+ decision. */
export function requiresOperator(status: string): boolean {
  return (OPERATOR_DECISION_STATUSES as readonly string[]).includes(String(status));
}

/**
 * F-05: the mitigation evidence gate, mirroring the backend validator. Null
 * means the evidence is complete; a string is the reason Confirm stays
 * disabled.
 */
export function triageMitigationError(status: string, mitigation: MitigationDraft | null | undefined): string | null {
  if (String(status) !== "mitigated") return null;
  const m = mitigation ?? {};
  const controlType = String(m.controlType ?? "").trim();
  if (!(MITIGATION_CONTROL_TYPES as readonly string[]).includes(controlType)) {
    return "Choose the type of compensating control (WAF, disabled service, network rule, config or other).";
  }
  const reference = String(m.reference ?? "").trim();
  if (reference.length < 3) {
    return "Give the control reference (a rule id, change ticket or policy name) — at least 3 characters.";
  }
  return null;
}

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

/**
 * Which status the Triage dialog opens on for a finding currently in
 * `status`.
 *
 * It used to open on `dismissed` for every finding that was not already
 * dismissed, so the dialog's preselected outcome was a CLOSURE. `dismissed`
 * still needs a written reason (Confirm is disabled below the minimum), which
 * is why this is not an Enter-key hole — but it is a trap: the operator opens
 * "Triage" on a live vulnerability and the form is already pointing at
 * dismissing it, with `false_positive` and `risk_accepted` one keypress away.
 * Triage now opens on a status that records a decision without closing:
 *
 *   - `dismissed`  → `open`      (this button is the reopen path)
 *   - verified*    → `open`      (reopening is the only useful step here)
 *   - anything else → `triaged`  (the ordinary analyst outcome)
 *
 * It deliberately never opens on an operator-closed status
 * (`false_positive` / `risk_accepted` / `dismissed`), because those need a
 * deliberate choice plus, for two of them, a written justification.
 */
export function triageOpeningStatus(status: string | null | undefined): string {
  const current = String(status ?? "");
  if (current === "dismissed") return "open";
  if (current === "verified" || current === "verified_fixed") return "open";
  if (isOperatorClosedStatus(current)) return "triaged";
  return "triaged";
}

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
export function triageSubmitDisabled(status: string, reason: string, mitigation?: MitigationDraft | null): boolean {
  if (requiresJustification(status) && String(reason ?? "").trim().length < MIN_JUSTIFICATION_CHARS) return true;
  return triageMitigationError(status, mitigation) !== null;
}

/**
 * The RBAC refusal for a triage action, or null when the role may do it.
 * Order matches the page: the risk/control statuses are Operator+, everything
 * else is Analyst+ (mirrors the backend triage RoleGate).
 */
export function triageRoleRefusal(role: string | null | undefined, status: string): string | null {
  if (requiresOperator(status) && !roleCan(role, "dismiss_finding")) {
    return String(status) === "mitigated"
      ? "Marking a finding mitigated requires the Operator role or higher."
      : "Dismissing findings requires the Operator role or higher.";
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
export function triageBlocker(role: string | null | undefined, status: string, reason: string, mitigation?: MitigationDraft | null): string | null {
  return triageJustificationError(status, reason)
    ?? triageMitigationError(status, mitigation)
    ?? triageRoleRefusal(role, status);
}

/** True when a triage action closes the finding for good (sibling prompt). */
export function isOperatorClosedStatus(status: string): boolean {
  return (OPERATOR_CLOSED_STATUSES as readonly string[]).includes(String(status));
}
