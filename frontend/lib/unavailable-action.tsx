/**
 * ONE implementation of "an action the operator cannot take right now".
 *
 * FE-C010 / FE-010. HeroUI v3's `Tooltip.Trigger` is not a wrapper you can
 * point at an existing control: it renders its OWN `div` carrying
 * `role="button"` and a `tabIndex` from `useFocusable`
 * (@heroui/react/dist/components/tooltip/tooltip.js). So the composition this
 * codebase used everywhere -
 *
 *   <Tooltip><Tooltip.Trigger><span tabIndex={0}><Button disabled …/></span></Tooltip.Trigger>…
 *
 * - puts THREE focusable/interactive nodes in the tab order for ONE action:
 * the trigger div (role=button, no handler, so Enter does nothing), the
 * hand-added `span tabIndex={0}`, and - when the button is enabled - the real
 * button. The screen reader announces a button that does nothing, twice, and
 * an operator tabbing a 60-row fleet table double-stops on every row.
 *
 * Two rules follow, and this module is where they are written once:
 *
 *   1. An ENABLED action puts its real control STRAIGHT under `<Tooltip>`.
 *      HeroUI's documented contract for an interactive trigger: `Tooltip` is
 *      RAC's `TooltipTrigger`, which publishes the trigger props through
 *      `FocusableProvider`, and the RAC button/link consumes them through
 *      `useFocusable`. One control, one focus stop, and the explanation still
 *      opens on focus. No trigger div at all.
 *
 *   2. A DISABLED action gets a real disabled control - honest semantics, it
 *      really is disabled and the explanation is not faked onto it - plus
 *      exactly ONE separately named focusable control that says why. That is
 *      the trigger div, used for what it is actually for: a non-interactive
 *      "tell me more" target. It is a SIBLING of the control, never an
 *      ancestor, so the nesting is gone while the explanation stays reachable
 *      by keyboard (fix #17's invariant, which is why
 *      components/disabled-focus.test.ts exists).
 *
 * A plain render HELPER, not a component, and that is load-bearing: the app's
 * React-hooks host (lib/hook-host.ts) invokes the page under test and ONE
 * declared seam component, so a component boundary here would hide the button
 * and the trigger from every structural assertion. Same idiom as the `sevChip`
 * / `remChip` helpers already in app/posture/page.tsx.
 *
 * ── Why `reason` accepts a Capability, not only a string ────────────────
 *
 * FE-010. Ten controls across the console refused with the two words
 * "Requires Operator role". A role is a fact about the READER, not a reason:
 * a screen-reader user focusing a Verify button, a Roll back button and a
 * Dispatch button heard three identical sentences and learned nothing about
 * what any of them would have done. The fix is not a longer string at each of
 * the ten call sites — a string restated ten times is a string that drifts,
 * which is why components/rbac.tsx exists at all. `capabilityFor` now composes
 * ONE refusal sentence that names the action, its consequence, the minimum
 * role and the reader, and this helper takes that `Capability` directly.
 *
 * So the two kinds of refusal are now distinguishable BY TYPE:
 *   - a `Capability` — the reader's role is the cause, and the sentence is
 *     derived from PERM_MAP so it cannot name the wrong role;
 *   - a `string` — the SUBJECT is the cause ("no patch exists for this build"),
 *     and the sentence must still name the action.
 *
 * `app/unavailable-action-reasons.test.tsx` asserts both: no reason anywhere in
 * the console is empty, and none is a role-shaped sentence
 * (`isRoleOnlyRefusal`).
 */
import type React from "react";
import { Tooltip } from "@heroui/react";
import { Button } from "../components/ui";
import { CircleHelp } from "lucide-react";
import type { Capability } from "../components/rbac";

export type UnavailableActionProps = {
  /** What the control does, in the operator's words. */
  label: string;
  /**
   * What it applies to - a hostname, a CVE. A fleet table is 60 rows of the
   * same icon, and a bare "Remediate, button" cannot be told from any other
   * row's, so the subject goes into BOTH names: the control's and the
   * explanation's.
   */
  subject?: string;
  /**
   * Why it cannot be taken. A `Capability` when the reader's role is the
   * cause (the sentence is then derived, never hand-written); a string when
   * the subject is. Either way it must be a real sentence naming the action,
   * never a status code and never a role on its own.
   */
  reason: string | Capability;
  icon?: React.ReactNode;
  variant?: "primary" | "secondary" | "danger" | "ghost";
  /** Dense table rows stay icon-only: the name lives on the aria-label. */
  iconOnly?: boolean;
};

/** "Remediate" + "HOST-1" -> "Remediate HOST-1". */
function named(label: string, subject?: string): string {
  return subject ? `${label} ${subject}` : label;
}

/**
 * The sentence a control shows, given the control's OWN accessible name.
 *
 * This is the composition that closes FE-010 for good. The head of a refusal is
 * the name of the button it belongs to — which is already correct, already
 * per-row, and already carries the subject — so a refusal can no longer be a
 * sentence about a role that does not say which button it was filed under. The
 * consequence and the role clause come from the `Capability`, so neither the
 * role nor the wording can drift.
 *
 * A `string` reason is taken verbatim: that is the non-permission case, where
 * the cause is the SUBJECT, and the author has already written the action in.
 */
export function reasonText(name: string, reason: string | Capability): string {
  if (typeof reason === "string") return reason;
  // `allowed` is asserted by the caller before it gets here (this helper only
  // ever renders a DISABLED control), but a permitted capability must not be
  // able to smuggle a role clause in either way — so the clause is conditional
  // on `allowed`, not on the caller having checked.
  return reason.allowed
    ? `${name}: ${reason.does}.`
    : `${name}: ${reason.does}. Requires the ${reason.needs} role — you are signed in as ${reason.role}.`;
}

/**
 * The one focusable, named "why not" affordance, shared with pages whose
 * control is not a Button (a Settings `Switch`, which is out of the tab order
 * when disabled and so needs the explanation to stand on its own).
 */
function reasonTrigger(label: string, reason: string) {
  return (
    <Tooltip>
      <Tooltip.Trigger
        aria-label={`Why ${label} is unavailable`}
        className="inline-flex items-center"
      >
        <CircleHelp size={14} aria-hidden="true" />
      </Tooltip.Trigger>
      <Tooltip.Content>{reason}</Tooltip.Content>
    </Tooltip>
  );
}

export function unavailableAction({
  label,
  subject,
  reason,
  icon,
  variant = "secondary",
  iconOnly = false,
}: UnavailableActionProps) {
  const name = named(label, subject);
  const why = reasonText(name, reason);
  return (
    <span className="inline-flex items-center gap-1.5">
      <Button
        variant={variant}
        disabled
        title={why}
        aria-label={iconOnly ? name : undefined}
      >
        {icon}
        {iconOnly ? null : label}
      </Button>
      {reasonTrigger(name, why)}
    </span>
  );
}

/**
 * The same "why not" affordance for a control that is NOT a button, so a
 * Settings switch can keep ONE named focusable explanation instead of a
 * hand-written `Tooltip` block.
 */
export function unavailableReason(label: string, reason: string) {
  return reasonTrigger(label, reason);
}
