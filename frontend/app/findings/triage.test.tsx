import { describe, it, expect } from "vitest";
import { roleCan } from "../../components/rbac";
import {
  MIN_JUSTIFICATION_CHARS,
  isOperatorClosedStatus,
  requiresJustification,
  triageBlocker,
  triageJustificationError,
  triageOpeningStatus,
  triageRoleRefusal,
  triageSubmitDisabled,
} from "../../lib/findings-triage";

// These are the REAL gates: `app/findings/page.tsx` imports
// triageBlocker() for its POST guard and triageSubmitDisabled() for the modal's
// disabled state. The previous revision of this file REDEFINED the helpers
// locally and asserted them against themselves — six green tests, zero
// coverage of the page, and a "RoleGate" case that could not have failed. Every
// assertion below goes through the same export the page calls.

describe("findings triage — written justification (the real gate)", () => {
  it("dismiss and risk-accept demand a written reason; false_positive does not", () => {
    expect(requiresJustification("dismissed")).toBe(true);
    expect(requiresJustification("risk_accepted")).toBe(true);
    expect(requiresJustification("false_positive")).toBe(false);
    expect(requiresJustification("triaged")).toBe(false);
    expect(requiresJustification("open")).toBe(false);
  });

  it("a short dismissal reason is refused with the dismissal message", () => {
    expect(triageJustificationError("dismissed", "")).toBeTruthy();
    expect(triageJustificationError("dismissed", "no")).toBeTruthy();
    expect(triageJustificationError("dismissed", "   a   ")).toBeTruthy();
    expect(triageJustificationError("dismissed", "")).toMatch(/dismiss/i);
  });

  it("a short risk-acceptance justification is refused with the risk message", () => {
    expect(triageJustificationError("risk_accepted", "no")).toMatch(/accept this risk/i);
  });

  it("whitespace does not count toward the minimum", () => {
    expect(triageJustificationError("dismissed", "        ")).toBeTruthy();
    expect(triageJustificationError("dismissed", "a".repeat(MIN_JUSTIFICATION_CHARS))).toBeNull();
    expect(triageJustificationError("risk_accepted", "compensating control in place")).toBeNull();
  });

  it("false_positive needs no reason at all", () => {
    expect(triageJustificationError("false_positive", "")).toBeNull();
    expect(triageSubmitDisabled("false_positive", "")).toBe(false);
  });

  it("the submit button is disabled only while a required reason is too short", () => {
    expect(triageSubmitDisabled("dismissed", "")).toBe(true);
    expect(triageSubmitDisabled("dismissed", "no")).toBe(true);
    expect(triageSubmitDisabled("dismissed", "false positive per vendor")).toBe(false);
    expect(triageSubmitDisabled("triaged", "")).toBe(false);
  });
});

describe("findings triage — RBAC against the real permission map", () => {
  it("changing a status is Analyst+ and the risk-accepting statuses are Operator+", () => {
    expect(triageRoleRefusal("Viewer", "triaged") ?? "").toMatch(/Analyst role/i);
    expect(triageRoleRefusal("Auditor", "triaged") ?? "").toMatch(/Analyst role/i);
    expect(triageRoleRefusal("Analyst", "triaged")).toBeNull();
    // false_positive is an Analyst judgement call, not an Operator one.
    expect(triageRoleRefusal("Analyst", "false_positive")).toBeNull();
    expect(triageRoleRefusal("Analyst", "dismissed") ?? "").toMatch(/Operator role/i);
    expect(triageRoleRefusal("Analyst", "risk_accepted") ?? "").toMatch(/Operator role/i);
    expect(triageRoleRefusal("Operator", "dismissed")).toBeNull();
    expect(triageRoleRefusal("TenantAdmin", "risk_accepted")).toBeNull();
    expect(triageRoleRefusal("SuperAdmin", "dismissed")).toBeNull();
  });

  it("an unauthenticated caller is refused every triage status", () => {
    for (const status of ["triaged", "dismissed", "false_positive", "risk_accepted", "open"]) {
      expect(triageRoleRefusal(null, status)).toBeTruthy();
      expect(triageRoleRefusal(undefined, status)).toBeTruthy();
    }
  });

  it("the permission map agrees with the triage rules it backs", () => {
    // The gates delegate to roleCan(); assert the map itself so a reordering
    // of PERM_MAP cannot quietly widen triage.
    expect(roleCan("Analyst", "triage")).toBe(true);
    expect(roleCan("Viewer", "triage")).toBe(false);
    expect(roleCan("Auditor", "triage")).toBe(false);
    // Dismissal is its OWN action: the backend triage gate demands order >= 3
    // (Operator) for dismissed/risk_accepted, while `approve` is Analyst+
    // (backend write-tier). Gating dismissal on `approve` would promise an
    // Operator-only action to every Analyst and then eat a server refusal.
    expect(roleCan("Analyst", "dismiss_finding")).toBe(false);
    expect(roleCan("Operator", "dismiss_finding")).toBe(true);
    expect(roleCan("Auditor", "dismiss_finding")).toBe(false);
    expect(roleCan("SuperAdmin", "dismiss_finding")).toBe(true);
    // Fail closed on an unknown action, SuperAdmin included.
    expect(roleCan("SuperAdmin", "not_a_real_action")).toBe(false);
  });
});

describe("findings triage — the combined guard the page POSTs behind", () => {
  it("refuses a short reason regardless of how senior the role is", () => {
    expect(triageBlocker("SuperAdmin", "dismissed", "")).toMatch(/5 characters/);
    expect(triageBlocker("Operator", "risk_accepted", "x")).toBeTruthy();
  });

  it("refuses an under-privileged role even with a perfect reason", () => {
    expect(triageBlocker("Viewer", "triaged", "") ?? "").toMatch(/Analyst role/i);
    expect(triageBlocker("Analyst", "risk_accepted", "compensating control") ?? "").toMatch(/Operator role/i);
  });

  it("returns null (POST allowed) only when BOTH gates pass", () => {
    expect(triageBlocker("Operator", "dismissed", "false positive per vendor")).toBeNull();
    expect(triageBlocker("Analyst", "false_positive", "")).toBeNull();
    expect(triageBlocker("Auditor", "open", "")).toMatch(/Analyst role/i);
  });

  it("the justification gate is checked before the role gate", () => {
    // A Viewer dismissing with a short reason is told about the reason first —
    // the page shows one message, and it must be the actionable one.
    expect(triageBlocker("Viewer", "dismissed", "")).toMatch(/5 characters/);
  });
});

describe("findings triage — operator-closed statuses", () => {
  it("exactly the three risk/dismissal statuses prompt the sibling sweep", () => {
    expect(isOperatorClosedStatus("dismissed")).toBe(true);
    expect(isOperatorClosedStatus("false_positive")).toBe(true);
    expect(isOperatorClosedStatus("risk_accepted")).toBe(true);
    expect(isOperatorClosedStatus("triaged")).toBe(false);
    expect(isOperatorClosedStatus("open")).toBe(false);
    expect(isOperatorClosedStatus("verified")).toBe(false);
  });
});

describe("findings triage — the dialog's opening status", () => {
  // The Triage icon on an open finding used to open the modal with
  // `dismissed` preselected: opening Triage on a live vulnerability pointed
  // the form at a closure. (Confirm still needed a written reason, so Enter
  // alone did not submit — the risk was the preselected intent, with
  // false_positive/risk_accepted one keypress away.)
  it("never opens on an operator-closed status", () => {
    for (const status of ["open", "triaged", "in_progress", "remediation_approved", "failed", "verified", "verified_fixed", "false_positive", "risk_accepted", "dismissed"]) {
      expect(isOperatorClosedStatus(triageOpeningStatus(status))).toBe(false);
    }
  });

  it("turns an operator-closed status into an open or triaged one, never a closure", () => {
    expect(triageOpeningStatus("false_positive")).toBe("triaged");
    expect(triageOpeningStatus("risk_accepted")).toBe("triaged");
    expect(triageOpeningStatus("dismissed")).toBe("open");
  });

  it("opens an open finding on triaged, not dismissed", () => {
    expect(triageOpeningStatus("open")).toBe("triaged");
    expect(triageOpeningStatus("in_progress")).toBe("triaged");
  });

  it("is the reopen path for a dismissed finding", () => {
    expect(triageOpeningStatus("dismissed")).toBe("open");
  });

  it("offers reopen for a settled finding rather than demoting it silently", () => {
    expect(triageOpeningStatus("verified")).toBe("open");
    expect(triageOpeningStatus("verified_fixed")).toBe("open");
  });

  it("treats an unknown or missing status as an ordinary triage", () => {
    expect(triageOpeningStatus(undefined)).toBe("triaged");
    expect(triageOpeningStatus("something-new")).toBe("triaged");
  });
});
