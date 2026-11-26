import { describe, it, expect } from "vitest";
import { triageBlocker, triageMitigationError, triageSubmitDisabled } from "./findings-triage";

/**
 * F-05: a mitigated status is an EVIDENCED operator decision. The console gate
 * must require both the control evidence and the Operator role, and it must
 * not leak the requirement onto every other status.
 */
describe("mitigated triage gate", () => {
  const valid = { controlType: "waf", reference: "WAF-rule-42" };

  it("requires a control type and a reference", () => {
    expect(triageMitigationError("mitigated", null)).toContain("compensating control");
    expect(triageMitigationError("mitigated", { controlType: "", reference: "x" })).toBeTruthy();
    expect(triageMitigationError("mitigated", { controlType: "waf", reference: "ab" })).toBeTruthy();
    expect(triageMitigationError("mitigated", valid)).toBeNull();
  });

  it("is Operator+ only, and never empties the gate for another status", () => {
    // Positive control: the same evidence is fine for an Operator.
    expect(triageBlocker("Operator", "mitigated", "", valid)).toBeNull();
    expect(triageBlocker("Analyst", "mitigated", "", valid)).toContain("Operator");
    expect(triageBlocker("Analyst", "triaged", "")).toBeNull();
    expect(triageMitigationError("triaged", null)).toBeNull();
  });

  it("disables Confirm until the evidence is complete", () => {
    expect(triageSubmitDisabled("mitigated", "", { controlType: "waf", reference: "" })).toBe(true);
    expect(triageSubmitDisabled("mitigated", "", valid)).toBe(false);
    // A dismissal still uses the written justification, not the control fields.
    expect(triageSubmitDisabled("dismissed", "", valid)).toBe(true);
  });
});
