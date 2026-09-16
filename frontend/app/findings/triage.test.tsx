import { describe, it, expect } from "vitest";

// These helpers mirror the logic in frontend/app/findings/page.tsx and backend triage RoleGate
function validateDismissedReason(status: string, reason: string): boolean {
  if (status === "dismissed" || status === "risk_accepted") return reason.trim().length >= 5;
  return true; // false_positive carries an OPTIONAL reason (Analyst convenience)
}

const ROLE_ORDER: Record<string, number> = { Viewer: 0, Auditor: 1, Analyst: 2, Operator: 3, TenantAdmin: 4, SuperAdmin: 5 };
function canTriage(role: string): boolean {
  return (ROLE_ORDER[role] ?? -1) >= 2; // Analyst+
}
function canDismiss(role: string): boolean {
  return (ROLE_ORDER[role] ?? -1) >= 3; // Operator+
}
// Operator-terminal writes: false_positive is an ANALYST judgement call;
// risk_accepted and dismissed demand Operator+ (acceptance of residual risk).
function canMarkFalsePositive(role: string): boolean {
  return canTriage(role);
}
function canAcceptRisk(role: string): boolean {
  return canDismiss(role);
}
const OPERATOR_CLOSED = ["dismissed", "false_positive", "risk_accepted"];

describe("findings triage — frontend validation (F02/F03)", () => {
  it("dismiss requires dismissedReason min 5 chars", () => {
    expect(validateDismissedReason("dismissed", "")).toBe(false);
    expect(validateDismissedReason("dismissed", "no")).toBe(false);
    expect(validateDismissedReason("dismissed", "false positive per vendor")).toBe(true);
    expect(validateDismissedReason("triaged", "")).toBe(true);
    // risk_accepted demands the same written justification; false_positive does not
    expect(validateDismissedReason("risk_accepted", "")).toBe(false);
    expect(validateDismissedReason("risk_accepted", "compensating control in place")).toBe(true);
    expect(validateDismissedReason("false_positive", "")).toBe(true);
  });

  it("RoleGate: Analyst can triage but only Operator can dismiss", () => {
    expect(canTriage("Analyst")).toBe(true);
    expect(canTriage("Viewer")).toBe(false);
    expect(canTriage("Auditor")).toBe(false);
    expect(canDismiss("Analyst")).toBe(false);
    expect(canDismiss("Operator")).toBe(true);
    expect(canDismiss("TenantAdmin")).toBe(true);
    expect(canDismiss("SuperAdmin")).toBe(true);
  });

  it("false_positive is Analyst+; risk_accepted is Operator+ (mirrors backend triage gate)", () => {
    expect(canMarkFalsePositive("Analyst")).toBe(true);
    expect(canMarkFalsePositive("Viewer")).toBe(false);
    expect(canAcceptRisk("Analyst")).toBe(false);
    expect(canAcceptRisk("Operator")).toBe(true);
  });

  it("KEV-first sort: is_kev DESC, risk DESC, sla_due ASC", () => {
    const a = { vulnerability: { kev: true }, riskScore: 80, slaDue: new Date(Date.now() + 86400000).toISOString() };
    const b = { vulnerability: { kev: false }, riskScore: 99, slaDue: new Date().toISOString() };
    const c = { vulnerability: { kev: true }, riskScore: 90, slaDue: new Date(Date.now() + 3600000).toISOString() };
    const list = [b, a, c];
    list.sort((x: any, y: any) => (Number(y.vulnerability.kev) - Number(x.vulnerability.kev)) || (y.riskScore - x.riskScore) || (new Date(x.slaDue).getTime() - new Date(y.slaDue).getTime()));
    // KEV first, then higher risk within KEV, then earlier slaDue if risk tie
    expect(list[0].vulnerability.kev).toBe(true);
    expect(list[0].riskScore).toBe(90);
    expect(list[1].riskScore).toBe(80);
    expect(list[2].vulnerability.kev).toBe(false);
  });

  it("SLA overdue detection is slaDue < now", () => {
    const overdue = { slaDue: new Date(Date.now() - 1000).toISOString() };
    const ok = { slaDue: new Date(Date.now() + 10000).toISOString() };
    expect(new Date(overdue.slaDue).getTime() < Date.now()).toBe(true);
    expect(new Date(ok.slaDue).getTime() < Date.now()).toBe(false);
  });

  it("exclusion filter: cves includes cveId when enabled unless includeDismissed", () => {
    const excluded = new Set(["CVE-2024-3094"]);
    const f1 = { vulnerability: { cveId: "CVE-2024-3094" }, status: "open" };
    const f2 = { vulnerability: { cveId: "CVE-2024-38193" }, status: "open" };
    const f3 = { vulnerability: { cveId: "CVE-2024-3094" }, status: "dismissed" };
    function filter(list: any[], includeDismissed: boolean) {
      let out = [...list];
      if (!includeDismissed) {
        out = out.filter(f => !excluded.has(f.vulnerability.cveId) && !OPERATOR_CLOSED.includes(f.status as string));
      }
      return out;
    }
    expect(filter([f1, f2], false).length).toBe(1);
    expect(filter([f1, f2], false)[0].vulnerability.cveId).toBe("CVE-2024-38193");
    expect(filter([f1], true).length).toBe(1);
    expect(filter([f3], false).length).toBe(0);
    expect(filter([f3], true).length).toBe(1);
    // false_positive / risk_accepted behave exactly like dismissed by default
    const ffp = { vulnerability: { cveId: "CVE-2024-9999" }, status: "false_positive" };
    const fra = { vulnerability: { cveId: "CVE-2024-9998" }, status: "risk_accepted" };
    expect(filter([ffp, fra], false).length).toBe(0);
    expect(filter([ffp, fra], true).length).toBe(2);
  });
});
