import { describe, it, expect } from "vitest";

describe("approval governance - KEV two approvals", () => {
  it("kev requires two approvals when policy enables", async () => {
    const { requiresTwoApprovals } = await import("./approval.js");
    expect(requiresTwoApprovals({ vulnerability:{kev:true}, riskScore:92 }, { kevRequiresTwoApprovals:true, riskThreshold: 90 })).toBe(true);
  });

  it("kev does NOT require two when risk below threshold", async () => {
    const { requiresTwoApprovals } = await import("./approval.js");
    expect(requiresTwoApprovals({ vulnerability:{kev:true}, riskScore:40 }, { kevRequiresTwoApprovals:true, riskThreshold: 90 })).toBe(false);
  });

  it("non-kev never requires two", async () => {
    const { requiresTwoApprovals } = await import("./approval.js");
    expect(requiresTwoApprovals({ vulnerability:{kev:false}, riskScore:95 }, { kevRequiresTwoApprovals:true, riskThreshold: 90 })).toBe(false);
  });

  it("policy disabled => no two approvals", async () => {
    const { requiresTwoApprovals } = await import("./approval.js");
    expect(requiresTwoApprovals({ vulnerability:{kev:true}, riskScore:99 }, { kevRequiresTwoApprovals:false, riskThreshold: 90 })).toBe(false);
  });

  it("approval flow: 1st keeps pending_approval, 2nd schedules", async () => {
    const { evaluateApproval } = await import("./approval.js");
    // shallow helper to test status transition
    let approvals: string[] = [];
    let status = "pending_approval";
    // first approval
    let r1 = evaluateApproval({ approvals: [], status, finding: { vulnerability:{kev:true}, riskScore:92 }, policyConfig: { kevRequiresTwoApprovals:true, riskThreshold:90 }, approverId:"alice" });
    expect(r1.newStatus).toBe("pending_approval");
    expect(r1.approvals).toContain("alice");
    // second approval
    let r2 = evaluateApproval({ approvals: r1.approvals, status: r1.newStatus, finding: { vulnerability:{kev:true}, riskScore:92 }, policyConfig: { kevRequiresTwoApprovals:true, riskThreshold:90 }, approverId:"bob" });
    expect(r2.newStatus).toBe("scheduled");
    expect(r2.approvals.length).toBe(2);
  });
});

describe("approval governance - critical-asset two approvals", () => {
  it("(1) criticality-4 non-KEV requires two approvals (secure default)", async () => {
    const { requiresTwoApprovals, twoApprovalReason, evaluateApproval } = await import("./approval.js");
    const finding = { vulnerability: { kev: false }, riskScore: 10, assetCriticality: 4 };
    expect(requiresTwoApprovals(finding, {})).toBe(true);
    expect(twoApprovalReason(finding, {})).toBe("critical-asset");
    // device-carried criticality also triggers
    expect(requiresTwoApprovals({ vulnerability: { kev: false }, riskScore: 10, device: { criticality: 4 } }, {})).toBe(true);
    // approval flow: 1st keeps pending_approval, 2nd schedules
    const r1 = evaluateApproval({ approvals: [], status: "pending_approval", finding, policyConfig: {}, approverId: "alice" });
    expect(r1.needsTwo).toBe(true);
    expect(r1.reason).toBe("critical-asset");
    expect(r1.newStatus).toBe("pending_approval");
    expect(r1.approvals).toContain("alice");
    const r2 = evaluateApproval({ approvals: r1.approvals, status: r1.newStatus, finding, policyConfig: {}, approverId: "bob" });
    expect(r2.newStatus).toBe("scheduled");
    expect(r2.approvals.length).toBe(2);
  });

  it("(2) criticality<=3 non-KEV still single approval", async () => {
    const { requiresTwoApprovals, twoApprovalReason, evaluateApproval } = await import("./approval.js");
    for (const c of [1, 2, 3]) {
      expect(requiresTwoApprovals({ vulnerability: { kev: false }, riskScore: 95, assetCriticality: c }, {})).toBe(false);
      expect(twoApprovalReason({ vulnerability: { kev: false }, riskScore: 95, assetCriticality: c }, {})).toBeNull();
    }
    // no criticality at all -> single
    expect(requiresTwoApprovals({ vulnerability: { kev: false }, riskScore: 95 }, {})).toBe(false);
    const r = evaluateApproval({ approvals: [], status: "pending_approval", finding: { vulnerability: { kev: false }, riskScore: 95, assetCriticality: 3 }, policyConfig: {}, approverId: "alice" });
    expect(r.needsTwo).toBe(false);
    expect(r.reason).toBeNull();
    expect(r.newStatus).toBe("scheduled");
  });

  it("(3) policy flag can opt out of the critical-asset gate", async () => {
    const { requiresTwoApprovals, twoApprovalReason, evaluateApproval } = await import("./approval.js");
    const finding = { vulnerability: { kev: false }, riskScore: 10, assetCriticality: 4 };
    expect(requiresTwoApprovals(finding, { criticalAssetsRequireTwoApprovals: false })).toBe(false);
    expect(twoApprovalReason(finding, { criticalAssetsRequireTwoApprovals: false })).toBeNull();
    // explicit true keeps the gate
    expect(requiresTwoApprovals(finding, { criticalAssetsRequireTwoApprovals: true })).toBe(true);
    const r = evaluateApproval({ approvals: [], status: "pending_approval", finding, policyConfig: { criticalAssetsRequireTwoApprovals: false }, approverId: "alice" });
    expect(r.needsTwo).toBe(false);
    expect(r.newStatus).toBe("scheduled");
    // opt-out does NOT disable the KEV rule
    const kevFinding = { vulnerability: { kev: true }, riskScore: 99, assetCriticality: 4 };
    expect(requiresTwoApprovals(kevFinding, { kevRequiresTwoApprovals: true, riskThreshold: 90, criticalAssetsRequireTwoApprovals: false })).toBe(true);
    expect(twoApprovalReason(kevFinding, { kevRequiresTwoApprovals: true, riskThreshold: 90, criticalAssetsRequireTwoApprovals: false })).toBe("kev");
  });

  it("(4) KEV rule unchanged", async () => {
    const { requiresTwoApprovals, twoApprovalReason } = await import("./approval.js");
    // KEV + high risk still triggers with kev reason
    expect(requiresTwoApprovals({ vulnerability: { kev: true }, riskScore: 92 }, { kevRequiresTwoApprovals: true, riskThreshold: 90 })).toBe(true);
    expect(twoApprovalReason({ vulnerability: { kev: true }, riskScore: 92 }, { kevRequiresTwoApprovals: true, riskThreshold: 90 })).toBe("kev");
    // KEV + low risk still single (non-critical asset)
    expect(requiresTwoApprovals({ vulnerability: { kev: true }, riskScore: 40 }, { kevRequiresTwoApprovals: true, riskThreshold: 90 })).toBe(false);
    // KEV policy disabled still single (non-critical asset)
    expect(requiresTwoApprovals({ vulnerability: { kev: true }, riskScore: 99 }, { kevRequiresTwoApprovals: false, riskThreshold: 90 })).toBe(false);
    // non-KEV high risk still single (non-critical asset)
    expect(requiresTwoApprovals({ vulnerability: { kev: false }, riskScore: 95 }, { kevRequiresTwoApprovals: true, riskThreshold: 90 })).toBe(false);
  });

  it("(5) duplicate approver still idempotent on the critical-asset path", async () => {
    const { evaluateApproval } = await import("./approval.js");
    const finding = { vulnerability: { kev: false }, riskScore: 10, assetCriticality: 4 };
    const r1 = evaluateApproval({ approvals: ["alice"], status: "pending_approval", finding, policyConfig: {}, approverId: "alice" });
    expect(r1.approvals).toEqual(["alice"]);
    expect(r1.newStatus).toBe("pending_approval");
    expect(r1.needsTwo).toBe(true);
    expect(r1.reason).toBe("critical-asset");
    // KEV path duplicate also stays idempotent
    const kevFinding = { vulnerability: { kev: true }, riskScore: 92 };
    const kevPolicy = { kevRequiresTwoApprovals: true, riskThreshold: 90 };
    const rk = evaluateApproval({ approvals: ["alice"], status: "pending_approval", finding: kevFinding, policyConfig: kevPolicy, approverId: "alice" });
    expect(rk.approvals).toEqual(["alice"]);
    expect(rk.newStatus).toBe("pending_approval");
  });
});
