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
