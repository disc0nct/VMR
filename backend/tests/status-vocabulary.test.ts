/**
 * Task 5 (backend-owned parts) — canonical vocabulary lock.
 * TDD RED first.
 *
 * Finding statuses come ONLY from backend/src/lib/statuses.ts, package
 * identity ONLY from deriveFindingPackage(), and policy reads ONLY through
 * lib/policy.ts scoped helpers. These assertions fail while route modules
 * restate literal arrays or hand-rolled derivations.
 */
import { describe, it, expect } from "vitest";
import fs from "node:fs";
import path from "node:path";

function readSrc(rel: string): string {
  return fs.readFileSync(path.resolve(__dirname, "../src", rel), "utf8");
}

describe("canonical status vocabulary (Task 5, backend)", () => {
  it("statuses.ts exports the canonical lists", async () => {
    const mod: any = await import("../src/lib/statuses.js");
    expect([...mod.FINDING_OPERATOR_CLOSED].sort()).toEqual(["dismissed", "false_positive", "risk_accepted"]);
    expect(mod.FINDING_VERIFIED).toEqual(["verified_fixed", "verified"]);
    expect(mod.FINDING_STATUSES).toContain("remediation_approved");
  });

  it("vuln triage uses the canonical status list, not a restated literal", async () => {
    const src = readSrc("modules/vuln/routes.ts");
    expect(src).toMatch(/FINDING_STATUSES/);
    expect(src).not.toMatch(/\['open', 'triaged', 'dismissed', 'verified', 'verified_fixed'/);
  });

  it("remediation routes use FINDING_OPERATOR_CLOSED, never a restated operator-closed array", async () => {
    const src = readSrc("modules/remediation/routes.ts");
    expect(src).toMatch(/FINDING_OPERATOR_CLOSED/);
    expect(src).not.toMatch(/\['dismissed', 'false_positive', 'risk_accepted'\]/);
  });

  it("report routes use FINDING_VERIFIED, never a restated verified-pair literal", async () => {
    const src = readSrc("modules/report/routes.ts");
    expect(src).toMatch(/FINDING_VERIFIED/);
    expect(src).not.toMatch(/\['verified_fixed', ?'verified'\]/);
    expect(src).not.toMatch(/\['verified', ?'verified_fixed'\]/);
  });

  it("remediation routes read policies only through lib/policy.ts scoped helpers", async () => {
    const src = readSrc("modules/remediation/routes.ts");
    expect(src).not.toMatch(/prisma\.policy\.findMany/);
    expect(src).toMatch(/policiesScoped|policiesForTenant/);
  });

  it("finding suggestions use deriveFindingPackage(), not a hand-rolled ||-chain", async () => {
    const src = readSrc("modules/remediation/routes.ts");
    expect(src).toMatch(/deriveFindingPackage\(/);
    expect(src).not.toMatch(/ev\?\.software\?\.name \|\| ev\?\.priorEvidence\?\.pkg/);
  });

  it("auto-verify.ts uses FINDING_OPERATOR_CLOSED, never a restated triple", async () => {
    const src = readSrc("lib/auto-verify.ts");
    expect(src).toMatch(/FINDING_OPERATOR_CLOSED/);
    expect(src).not.toMatch(/\['dismissed', 'false_positive', 'risk_accepted'/);
  });

  it("remediation rollback uses FINDING_VERIFIED, never a restated verified pair", async () => {
    const src = readSrc("modules/remediation/routes.ts");
    expect(src).toMatch(/FINDING_VERIFIED/);
    expect(src).not.toMatch(/\['verified_fixed', 'verified', 'in_progress'/);
  });

  it("report reappeared math uses FINDING_VERIFIED, never a restated bStatus pair", async () => {
    const src = readSrc("modules/report/routes.ts");
    expect(src).toMatch(/FINDING_VERIFIED/);
    expect(src).not.toMatch(/bStatus === 'verified_fixed' \|\| bStatus === 'verified'/);
  });

  it("vuln bulk action map is validated against FINDING_STATUSES", async () => {
    const src = readSrc("modules/vuln/routes.ts");
    const bulkIdx = src.indexOf("vulnRouter.post('/bulk'");
    expect(bulkIdx).toBeGreaterThan(-1);
    const bulkBody = src.slice(bulkIdx, bulkIdx + 6000);
    expect(bulkBody).toMatch(/FINDING_STATUSES/);
  });
});
