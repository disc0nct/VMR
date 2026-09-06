import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { prisma } from "./prisma.js";
import { verifyTaskSemantics } from "./auto-verify.js";

// Regression tests for the KB patch_install false-"Verified" bug: the
// software-absence branch used to verify an OS patch the moment fresh
// inventory landed (the task pkg for an OS finding is the CVE id — no
// Software row ever matches it, and absence "proved" the fix).
// Correct rule: only the agent's device-truth probe (kbPresent=true from
// Get-HotFix) + wusa exit 0/3010 may verify a KB install.

let tenantId = "";
let deviceId = "";
let findingId = "";
const taskIds: string[] = [];

async function makeTask(overrides: Record<string, any>): Promise<any> {
  const t: any = await prisma.remediationTask.create({
    data: {
      tenantId,
      deviceId,
      findingId,
      action: "patch_install",
      paramsJson: JSON.stringify({ kb: "4577586", pkg: "CVE-2099-KBTEST", targetVersion: "*" }),
      payloadHash: "sha256:test",
      status: "success",
      resultJson: JSON.stringify({ exitCode: 0, stdout: "" }),
      ...overrides,
    },
  });
  taskIds.push(t.id);
  return t;
}

beforeEach(async () => {
  let tenant = await prisma.tenant.findFirst({ where: { name: "default" } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: "default" } as any });
  tenantId = tenant!.id;
  const dev: any = await prisma.device.create({
    data: { tenantId: tenant!.id, hostname: "kb-verify-test", os: "Windows", osVersion: "Microsoft Windows [Version 10.0.10240]", osBuild: "10240", arch: "x64", criticality: 2, group: "default" } as any,
  });
  deviceId = dev.id;
  const vuln: any = await prisma.vulnerability.create({ data: { cveId: "CVE-2099-KBTEST", cvss: 7.0, kev: false, description: "kb verify fixture" } as any });
  const f: any = await prisma.finding.create({
    data: {
      tenantId: tenant!.id,
      deviceId,
      vulnerabilityId: vuln.id,
      status: "open",
      riskScore: 50,
      evidenceJson: JSON.stringify({ os: { product: "windows", release: "1507", fullBuild: "10.0.10240.17394", fixedBuild: "*", cpe: "windows_10_1507", source: "nvd" } }),
    } as any,
  });
  findingId = f.id;
});

afterEach(async () => {
  await prisma.remediationTask.deleteMany({ where: { id: { in: taskIds } } }).catch(() => {});
  taskIds.length = 0;
  await prisma.finding.deleteMany({ where: { deviceId } }).catch(() => {});
  await prisma.vulnerability.deleteMany({ where: { cveId: "CVE-2099-KBTEST" } }).catch(() => {});
  await prisma.device.delete({ where: { id: deviceId } }).catch(() => {});
});

describe("verifyTaskSemantics — patch_install KB branch (false-Verified regression)", () => {
  it("does NOT verify when wusa exited 0 but kbPresent=false (superseded/not-applicable)", async () => {
    const t = await makeTask({
      resultJson: JSON.stringify({ exitCode: 0, stdout: "wusa ok\nkbPresent=false (Get-HotFix 4577586)" }),
    });
    const out = await verifyTaskSemantics(t);
    expect(out.verified).toBe(false);
    expect(out.method).toBe("wusa-exit-code+kb-present");
    expect(out.evidence.kbPresent).toBe(false);
  });

  it("verifies when wusa exited 0 AND kbPresent=true, but does NOT flip an unrelated CVE finding", async () => {
    const t = await makeTask({
      resultJson: JSON.stringify({ exitCode: 0, stdout: "wusa ok\nkbPresent=true (Get-HotFix 4577586)" }),
    });
    const out = await verifyTaskSemantics(t);
    expect(out.verified).toBe(true);
    expect(out.evidence.kbPresent).toBe(true);
    // KB4577586 does not fix the fixture CVE — the KB->CVE coherence check
    // keeps the finding open even though the KB install is device-verified.
    expect(out.evidence.kbCveMatch).toBe(false);
    expect(out.findingStatus).toBe("open");
  });

  it("verifies 3010 with kbPresent=true and flags rebootRequired", async () => {
    const t = await makeTask({
      resultJson: JSON.stringify({ exitCode: 3010, stdout: "installed\nkbPresent=true (Get-HotFix 4577586)" }),
    });
    const out = await verifyTaskSemantics(t);
    expect(out.verified).toBe(true);
    expect(out.evidence.rebootRequired).toBe(true);
  });

  it("does NOT verify on probe evidence missing (auto-verify is strict, old agent)", async () => {
    const t = await makeTask({
      resultJson: JSON.stringify({ exitCode: 0, stdout: "wusa ok" }), // no kbPresent marker
    });
    const out = await verifyTaskSemantics(t);
    expect(out.verified).toBe(false);
    expect(out.evidence.kbPresent).toBe(null);
  });

  it("does NOT verify a failed wusa exit even with kbPresent=true", async () => {
    const t = await makeTask({
      resultJson: JSON.stringify({ exitCode: 2, stdout: "error\nkbPresent=true (Get-HotFix 4577586)" }),
    });
    const out = await verifyTaskSemantics(t);
    expect(out.verified).toBe(false);
  });
});
