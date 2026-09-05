import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { prisma } from "./prisma.js";
import { evaluateWindowsOs } from "./lifecycle-sync.js";

const ISO = "10.0.10240.99999"; // sentinel: impossible build, never collides with NVD rows
let deviceId = "";

beforeEach(async () => {
  const tenant = await prisma.tenant.findFirst({ where: { name: "default" } });
  const dev: any = await prisma.device.create({ data: { id: "dev_win_" + Date.now().toString(36), tenantId: tenant!.id, hostname: "win-e2e-t3", os: "Windows", osVersion: "Microsoft Windows [Version 10.0.10240]", osBuild: "10240", arch: "x64", criticality: 2, group: "default" } as any });
  deviceId = dev.id;
  const vuln: any = await prisma.vulnerability.create({ data: { cveId: "CVE-2099-WIN01", cvss: 9.0, kev: true, description: "windows fixture", aliases: "" } as any });
  await prisma.patch.create({ data: { vulnerabilityId: vuln.id, os: "windows", pkg: "windows_10:1507", fixedVersion: ISO, source: "nvd-test" } as any });
});

afterEach(async () => {
  await prisma.finding.deleteMany({ where: { deviceId } }).catch(() => {});
  await prisma.patch.deleteMany({ where: { fixedVersion: ISO } }).catch(() => {});
  await prisma.vulnerability.deleteMany({ where: { cveId: { startsWith: "CVE-2099-WIN" } } }).catch(() => {});
  await prisma.device.delete({ where: { id: deviceId } }).catch(() => {});
});

describe("evaluateWindowsOs", () => {
  it("creates an open KEV finding with os evidence for a vulnerable build", async () => {
    const r = await evaluateWindowsOs(deviceId);
    expect(r).toEqual({ evaluated: true, created: 1, resolved: 0 });
    const f: any = await prisma.finding.findFirst({ where: { deviceId }, include: { vulnerability: true } });
    expect(f.status).toBe("open");
    expect(f.riskScore).toBeGreaterThanOrEqual(70);
    expect(f.vulnerability.cveId).toBe("CVE-2099-WIN01");
    const ev = typeof f.evidenceJson === "string" ? JSON.parse(f.evidenceJson) : f.evidenceJson;
    expect(ev.os.cpe).toBe("windows_10:1507");
    expect(ev.os.fixedBuild).toBe(ISO);
  });
  it("resolves the finding when the host upgrades past the fix", async () => {
    await evaluateWindowsOs(deviceId);
    await prisma.device.update({ where: { id: deviceId }, data: { osVersion: "Microsoft Windows [Version 10.0.19045]", osBuild: "19045" } as any });
    const r = await evaluateWindowsOs(deviceId);
    expect(r.resolved).toBe(1);
    const f: any = await prisma.finding.findFirst({ where: { deviceId } });
    expect(f.status).toBe("verified_fixed");
  });
  it("does nothing for non-Windows hosts", async () => {
    await prisma.device.update({ where: { id: deviceId }, data: { os: "Linux", osVersion: "Ubuntu 22.04", osBuild: "22.04" } as any });
    const r = await evaluateWindowsOs(deviceId);
    expect(r).toEqual({ evaluated: false, created: 0, resolved: 0 });
  });
});
