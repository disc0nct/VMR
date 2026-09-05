import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { prisma } from "./prisma.js";
import { evaluateWindowsOs } from "./lifecycle-sync.js";

const ISO = "10.0.10240.99999"; // sentinel: impossible build, never collides with NVD rows
const ISO_T2 = "10.0.10240.77777"; // second sentinel for the tenant-attribution case
let deviceId = "";
let extraDeviceId = "";
let extraTenantId = "";

beforeEach(async () => {
  let tenant = await prisma.tenant.findFirst({ where: { name: "default" } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: "default" } as any });
  const dev: any = await prisma.device.create({ data: { id: "dev_win_" + Date.now().toString(36), tenantId: tenant!.id, hostname: "win-e2e-t3", os: "Windows", osVersion: "Microsoft Windows [Version 10.0.10240]", osBuild: "10240", arch: "x64", criticality: 2, group: "default" } as any });
  deviceId = dev.id;
  const vuln: any = await prisma.vulnerability.create({ data: { cveId: "CVE-2099-WIN01", cvss: 9.0, kev: true, description: "windows fixture", aliases: "" } as any });
  await prisma.patch.create({ data: { vulnerabilityId: vuln.id, os: "windows", pkg: "windows_10_1507", fixedVersion: ISO, source: "nvd-test" } as any });
});

afterEach(async () => {
  if (extraDeviceId) await prisma.finding.deleteMany({ where: { deviceId: extraDeviceId } }).catch(() => {});
  await prisma.finding.deleteMany({ where: { deviceId } }).catch(() => {});
  await prisma.patch.deleteMany({ where: { fixedVersion: ISO_T2 } }).catch(() => {});
  await prisma.patch.deleteMany({ where: { fixedVersion: ISO } }).catch(() => {});
  await prisma.vulnerability.deleteMany({ where: { cveId: { startsWith: "CVE-2099-WIN" } } }).catch(() => {});
  await prisma.device.delete({ where: { id: deviceId } }).catch(() => {});
  if (extraDeviceId) await prisma.device.delete({ where: { id: extraDeviceId } }).catch(() => {});
  if (extraTenantId) await prisma.tenant.delete({ where: { id: extraTenantId } }).catch(() => {});
  extraDeviceId = "";
  extraTenantId = "";
});

describe("evaluateWindowsOs", () => {
  // NOTE: counts are fixture-scoped, never global — a populated catalog
  // (real NVD Patch rows) also matches these fixture devices, so exact
  // created/resolved totals are environment-dependent. Generous timeouts:
  // evaluating hundreds of matched patches takes seconds on SQLite.
  it("creates an open KEV finding with os evidence for a vulnerable build", async () => {
    const r = await evaluateWindowsOs(deviceId);
    expect(r.evaluated).toBe(true);
    expect(r.created).toBeGreaterThanOrEqual(1);
    const f: any = await prisma.finding.findFirst({ where: { deviceId, vulnerability: { cveId: "CVE-2099-WIN01" } }, include: { vulnerability: true } });
    expect(f.status).toBe("open");
    expect(f.riskScore).toBeGreaterThanOrEqual(70);
    expect(f.vulnerability.cveId).toBe("CVE-2099-WIN01");
    const ev = typeof f.evidenceJson === "string" ? JSON.parse(f.evidenceJson) : f.evidenceJson;
    expect(ev.os.cpe).toBe("windows_10_1507");
    expect(ev.os.fixedBuild).toBe(ISO);
  }, 120000);
  it("resolves the finding when the host upgrades past the fix", async () => {
    await evaluateWindowsOs(deviceId);
    await prisma.device.update({ where: { id: deviceId }, data: { osVersion: "Microsoft Windows [Version 10.0.19045]", osBuild: "19045" } as any });
    const r = await evaluateWindowsOs(deviceId);
    expect(r.resolved).toBeGreaterThanOrEqual(1);
    const f: any = await prisma.finding.findFirst({ where: { deviceId, vulnerability: { cveId: "CVE-2099-WIN01" } } });
    expect(f.status).toBe("verified_fixed");
  }, 120000);
  it("does nothing for non-Windows hosts", async () => {
    await prisma.device.update({ where: { id: deviceId }, data: { os: "Linux", osVersion: "Ubuntu 22.04", osBuild: "22.04" } as any });
    const r = await evaluateWindowsOs(deviceId);
    expect(r).toEqual({ evaluated: false, created: 0, resolved: 0 });
  });
  it("attributes findings to the device's tenant, not the default tenant", async () => {
    const uid = Math.random().toString(36).slice(2, 8);
    const tenant2: any = await prisma.tenant.create({ data: { name: `win-t2-${uid}` } as any });
    extraTenantId = tenant2.id;
    const dev2: any = await prisma.device.create({ data: { id: "dev_win_t2_" + uid, tenantId: tenant2.id, hostname: "win-t2-" + uid, os: "Windows", osVersion: "Microsoft Windows [Version 10.0.10240]", osBuild: "10240", arch: "x64", criticality: 2, group: "default" } as any });
    extraDeviceId = dev2.id;
    const vuln2: any = await prisma.vulnerability.create({ data: { cveId: `CVE-2099-WINT2-${uid.toUpperCase()}`, cvss: 9.0, kev: true, description: "windows tenant fixture", aliases: "" } as any });
    await prisma.patch.create({ data: { vulnerabilityId: vuln2.id, os: "windows", pkg: "windows_10_1507", fixedVersion: ISO_T2, source: "nvd-test" } as any });
    await evaluateWindowsOs(dev2.id);
    const f2: any = await prisma.finding.findFirst({ where: { deviceId: dev2.id, vulnerabilityId: vuln2.id } });
    expect(f2).not.toBeNull();
    expect(f2.tenantId).toBe(tenant2.id);
  }, 120000);
});
