import { describe, it, expect, afterAll } from "vitest";
import request from "supertest";
import jwt from "jsonwebtoken";
import { app } from "../../main.js";
import { prisma, isDbAvailable } from "../../lib/prisma.js";
import { requireDb } from '../../../tests/require-db.js';

/**
 * Integration proof for the Linux pending-reboot + hotfix-coverage payload
 * wiring (E2E gaps): an agent inventory POST carrying
 * collectors.pendingReboot must persist the signal and surface it — merged
 * with task-derived 3010 evidence — on BOTH device list and detail payloads.
 */
const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const bearer = (role = 'SuperAdmin') => `Bearer ${jwt.sign({ sub: 'prb-test', email: 'prb@test.local', role, tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
const uid = () => Math.random().toString(36).slice(2, 8);

let created: string[] = [];
afterAll(async () => {
  // Fixture CVEs first, then the devices (findings cascade via explicit
  // deleteMany below; vulns are the fixture's own CVE-2099-HFX* rows).
  for (const id of created) {
    try { await prisma.software.deleteMany({ where: { deviceId: id } }); } catch {}
    try { await prisma.finding.deleteMany({ where: { deviceId: id } }); } catch {}
    try { await prisma.vulnerability.deleteMany({ where: { cveId: { startsWith: "CVE-2099-HFX" } } }); } catch {}
    try { await prisma.agent.deleteMany({ where: { deviceId: id } }); } catch {}
    try { await prisma.scan.deleteMany({ where: { deviceId: id } }); } catch {}
    try { await prisma.remediationTask.deleteMany({ where: { deviceId: id } }); } catch {}
    try { await prisma.device.delete({ where: { id } }); } catch {}
  }
});

describe("inventory pendingReboot collector -> device payloads", () => {
  it("persists the collector signal and surfaces it on list + detail", async () => {
        await requireDb('pending-reboot-ingest');
    const dev = await request(app).post("/api/v1/devices").set("Authorization", bearer()).send({ hostname: "prb-" + uid(), os: "Linux", osVersion: "22.04", arch: "x64" });
    expect([200, 201]).toContain(dev.status);
    const id = dev.body.device.id;
    created.push(id);

    const inv = await request(app).post(`/api/v1/devices/${id}/inventory`).set("Authorization", bearer()).send({
      os: "Linux", osVersion: "22.04", arch: "x64",
      collectors: {
        software: [{ name: "openssl", version: "3.0.2", vendor: "OpenSSL" }],
        pendingReboot: { pending: true, reasons: ["reboot-required"], details: { packages: ["linux-headers-5.15.0-46"] } },
      },
    });
    expect([200, 201]).toContain(inv.status);

    const list = await request(app).get("/api/v1/devices").set("Authorization", bearer());
    const row = (list.body.devices || []).find((d: any) => d.id === id);
    expect(row).toBeDefined();
    expect(row.pendingReboot.flag).toBe(true);
    expect(row.pendingReboot.source.agentCollector.reasons).toContain("reboot-required");

    const detail = await request(app).get(`/api/v1/devices/${id}`).set("Authorization", bearer());
    expect(detail.body.device.pendingReboot.flag).toBe(true);
    expect(detail.body.device.pendingReboot.source.agentCollector.reasons).toContain("reboot-required");

    // Cleared signal (agent rebooted): flag drops back to false.
    const inv2 = await request(app).post(`/api/v1/devices/${id}/inventory`).set("Authorization", bearer()).send({
      os: "Linux", osVersion: "22.04", arch: "x64",
      collectors: { software: [{ name: "openssl", version: "3.0.2", vendor: "OpenSSL" }], pendingReboot: { pending: false, reasons: [] } },
    });
    expect([200, 201]).toContain(inv2.status);
    const detail2 = await request(app).get(`/api/v1/devices/${id}`).set("Authorization", bearer());
    expect(detail2.body.device.pendingReboot.flag).toBe(false);
  }, 60000);
});

describe("hotfix coverage payload (windows host, thin KB inventory)", () => {
  it("flags a windows host with many OS findings but zero KB rows", async () => {
        await requireDb('pending-reboot-ingest');
    const tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    const dev = await request(app).post("/api/v1/devices").set("Authorization", bearer()).send({ hostname: "hfx-" + uid(), os: "Windows", osVersion: "6.1.7601", arch: "x64" });
    const id = dev.body.device.id;
    created.push(id);
    // 25 open OS-evidence findings crosses the >=20 heuristic threshold —
    // one vuln per finding (unique (device, vuln) index forbids reuse).
    for (let i = 0; i < 25; i++) {
      const v = await prisma.vulnerability.create({ data: { cveId: `CVE-2099-HFX${uid()}`, cvss: 8.0, kev: i === 0, description: "hotfix fixture", fixedVersion: "KB4012212", aliases: "" } as any });
      await prisma.finding.create({ data: { tenantId: (tenant as any).id, deviceId: id, vulnerabilityId: v.id, status: "open", riskScore: 70, evidenceJson: JSON.stringify({ os: { cpe: "windows_7" } }) } as any });
    }
    const detail = await request(app).get(`/api/v1/devices/${id}`).set("Authorization", bearer());
    const cov = detail.body.device.hotfixCoverage;
    expect(cov).toBeTruthy();
    expect(cov.kbCount).toBe(0);
    expect(cov.openOsFindingCount).toBeGreaterThanOrEqual(20);
    expect(cov.implausible).toBe(true);
    expect(String(cov.reason)).toContain("0 KB hotfixes");
    // Linux/empty hosts carry a harmless non-flagged payload.
    const list = await request(app).get("/api/v1/devices").set("Authorization", bearer());
    const linuxRow = (list.body.devices || []).find((d: any) => d.id === created[0]);
    if (linuxRow) expect(linuxRow.hotfixCoverage.implausible).toBe(false);
  }, 60000);
});
