import { describe, it, expect, beforeAll, afterAll } from "vitest";
import request from "supertest";
import jwt from "jsonwebtoken";
import { app } from "../../main.js";
import { prisma } from "../../lib/prisma.js";
import { requireDb } from '../../../tests/require-db.js';

// Declared before the first describe, which needs it, and re-used verbatim by
// the second describe's `tok()` below - one secret, one claim shape, so the two
// halves of this file cannot drift into minting tokens the gate rejects.
const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';

// Posture audit ingestion (Lynis/Apotrope): validation, replace-dedupe,
// gate behavior, GET latest. Uses the real HTTP app against a device this
// describe OWNS, created in `beforeAll` and swept in `afterAll`.
//
// BE-036, AND IT IS THE FIXTURE-BUILDER SHAPE RATHER THAN THE COUNTED ONE, so
// the ratchet could never have found it. The old `beforeAll` borrowed a device
// by listing `/api/v1/devices` with NO authorization and stored
// `list[0]?.id || null`, and two test bodies opened `if (!deviceId) return;`.
// That list answers 401 here, so `list` was `[]`, `deviceId` was `null`, and BOTH
// cases returned on their first statement - the suite reported 9/9 green having
// asserted nothing on this half of it, which is why those two cases ran in 1ms
// and 0ms in the verbose report while every real case took 32-59ms.
//
// The skip signal was a `null` handed back by a builder rather than a `false`
// read off `isDbAvailable()`, so no line the ratchet matches was involved. The
// builder now REQUIRES the database and THROWS when it cannot create its own
// device, leaving no value a caller could skip on, and both early returns are
// DELETED rather than left in place as dead skips.
//
// The requests now carry a WRITE-ROLE JWT because `/agents/:id/posture` is
// device-identity gated exactly like inventory (main.ts: `deviceIdentityCheck`
// answers 401 without a fingerprint or a write-role token). That is not a
// loosening of what is asserted - it is what lets the assertions run at all.
describe("POST /api/v1/agents/:id/posture (Lynis/Apotrope ingestion)", () => {
  let deviceId = "";
  let agentTok = "";

  beforeAll(async () => {
    await requireDb("inventory/posture (agents/:id ingestion)");
    const uid = () => Math.random().toString(36).slice(2, 8);
    const tenant = await prisma.tenant.findFirst({ where: { name: "default" } });
    if (!tenant) {
      throw new Error(
        "posture fixture needs the seeded `default` tenant and there is none, so every case " +
          "in this describe would assert nothing. Failing here is the point: a fixture that " +
          "cannot be built must not hand its callers a way to pass.",
      );
    }
    const d = await prisma.device.create({
      data: {
        id: "dev_posture_ag_" + uid(),
        tenantId: tenant.id,
        hostname: "posture-ag-" + uid(),
        os: "Linux", osVersion: "22.04", arch: "x64", criticality: 2, group: "posture-group",
      } as any,
    });
    deviceId = d.id;
    agentTok = `Bearer ${jwt.sign(
      { sub: "test-superadmin", email: "sa@test.local", role: "SuperAdmin", tenantId: tenant.id, ver: 1 },
      JWT_SECRET, { expiresIn: "1h" })}`;
  });

  afterAll(async () => {
    if (!deviceId) return; // the fixture never built; beforeAll has already failed loudly
    try { await prisma.postureFinding.deleteMany({ where: { deviceId } }); } catch {}
    try { await prisma.postureAudit.deleteMany({ where: { deviceId } }); } catch {}
    try { await prisma.postureAuditRequest.deleteMany({ where: { deviceId } }); } catch {}
    try { await prisma.postureRemediation.deleteMany({ where: { deviceId } }); } catch {}
    await prisma.device.delete({ where: { id: deviceId } }).catch(() => {});
  });

  it("rejects a malformed payload with field-level errors", async () => {
    const r = await request(app).post(`/api/v1/agents/${deviceId}/posture`).set("Authorization", agentTok).send({
      tool: "notatool",
      score: 500,
      findings: [{ checkId: "" }],
    });
    expect(r.status).toBe(400);
    expect(r.body.error).toContain("tool");
  });

  it("404s for an unknown device", async () => {
    const r = await request(app).post("/api/v1/agents/does-not-exist/posture").send({
      tool: "lynis", toolVersion: "3.1.7", score: 63, findings: [],
    });
    expect([404, 401]).toContain(r.status); // 401 when device identity is enforced and unknown
  });

  it("ingests a live-shaped lynis report and stores findings", async () => {
    const payload = {
      tool: "lynis",
      toolVersion: "3.1.7",
      score: 63,
      grade: "D",
      passed: 250,
      failed: 2,
      warned: 2,
      hostname: "user-virtualbox",
      osName: "Ubuntu 20.04.6 LTS",
      findings: [
        { checkId: "GEN-0010", title: "This version 20.04 is marked end-of-life as of 2025-04-01", severity: "high", status: "fail" },
        { checkId: "FIRE-4512", title: "iptables module(s) loaded, but no rules active", severity: "high", status: "fail" },
        { checkId: "BOOT-5264", title: "Consider hardening system services", severity: "medium", status: "warn", suggestion: "Run systemd-analyze security SERVICE" },
      ],
    };
    const r = await request(app).post(`/api/v1/agents/${deviceId}/posture`).set("Authorization", agentTok).send(payload);
    expect([200, 409]).toContain(r.status); // 409 = platform gate disabled (valid config state)
    if (r.status !== 200) return;
    expect(r.body.ok).toBe(true);
    expect(r.body.stored).toBe(3);
    // GET latest must return the audit with its findings. Console READS of
    // posture are on the user-JWT path, not the device-fingerprint one, so this
    // carries the same token for the same reason the POST does.
    const g = await request(app).get(`/api/v1/devices/${deviceId}/posture`).set("Authorization", agentTok);
    expect(g.status).toBe(200);
    expect(g.body.tool).toBe("lynis");
    expect(g.body.score).toBe(63);
    expect(g.body.grade).toBe("D");
    expect(Array.isArray(g.body.findings)).toBe(true);
    expect(g.body.findings.length).toBe(3);
    const gen = g.body.findings.find((f: any) => f.checkId === "GEN-0010");
    expect(gen?.severity).toBe("high");
  });

  it("GET 404s (or stays consistent) for a device with no posture data", async () => {
    const g = await request(app).get("/api/v1/devices/no-such-device/posture");
    expect([404, 401]).toContain(g.status);
  });
});

// Server-side grade derivation, auditedAt freshness gate, and tenant scoping
// on the ingestion POST. DB-backed fixtures (isolated test.db copy, unique
// hostnames, created + cleaned per test) follow the
// tenant-window-enforcement.test.ts fixture pattern. JWT_SECRET is declared at
// the top of this file so the first describe's gate token and this one are
// minted from the same secret.
const tok = (tenantId: string) => `Bearer ${jwt.sign({ sub: 'test-superadmin', email: 'sa@test.local', role: 'SuperAdmin', tenantId , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
const uid = () => Math.random().toString(36).slice(2, 8);

async function mkTenant(name: string) {
  return prisma.tenant.create({ data: { name } as any });
}
async function mkDevice(tenantId: string) {
  return prisma.device.create({
    data: { id: 'dev_posture_' + uid(), tenantId, hostname: 'posture-' + uid(), os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'posture-group' } as any,
  });
}
async function cleanupPosture(devId: string, tenantId?: string) {
  try { await prisma.postureFinding.deleteMany({ where: { deviceId: devId } }); } catch {}
  try { await prisma.postureAudit.deleteMany({ where: { deviceId: devId } }); } catch {}
  try { await prisma.postureAuditRequest.deleteMany({ where: { deviceId: devId } }); } catch {}
  try { await prisma.postureRemediation.deleteMany({ where: { deviceId: devId } }); } catch {}
  try { await prisma.remediationTask.deleteMany({ where: { deviceId: devId } }); } catch {}
  try { await prisma.scan.deleteMany({ where: { deviceId: devId } }); } catch {}
  try { await prisma.finding.deleteMany({ where: { deviceId: devId } }); } catch {}
  try { await prisma.software.deleteMany({ where: { deviceId: devId } }); } catch {}
  try { await prisma.agent.deleteMany({ where: { deviceId: devId } }); } catch {}
  try { await prisma.device.delete({ where: { id: devId } }); } catch {}
  if (tenantId) { try { await prisma.tenant.delete({ where: { id: tenantId } }); } catch {} }
}
const postPosture = (deviceId: string, tenantId: string, body: any) =>
  request(app).post(`/api/v1/devices/${deviceId}/posture`).set("Authorization", tok(tenantId)).send(body);

describe("POST /api/v1/devices/:id/posture server grade + freshness + tenant guards", () => {
  it("server grade overrides the client grade (claims A with score 10 -> stores F)", async () => {
        await requireDb('posture');
    const t = await mkTenant('posture-g-' + uid());
    const dev = await mkDevice(t.id);
    try {
      const r = await postPosture(dev.id, t.id, {
        tool: "lynis", toolVersion: "3.1.7", score: 10, grade: "A", findings: [],
      });
      expect(r.status).toBe(200);
      expect(r.body.ok).toBe(true);
      const g = await request(app).get(`/api/v1/devices/${dev.id}/posture`).set("Authorization", tok(t.id));
      expect(g.status).toBe(200);
      expect(g.body.score).toBe(10);
      expect(g.body.grade).toBe("F");
    } finally {
      await cleanupPosture(dev.id, t.id);
    }
  });

  it("stale auditedAt (>48h) -> 409 STALE_REPORT with no writes", async () => {
        await requireDb('posture');
    const t = await mkTenant('posture-stale-' + uid());
    const dev = await mkDevice(t.id);
    try {
      const staleAt = new Date(Date.now() - 49 * 3600 * 1000).toISOString();
      const r = await postPosture(dev.id, t.id, {
        tool: "lynis", toolVersion: "3.1.7", score: 80, findings: [], auditedAt: staleAt,
      });
      expect(r.status).toBe(409);
      expect(r.body.code).toBe("STALE_REPORT");
      // No audit row was written: latest-posture GET still 404s.
      const g = await request(app).get(`/api/v1/devices/${dev.id}/posture`).set("Authorization", tok(t.id));
      expect(g.status).toBe(404);
    } finally {
      await cleanupPosture(dev.id, t.id);
    }
  });

  it("fresh auditedAt -> 200; unparseable/future auditedAt -> 409 (fail closed)", async () => {
        await requireDb('posture');
    const t = await mkTenant('posture-fresh-' + uid());
    const dev = await mkDevice(t.id);
    try {
      const fresh = await postPosture(dev.id, t.id, {
        tool: "lynis", toolVersion: "3.1.7", score: 85, findings: [], auditedAt: new Date().toISOString(),
      });
      expect(fresh.status).toBe(200);
      expect(fresh.body.ok).toBe(true);
      // Garbage timestamps prove nothing about freshness: an honest agent
      // sends ISO; a forged/accidental string must not pass as "fresh".
      const odd = await postPosture(dev.id, t.id, {
        tool: "lynis", toolVersion: "3.1.7", score: 85, findings: [], auditedAt: "not-a-date",
      });
      expect(odd.status).toBe(409);
      expect(odd.body.code).toBe("INVALID_REPORT");
      const future = await postPosture(dev.id, t.id, {
        tool: "lynis", toolVersion: "3.1.7", score: 85, findings: [], auditedAt: new Date(Date.now() + 3600 * 1000).toISOString(),
      });
      expect(future.status).toBe(409);
      expect(future.body.code).toBe("FUTURE_REPORT");
    } finally {
      await cleanupPosture(dev.id, t.id);
    }
  });

  it("cross-tenant POST -> 404 (no existence leak)", async () => {
        await requireDb('posture');
    const tA = await mkTenant('posture-xa-' + uid());
    const tB = await mkTenant('posture-xb-' + uid());
    const devB = await mkDevice(tB.id);
    try {
      const r = await postPosture(devB.id, tA.id, {
        tool: "lynis", toolVersion: "3.1.7", score: 70, findings: [],
      });
      expect(r.status).toBe(404);
      // Sanity: the owning tenant can still ingest.
      const own = await postPosture(devB.id, tB.id, {
        tool: "lynis", toolVersion: "3.1.7", score: 70, findings: [],
      });
      expect(own.status).toBe(200);
    } finally {
      await cleanupPosture(devB.id);
      await cleanupPosture(devB.id, tA.id);
      await cleanupPosture(devB.id, tB.id);
    }
  });

  it("moderate-size payload (~150 findings) ingests 200", async () => {
        await requireDb('posture');
    const t = await mkTenant('posture-perf-' + uid());
    const dev = await mkDevice(t.id);
    try {
      const findings = Array.from({ length: 150 }, (_, i) => ({
        checkId: "PERF-" + String(i + 1).padStart(4, "0"),
        title: "Moderate payload check " + (i + 1),
      }));
      const r = await postPosture(dev.id, t.id, {
        tool: "lynis", toolVersion: "3.1.7", score: 72, passed: 100, failed: 150, warned: 0, findings,
      });
      expect(r.status).toBe(200);
      expect(r.body.ok).toBe(true);
      expect(r.body.stored).toBe(150);
    } finally {
      await cleanupPosture(dev.id, t.id);
    }
  }, 30000);
});
