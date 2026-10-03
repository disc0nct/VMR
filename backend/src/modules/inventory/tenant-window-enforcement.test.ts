import { describe, it, expect } from "vitest";
import request from "supertest";
import jwt from "jsonwebtoken";
import { app } from "../../main.js";
import { prisma, isDbAvailable } from "../../lib/prisma.js";
import { ensureTestUser, testToken } from '../../../tests/jwt-test-helper.js';
import { requireDb } from '../../../tests/require-db.js';

/**
 * Field-test round 3 permanent guards:
 *  1. TENANT SCOPING (TN2 leak): console device reads and device-keyed writes
 *     must answer 404 for foreign-tenant devices (list was already scoped).
 *  2. WINDOW ENFORCEMENT: "immediate" schedules without force must respect
 *     maintenance_window policies (blackout/out-of-window -> 423), force:true
 *     remains the break-glass override, and platform setting
 *     maintenance_windows=false restores the old permissive behavior.
 *  3. P1 Task 6 / BE-007 DEVICE CREATION IDENTITY: a host created through the
 *     console belongs to the CALLER's tenant (it used to be hardcoded to the
 *     `default` tenant whatever the caller was), the device/agent/audit commit
 *     together, and an unresolvable tenant claim is refused instead of silently
 *     landing in the default tenant.
 */
const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const tok = (tenantId: string) => `Bearer ${jwt.sign({ sub: 'test-superadmin', email: 'sa@test.local', role: 'SuperAdmin', tenantId , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
const uid = () => Math.random().toString(36).slice(2, 8);

async function mkTenant(name: string) {
  return prisma.tenant.create({ data: { name } as any });
}
async function mkDevice(tenantId: string) {
  return prisma.device.create({
    data: { id: 'dev_iso_' + uid(), tenantId, hostname: 'iso-' + uid(), os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'iso-group' } as any,
  });
}
async function cleanup(devId: string, tenantId?: string) {
  try { await prisma.remediationTask.deleteMany({ where: { deviceId: devId } }); } catch {}
  try { await prisma.scan.deleteMany({ where: { deviceId: devId } }); } catch {}
  try { await prisma.finding.deleteMany({ where: { deviceId: devId } }); } catch {}
  try { await prisma.software.deleteMany({ where: { deviceId: devId } }); } catch {}
  try { await prisma.agent.deleteMany({ where: { deviceId: devId } }); } catch {}
  try { await prisma.device.delete({ where: { id: devId } }); } catch {}
  if (tenantId) { try { await prisma.tenant.delete({ where: { id: tenantId } }); } catch {} }
}

/** A device created through the API, plus everything that has to be torn down. */
async function cleanupCreated(deviceId: string | null | undefined, tenantId?: string, userIds?: string[]) {
  if (deviceId) {
    try { await prisma.remediationTask.deleteMany({ where: { deviceId } }); } catch {}
    try { await prisma.scan.deleteMany({ where: { deviceId } }); } catch {}
    try { await prisma.finding.deleteMany({ where: { deviceId } }); } catch {}
    try { await prisma.software.deleteMany({ where: { deviceId } }); } catch {}
    try { await prisma.agent.deleteMany({ where: { deviceId } }); } catch {}
    try { await prisma.device.delete({ where: { id: deviceId } }); } catch {}
  }
  for (const u of userIds || []) { try { await prisma.user.delete({ where: { id: u } }); } catch {} }
  if (tenantId) { try { await prisma.tenant.delete({ where: { id: tenantId } }); } catch {} }
}

describe("device creation binds one tenant/device identity (P1 Task 6)", () => {
  it("files a host under the CALLER's tenant, not the platform default, and audits the creation", async () => {
        await requireDb('tenant-window-enforcement');
    const tag = uid();
    const tenantId = `t6c-tenant-${tag}`;
    const sub = `t6c-user-${tag}`;
    let deviceId: string | null = null;
    try {
      await prisma.tenant.create({ data: { id: tenantId, name: `t6c-tenant-${tag}` } as any });
      // Real User row + a token carrying its session version: since P1 Task 3
      // a token is only honoured when the row behind it exists and agrees.
      await ensureTestUser(sub, "Operator", { tenantId });
      const bearer = `Bearer ${testToken({ sub, role: "Operator", tenantId })}`;

      const res = await request(app).post("/api/v1/devices").set("Authorization", bearer).send({ hostname: `t6c-host-${tag}`, os: "Linux", osVersion: "22.04", ipAddress: "10.9.9.9" });
      expect(res.status).toBe(201);
      deviceId = String(res.body.device?.id || "");
      expect(String(res.body.device.tenantId)).toBe(tenantId);

      // Readable by its own tenant, invisible to anyone else: the row is really
      // filed there, not merely echoed back in the response.
      const own = await prisma.device.findFirst({ where: { id: deviceId, tenantId } });
      expect(own).toBeTruthy();
      const foreign = await prisma.device.findFirst({ where: { id: deviceId, tenantId: { not: tenantId } } });
      expect(foreign).toBeNull();

      // The agent row and the audit committed with the device.
      const agent = await prisma.agent.findFirst({ where: { deviceId } });
      expect(agent?.ipAddress).toBe("10.9.9.9");
      const auditRow = await prisma.auditEvent.findFirst({ where: { action: "device.created", targetId: deviceId } });
      expect(auditRow, "device.created must be durable, not best-effort").toBeTruthy();
    } finally {
      await cleanupCreated(deviceId, tenantId, [sub]);
    }
  });

  it("refuses an unresolvable tenant claim instead of defaulting the host", async () => {
        await requireDb('tenant-window-enforcement');
    const tag = uid();
    const tenantId = `t6c-tenant-${tag}`;
    const sub = `t6c-user-${tag}`;
    const ghostTenant = `t6c-does-not-exist-${tag}`;
    let deviceId: string | null = null;
    try {
      await prisma.tenant.create({ data: { id: tenantId, name: `t6c-tenant-${tag}` } as any });
      // The principal is valid and enabled; ONLY the tenant claim is
      // unresolvable, which is exactly the case that used to be filed under
      // the `default` tenant.
      await ensureTestUser(sub, "Operator", { tenantId });
      const bearer = `Bearer ${testToken({ sub, role: "Operator", tenantId: ghostTenant })}`;

      const res = await request(app).post("/api/v1/devices").set("Authorization", bearer).send({ hostname: `t6c-ghost-${tag}` });
      expect(res.status).toBe(503);
      expect(res.body.code).toBe("TENANT_SCOPE_UNRESOLVED");
      deviceId = String(res.body.device?.id || "");
      const leaked = await prisma.device.findFirst({ where: { hostname: `t6c-ghost-${tag}` } });
      expect(leaked, "no host may be created for an unresolvable caller").toBeNull();
    } finally {
      await cleanupCreated(deviceId, tenantId, [sub]);
    }
  });

  it("only a platform request may name a target tenant, and the target must resolve", async () => {
        await requireDb('tenant-window-enforcement');
    const tag = uid();
    const tenantId = `t6c-tenant-${tag}`;
    const otherTenant = `t6c-other-${tag}`;
    const sub = `t6c-user-${tag}`;
    let deviceA: string | null = null;
    let deviceB: string | null = null;
    try {
      await prisma.tenant.createMany({ data: [{ id: tenantId, name: `t6c-tenant-${tag}` }, { id: otherTenant, name: `t6c-other-${tag}` }] as any });
      await ensureTestUser(sub, "Operator", { tenantId });
      const operator = `Bearer ${testToken({ sub, role: "Operator", tenantId })}`;
      const platform = tok(ghostForPlatform(tag));

      // A tenant-scoped operator cannot place a host in another tenant.
      const refused = await request(app).post("/api/v1/devices").set("Authorization", operator).send({ hostname: `t6c-steal-${tag}`, tenantId: otherTenant });
      expect(refused.status).toBe(403);
      expect(await prisma.device.findFirst({ where: { hostname: `t6c-steal-${tag}` } })).toBeNull();

      // An explicit platform request may, and the host really lands there.
      const ok = await request(app).post("/api/v1/devices").set("Authorization", platform).send({ hostname: `t6c-placed-${tag}`, tenantId: otherTenant });
      expect(ok.status).toBe(201);
      deviceB = String(ok.body.device?.id || "");
      expect(String(ok.body.device.tenantId)).toBe(otherTenant);

      // An unknown target is 404, never a silent default-tenant row.
      const ghost = await request(app).post("/api/v1/devices").set("Authorization", platform).send({ hostname: `t6c-nowhere-${tag}`, tenantId: `t6c-nope-${tag}` });
      expect(ghost.status).toBe(404);
      expect(await prisma.device.findFirst({ where: { hostname: `t6c-nowhere-${tag}` } })).toBeNull();
    } finally {
      await cleanupCreated(deviceA, undefined, [sub]);
      await cleanupCreated(deviceB, otherTenant, []);
    }
  });
});

/** A claim that resolves to nothing, so a SuperAdmin gets the platform view. */
function ghostForPlatform(tag: string): string {
  return `t6c-platform-missing-${tag}`;
}

describe("tenant scoping on console routes (TN2)", () => {
  it("foreign-tenant device detail/create/scan/posture-request are 404 to tenant A", async () => {
        await requireDb('tenant-window-enforcement');
    const tA = await mkTenant('iso-a-' + uid());
    const tB = await mkTenant('iso-b-' + uid());
    const devB = await mkDevice(tB.id);
    try {
      const g = await request(app).get(`/api/v1/devices/${devB.id}`).set("Authorization", tok(tA.id));
      expect(g.status).toBe(404);
      const c = await request(app).post("/api/v1/remediations").set("Authorization", tok(tA.id)).send({ deviceId: devB.id, action: 'registry_set', params: { key: 'HKLM\\X', value: 'y' } });
      expect(c.status).toBe(404);
      const s = await request(app).post("/api/v1/scans/trigger").set("Authorization", tok(tA.id)).send({ deviceId: devB.id });
      expect([404, 400].includes(s.status)).toBe(true);
      const pr = await request(app).post(`/api/v1/posture/devices/${devB.id}/audit-request`).set("Authorization", tok(tA.id)).send({});
      expect(pr.status).toBe(404);
      // Sanity: the owning tenant sees the device.
      const own = await request(app).get(`/api/v1/devices/${devB.id}`).set("Authorization", tok(tB.id));
      expect(own.status).toBe(200);
      expect(own.body.device?.id).toBe(devB.id);
    } finally {
      await cleanup(devB.id); await cleanup(devB.id, tA.id); await cleanup(devB.id, tB.id);
    }
  });
});

describe("maintenance-window enforcement", () => {
  it("out-of-window immediate schedule without force -> 423; force -> 200; setting off -> 200", async () => {
        await requireDb('tenant-window-enforcement');
    const t = await mkTenant('win-t-' + uid());
    const dev = await mkDevice(t.id);
    const now = new Date();
    const past = new Date(now.getTime() - 6 * 60 * 60 * 1000); // window yesterday-ish: never open
    let pol: any;
    // Test isolation: test.db is a copy of the LIVE dev.db, whose operator may
    // have flipped maintenance_windows off in Settings. Pin enforcement ON for
    // this test (restored in finally) instead of assuming the ambient value.
    let hadSetting = false;
    let prevSetting = '';
    try {
      const prev: any = await prisma.platformSetting.findUnique({ where: { key: 'maintenance_windows' } });
      hadSetting = !!prev;
      if (prev) prevSetting = String(prev.value);
      await prisma.platformSetting.upsert({ where: { key: 'maintenance_windows' }, update: { value: 'true' }, create: { key: 'maintenance_windows', value: 'true' } as any });
    } catch {}
    try {
      pol = await prisma.policy.create({
        data: {
          tenantId: t.id, type: 'maintenance_window', name: 'night-only', enabled: true,
          configJson: JSON.stringify({ group: 'iso-group', cron: `${past.getUTCMinutes()} ${past.getUTCHours()} * * 0`, timezone: 'UTC', durationHours: 0.2 }),
        } as any,
      });
      const c = await request(app).post("/api/v1/remediations").set("Authorization", tok(t.id)).send({ deviceId: dev.id, action: 'registry_set', params: { key: 'HKLM\\W', value: 'v' } });
      const id = c.body.task.id;
      await request(app).post(`/api/v1/remediations/${id}/approve`).set("Authorization", tok(t.id)).send({});
      const s1 = await request(app).post(`/api/v1/remediations/${id}/schedule`).set("Authorization", tok(t.id)).send({});
      expect(s1.status).toBe(423);
      expect(s1.body.code).toBe('WINDOW_BLOCKED');
      const s2 = await request(app).post(`/api/v1/remediations/${id}/schedule`).set("Authorization", tok(t.id)).send({ force: true });
      expect([200, 201].includes(s2.status)).toBe(true);
      // enforcement can be turned off platform-wide
      await prisma.platformSetting.upsert({ where: { key: 'maintenance_windows' }, update: { value: 'false' }, create: { key: 'maintenance_windows', value: 'false' } as any });
      const c2 = await request(app).post("/api/v1/remediations").set("Authorization", tok(t.id)).send({ deviceId: dev.id, action: 'registry_set', params: { key: 'HKLM\\W2', value: 'v' } });
      await request(app).post(`/api/v1/remediations/${c2.body.task.id}/approve`).set("Authorization", tok(t.id)).send({});
      const s3 = await request(app).post(`/api/v1/remediations/${c2.body.task.id}/schedule`).set("Authorization", tok(t.id)).send({});
      expect(s3.status).toBe(200);
    } finally {
      try { await prisma.policy.delete({ where: { id: pol?.id } }); } catch {}
      try {
        if (hadSetting) await prisma.platformSetting.upsert({ where: { key: 'maintenance_windows' }, update: { value: prevSetting }, create: { key: 'maintenance_windows', value: prevSetting } as any });
        else await prisma.platformSetting.delete({ where: { key: 'maintenance_windows' } }).catch(() => {});
      } catch {}
      await cleanup(dev.id, t.id);
    }
  }, 30000);
});
