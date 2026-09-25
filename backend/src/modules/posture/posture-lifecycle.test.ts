import { describe, it, expect } from "vitest";
import request from "supertest";
import jwt from "jsonwebtoken";
import { app } from "../../main.js";
import { prisma, isDbAvailable } from "../../lib/prisma.js";
import { sweepPostureStuck } from "./routes.js";
import { verifyPostureRemediations } from "./routes.js";

/**
 * Posture lifecycle guards:
 *  1. Tenant isolation (TN2): cross-tenant posture reads/writes answer 404.
 *  2. Reject from 'dispatched' (recall a queued change).
 *  3. sweepPostureStuck() re-arms / exhausts / expires stale rows.
 *  4. GET /findings pagination shape {total, page, pageSize}.
 *  5. GET /devices/:id/history (guarded, latest 100).
 *  6. Two-person approval via platformSetting posture_two_approvals.
 *  7. Verification binding: same-tool complete reports verify; tool switches
 *     and internally-incomplete reports defer (no false-verify by omission).
 */
const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const tok = (tenantId: string, sub?: string) => {
  const s = sub || 'test-superadmin';
  return `Bearer ${jwt.sign({ sub: s, email: s + '@test.local', role: 'SuperAdmin', tenantId , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
};
const uid = () => Math.random().toString(36).slice(2, 8);

async function mkTenant(name: string) {
  return prisma.tenant.create({ data: { name } as any });
}
async function mkDevice(tenantId: string) {
  return prisma.device.create({
    data: { id: 'dev_pos_' + uid(), tenantId, hostname: 'pos-' + uid(), os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'pos-group' } as any,
  });
}
async function mkAudit(deviceId: string, checks: { checkId: string; title?: string; severity?: string }[]) {
  return prisma.postureAudit.create({
    data: {
      deviceId, tool: 'lynis', toolVersion: '3.1.7', score: 60, grade: 'D',
      passedCount: 10, failedCount: checks.length, warnedCount: 0,
      findings: {
        create: checks.map((c) => ({
          deviceId, tool: 'lynis', checkId: c.checkId, title: c.title || c.checkId,
          severity: c.severity || 'high', status: 'fail',
        })),
      },
    } as any,
  });
}
async function backdate(table: string, id: string, hoursAgo: number) {
  const old = new Date(Date.now() - hoursAgo * 60 * 60 * 1000);
  if (table === 'rem') await prisma.postureRemediation.update({ where: { id }, data: { updatedAt: old } });
  else await prisma.postureAuditRequest.update({ where: { id }, data: { updatedAt: old } });
}
async function cleanup(devId: string, tenantIds: string[] = []) {
  try { await prisma.postureRemediation.deleteMany({ where: { deviceId: devId } }); } catch {}
  try { await prisma.postureFinding.deleteMany({ where: { deviceId: devId } }); } catch {}
  try { await prisma.postureAudit.deleteMany({ where: { deviceId: devId } }); } catch {}
  try { await prisma.postureAuditRequest.deleteMany({ where: { deviceId: devId } }); } catch {}
  try { await prisma.device.delete({ where: { id: devId } }); } catch {}
  for (const t of tenantIds) { try { await prisma.tenant.delete({ where: { id: t } }); } catch {} }
}

describe("posture tenant isolation (TN2)", () => {
  it("cross-tenant findings/remediations/history/approve are hidden (404) or filtered", async () => {
    if (!(await isDbAvailable())) return;
    const tA = await mkTenant('pos-a-' + uid());
    const tB = await mkTenant('pos-b-' + uid());
    const devA = await mkDevice(tA.id);
    const devB = await mkDevice(tB.id);
    try {
      await mkAudit(devA.id, [{ checkId: 'KRNL-5820' }]);
      await mkAudit(devB.id, [{ checkId: 'KRNL-5820' }, { checkId: 'GEN-0010', title: 'EOL version marker' }]);
      const remB = await prisma.postureRemediation.create({
        data: { deviceId: devB.id, checkId: 'KRNL-5820', title: 't', action: 'config_hardening', paramsJson: JSON.stringify({ script: 'x' }), status: 'proposed', requestedBy: 'test' } as any,
      });

      // Findings list scoped: A sees only A's device.
      const fA = await request(app).get('/api/v1/posture/findings').set('Authorization', tok(tA.id));
      expect(fA.status).toBe(200);
      expect((fA.body.findings || []).every((f: any) => f.deviceId === devA.id)).toBe(true);
      const fB = await request(app).get('/api/v1/posture/findings').set('Authorization', tok(tB.id));
      expect(fB.status).toBe(200);
      expect((fB.body.findings || []).some((f: any) => f.deviceId === devB.id)).toBe(true);

      // Uncatalogued-top scoped the same way.
      const uA = await request(app).get('/api/v1/posture/uncatalogued-top').set('Authorization', tok(tA.id));
      expect(uA.status).toBe(200);
      expect((uA.body.uncatalogued || []).some((g: any) => g.checkId === 'GEN-0010')).toBe(false);
      const uB = await request(app).get('/api/v1/posture/uncatalogued-top').set('Authorization', tok(tB.id));
      expect((uB.body.uncatalogued || []).some((g: any) => g.checkId === 'GEN-0010')).toBe(true);

      // Device-keyed reads + filtered write for a foreign device -> 404.
      expect((await request(app).get(`/api/v1/posture/devices/${devB.id}/remediations`).set('Authorization', tok(tA.id))).status).toBe(404);
      expect((await request(app).get('/api/v1/posture/remediations').query({ deviceId: devB.id }).set('Authorization', tok(tA.id))).status).toBe(404);
      expect((await request(app).get(`/api/v1/posture/devices/${devB.id}/history`).set('Authorization', tok(tA.id))).status).toBe(404);
      expect((await request(app).post(`/api/v1/posture/remediations/${remB.id}/approve`).set('Authorization', tok(tA.id)).send({})).status).toBe(404);
      // Sanity: the owning tenant approves fine (single-approve default).
      const own = await request(app).post(`/api/v1/posture/remediations/${remB.id}/approve`).set('Authorization', tok(tB.id)).send({});
      expect(own.status).toBe(200);
      expect(own.body.remediation?.status).toBe('approved');
    } finally {
      await cleanup(devA.id);
      await cleanup(devB.id, [tA.id, tB.id]);
    }
  });
});

describe("posture reject from dispatched", () => {
  it("rejects a dispatched remediation with a reason", async () => {
    if (!(await isDbAvailable())) return;
    const t = await mkTenant('pos-rj-' + uid());
    const dev = await mkDevice(t.id);
    try {
      await mkAudit(dev.id, [{ checkId: 'KRNL-5820' }]);
      const p = await request(app).post(`/api/v1/posture/devices/${dev.id}/remediations`).set('Authorization', tok(t.id)).send({ checkId: 'KRNL-5820' });
      expect(p.status).toBe(200);
      const id = p.body.remediation.id;
      expect((await request(app).post(`/api/v1/posture/remediations/${id}/approve`).set('Authorization', tok(t.id)).send({})).status).toBe(200);
      await prisma.postureRemediation.update({ where: { id }, data: { status: 'dispatched' } });
      const r = await request(app).post(`/api/v1/posture/remediations/${id}/reject`).set('Authorization', tok(t.id)).send({ reason: 'no longer needed on this host' });
      expect(r.status).toBe(200);
      expect(r.body.remediation?.status).toBe('rejected');
    } finally {
      await cleanup(dev.id, [t.id]);
    }
  });
});

describe("sweepPostureStuck()", () => {
  it("re-arms stale dispatched, exhausts at 5 attempts, expires stale requests", async () => {
    if (!(await isDbAvailable())) return;
    const t = await mkTenant('pos-sw-' + uid());
    const dev = await mkDevice(t.id);
    try {
      const rearmed = await prisma.postureRemediation.create({
        data: { deviceId: dev.id, checkId: 'KRNL-5820', title: 't', action: 'config_hardening', paramsJson: '{}', status: 'dispatched', requestedBy: 'test' } as any,
      });
      const exhausted = await prisma.postureRemediation.create({
        data: { deviceId: dev.id, checkId: 'BANN-7126', title: 't', action: 'config_hardening', paramsJson: '{}', status: 'dispatched', requestedBy: 'test', resultJson: JSON.stringify({ redelivered: true, attempts: 4 }) } as any,
      });
      const req = await prisma.postureAuditRequest.create({ data: { deviceId: dev.id, requestedBy: 'test' } as any });
      await backdate('rem', rearmed.id, 25);
      await backdate('rem', exhausted.id, 25);
      await backdate('req', req.id, 25);

      const out = await sweepPostureStuck();
      expect(out.redelivered).toBeGreaterThanOrEqual(1);
      expect(out.exhausted).toBeGreaterThanOrEqual(1);
      expect(out.expired).toBeGreaterThanOrEqual(1);

      const r1: any = await prisma.postureRemediation.findUnique({ where: { id: rearmed.id } });
      expect(r1.status).toBe('approved');
      const rj1 = JSON.parse(String(r1.resultJson));
      expect(rj1.redelivered).toBe(true);
      expect(rj1.attempts).toBe(1);

      const r2: any = await prisma.postureRemediation.findUnique({ where: { id: exhausted.id } });
      expect(r2.status).toBe('failed');
      expect(String(r2.resultJson)).toContain('dispatch-exhausted');

      const q: any = await prisma.postureAuditRequest.findUnique({ where: { id: req.id } });
      expect(q.status).toBe('failed');
      expect(q.reason).toBe('expired-never-collected');
    } finally {
      await cleanup(dev.id, [t.id]);
    }
  });
});

describe("posture findings pagination", () => {
  it("returns {total, page, pageSize} and slices the findings array", async () => {
    if (!(await isDbAvailable())) return;
    const t = await mkTenant('pos-pg-' + uid());
    const dev = await mkDevice(t.id);
    try {
      await mkAudit(dev.id, [{ checkId: 'KRNL-5820' }, { checkId: 'GEN-0007', title: 'second check' }]);
      const p1 = await request(app).get('/api/v1/posture/findings').query({ page: '1', pageSize: '1' }).set('Authorization', tok(t.id));
      expect(p1.status).toBe(200);
      expect(p1.body.page).toBe(1);
      expect(p1.body.pageSize).toBe(1);
      expect(typeof p1.body.total).toBe('number');
      expect(p1.body.total).toBeGreaterThanOrEqual(2);
      expect(p1.body.findings.length).toBe(1);
      const capped = await request(app).get('/api/v1/posture/findings').query({ pageSize: '9999' }).set('Authorization', tok(t.id));
      expect(capped.body.pageSize).toBe(500);
    } finally {
      await cleanup(dev.id, [t.id]);
    }
  });
});

describe("posture device history", () => {
  it("lists latest audits with summary fields; foreign tenant gets 404", async () => {
    if (!(await isDbAvailable())) return;
    const tA = await mkTenant('pos-h-a-' + uid());
    const tB = await mkTenant('pos-h-b-' + uid());
    const dev = await mkDevice(tA.id);
    try {
      await mkAudit(dev.id, [{ checkId: 'KRNL-5820' }]);
      await mkAudit(dev.id, [{ checkId: 'BANN-7126' }]);
      const h = await request(app).get(`/api/v1/posture/devices/${dev.id}/history`).set('Authorization', tok(tA.id));
      expect(h.status).toBe(200);
      expect(Array.isArray(h.body.audits)).toBe(true);
      expect(h.body.audits.length).toBe(2);
      const a0 = h.body.audits[0];
      for (const k of ['id', 'tool', 'toolVersion', 'score', 'grade', 'passedCount', 'failedCount', 'warnedCount', 'createdAt']) {
        expect(a0).toHaveProperty(k);
      }
      expect((await request(app).get(`/api/v1/posture/devices/${dev.id}/history`).set('Authorization', tok(tB.id))).status).toBe(404);
    } finally {
      await cleanup(dev.id, [tA.id, tB.id]);
    }
  });
});

describe("posture two-person approval", () => {
  it("first approve pends, same-actor second 409s, different actor completes; setting reset after", async () => {
    if (!(await isDbAvailable())) return;
    const t = await mkTenant('pos-2p-' + uid());
    const dev = await mkDevice(t.id);
    let hadPrev = false;
    let prevVal = '';
    try {
      const prev: any = await prisma.platformSetting.findUnique({ where: { key: 'posture_two_approvals' } });
      hadPrev = !!prev;
      if (prev) prevVal = String(prev.value);
    } catch {}
    try {
      await prisma.platformSetting.upsert({ where: { key: 'posture_two_approvals' }, update: { value: 'true' }, create: { key: 'posture_two_approvals', value: 'true' } as any });
      await mkAudit(dev.id, [{ checkId: 'KRNL-5820' }]);
      const p = await request(app).post(`/api/v1/posture/devices/${dev.id}/remediations`).set('Authorization', tok(t.id, 'op-one')).send({ checkId: 'KRNL-5820' });
      expect(p.status).toBe(200);
      const id = p.body.remediation.id;

      const first = await request(app).post(`/api/v1/posture/remediations/${id}/approve`).set('Authorization', tok(t.id, 'op-one')).send({});
      expect(first.status).toBe(200);
      expect(first.body.needSecond).toBe(true);
      const still: any = await prisma.postureRemediation.findUnique({ where: { id } });
      expect(still.status).toBe('proposed');

      const sameAgain = await request(app).post(`/api/v1/posture/remediations/${id}/approve`).set('Authorization', tok(t.id, 'op-one')).send({});
      expect(sameAgain.status).toBe(409);

      const second = await request(app).post(`/api/v1/posture/remediations/${id}/approve`).set('Authorization', tok(t.id, 'op-two')).send({});
      expect(second.status).toBe(200);
      expect(second.body.remediation?.status).toBe('approved');
    } finally {
      try {
        if (hadPrev) await prisma.platformSetting.upsert({ where: { key: 'posture_two_approvals' }, update: { value: prevVal }, create: { key: 'posture_two_approvals', value: prevVal } as any });
        else await prisma.platformSetting.delete({ where: { key: 'posture_two_approvals' } });
      } catch {}
      await cleanup(dev.id, [t.id]);
    }
  });
});

describe("posture verification binding (anti-false-verify)", () => {
  async function mkPending(deviceId: string, auditTool: string | null) {
    const params: any = { script: 'x', catalogVersion: '2', scriptSha: 's' };
    if (auditTool) params.auditTool = auditTool;
    return prisma.postureRemediation.create({
      data: { deviceId, checkId: 'KRNL-5820', title: 't', action: 'config_hardening', paramsJson: JSON.stringify(params), status: 'verify_pending', requestedBy: 'test' } as any,
    });
  }
  async function statusOf(id: string) {
    return (await prisma.postureRemediation.findUnique({ where: { id } }) as any)?.status;
  }

  it("same-tool complete report verifies an absent check", async () => {
    if (!(await isDbAvailable())) return;
    const t = await mkTenant('pos-vb-' + uid());
    const dev = await mkDevice(t.id);
    try {
      const rem: any = await mkPending(dev.id, 'lynis');
      await verifyPostureRemediations(dev.id, 'audit-new-1', new Set(['OTHER-0001']), { tool: 'lynis', failed: 1, warned: 0, findingCount: 1 });
      expect(await statusOf(rem.id)).toBe('verified');
    } finally {
      await cleanup(dev.id, [t.id]);
    }
  });

  it("tool switch (lynis row, apotrope audit) defers verification", async () => {
    if (!(await isDbAvailable())) return;
    const t = await mkTenant('pos-vb-' + uid());
    const dev = await mkDevice(t.id);
    try {
      const rem: any = await mkPending(dev.id, 'lynis');
      await verifyPostureRemediations(dev.id, 'audit-new-2', new Set(['OTHER-0001']), { tool: 'apotrope', failed: 1, warned: 0, findingCount: 1 });
      expect(await statusOf(rem.id)).toBe('verify_pending');
    } finally {
      await cleanup(dev.id, [t.id]);
    }
  });

  it("internally-incomplete report (findings < failed+warned) verifies nothing", async () => {
    if (!(await isDbAvailable())) return;
    const t = await mkTenant('pos-vb-' + uid());
    const dev = await mkDevice(t.id);
    try {
      const rem: any = await mkPending(dev.id, 'lynis');
      await verifyPostureRemediations(dev.id, 'audit-new-3', new Set(['OTHER-0001']), { tool: 'lynis', failed: 5, warned: 0, findingCount: 1 });
      expect(await statusOf(rem.id)).toBe('verify_pending');
    } finally {
      await cleanup(dev.id, [t.id]);
    }
  });

  it("legacy rows without an auditTool stamp still verify (backward compat)", async () => {
    if (!(await isDbAvailable())) return;
    const t = await mkTenant('pos-vb-' + uid());
    const dev = await mkDevice(t.id);
    try {
      const rem: any = await mkPending(dev.id, null);
      await verifyPostureRemediations(dev.id, 'audit-new-4', new Set(['OTHER-0001']), { tool: 'apotrope', failed: 1, warned: 0, findingCount: 1 });
      expect(await statusOf(rem.id)).toBe('verified');
    } finally {
      await cleanup(dev.id, [t.id]);
    }
  });
});
