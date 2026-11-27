import { afterEach, describe, it, expect, vi } from "vitest";
import request from "supertest";
import jwt from "jsonwebtoken";
import { app } from "../../main.js";
import { prisma } from "../../lib/prisma.js";
// BE-036: these ten cases each began `if (!(await isDbAvailable())) return;`.
// That made a tenant-isolation guard and two-person-approval guards on
// remediation — the security-relevant shape of this file — report SUCCESS
// having asserted nothing, and `isDbAvailable()` returns false both for a
// misconfigured run and for a transient `database is locked`. `requireDb()`
// cannot return a boolean, so there is nothing left to skip with.
import { requireDb } from "../../../tests/require-db.js";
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
    await requireDb('posture/posture-lifecycle.test.ts');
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
    await requireDb('posture/posture-lifecycle.test.ts');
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
    await requireDb('posture/posture-lifecycle.test.ts');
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

// ── P2 Task 16 / WK-015: the stuck-dispatch walk is a keyset cursor ────────
//
// The defect: both walks paged with `skip` over `orderBy: {updatedAt 'asc'}` and
// no tiebreaker, and wrote back with an unconditional `update({where:{id}})`.
// Two things were wrong, and each is proven here against real rows:
//
//   1. THE ORDER WAS NOT TOTAL. 401 stale rows sharing ONE updatedAt
//      millisecond is what a bulk posture import actually produces, and a
//      keyset over such a key strands the rest of the tie block. `skip` only
//      survived it by accident of physical row order.
//   2. `skip` IS A POSITION, so a row that is updated while the pages are being
//      collected crosses a page boundary and is never swept. The interleaving
//      below is injected through the real Prisma call, not through a fixture.
//
// The write side is compare-and-set: a row an agent resolved (or an operator
// rejected) between collection and write is the newer truth, so the sweeper
// must count it as skipped rather than stomp it back to 'approved'.
describe("sweepPostureStuck keyset cursor (WK-015)", () => {
  afterEach(() => { vi.restoreAllMocks(); });

  it("drains 401 rows that share one updatedAt millisecond through a concurrent update, and never stomps a row an agent already resolved", async () => {
    await requireDb("posture-lifecycle: WK-015 keyset drain");
    const t = await mkTenant("pos-keyset-" + uid());
    const dev = await mkDevice(t.id);
    const STALE = new Date(Date.now() - 25 * 60 * 60 * 1000);
    const ids: string[] = [];
    try {
      // 401 stale 'dispatched' remediations, ALL with the identical updatedAt.
      for (let i = 0; i < 401; i++) {
        const r: any = await prisma.postureRemediation.create({
          data: { deviceId: dev.id, checkId: "KRNL-5820", title: "t", action: "config_hardening", paramsJson: "{}", status: "dispatched", requestedBy: "test" } as any,
        });
        ids.push(r.id);
        // Backdated individually so the value is exactly STALE for every row:
        // a tie across the whole fleet, not a near-tie.
        await prisma.postureRemediation.update({ where: { id: r.id }, data: { updatedAt: STALE } });
      }
      const resolvedByAgent = ids[3];
      const touchedByHeartbeat = ids[10];

      // Interleave the churn into the REAL read path. `vi.spyOn` on the
      // delegate is the sanctioned way to get a write to land between two
      // page reads; the `reads` counter proves the injection actually fired,
      // so a spy that silently did nothing fails loudly instead of passing
      // vacuously.
      const delegate: any = prisma.postureRemediation;
      const real = delegate.findMany.bind(delegate);
      let reads = 0;
      const spy = vi.spyOn(delegate, "findMany").mockImplementation(async (...callArgs: any[]): Promise<any> => {
        const rows: any[] = await real(...callArgs);
        reads++;
        if (reads === 1) {
          // An agent result lands for one row: status is no longer 'dispatched'.
          await prisma.postureRemediation.update({ where: { id: resolvedByAgent }, data: { status: "verify_pending", resultJson: JSON.stringify({ exitCode: 0, agent: true }) } });
          // A heartbeat touches another row: same status, NEWER updatedAt, so it
          // sorts to the end of an `updatedAt asc` order.
          await prisma.postureRemediation.update({ where: { id: touchedByHeartbeat }, data: { updatedAt: new Date() } });
        }
        return rows;
      });

      const out = await sweepPostureStuck();
      expect(spy.mock.calls.length).toBeGreaterThanOrEqual(3); // 401 rows need 3 pages
      expect(reads).toBe(spy.mock.calls.length);

      // Nothing was read twice, nothing was lost, nothing was reported as churn.
      expect(out.repeats).toBe(0);
      expect(out.deferred).toBe(0);

      // The agent's row was NOT stomped back to 'approved': the CAS refused it
      // and the sweeper says so.
      const resolved: any = await prisma.postureRemediation.findUnique({ where: { id: resolvedByAgent } });
      expect(resolved.status).toBe("verify_pending");
      expect(String(resolved.resultJson)).toContain("agent");
      expect(out.skipped).toBe(1);

      // The heartbeat row is still stale enough to sweep (it was 25h old before
      // the touch) and it IS re-armed - the bump moved it, it did not hide it.
      const touched: any = await prisma.postureRemediation.findUnique({ where: { id: touchedByHeartbeat } });
      expect(touched.status).toBe("approved");

      // THE ASSERTION. Under `skip`, bumping row 11 pushed the tail one place
      // left, so page 2 (skip 200) started at original index 201 and original
      // index 200 was never swept at all - it sat in 'dispatched' forever.
      const stillDispatched: string[] = [];
      for (let start = 0; start < ids.length; start += 100) {
        const slice: any[] = await prisma.postureRemediation.findMany({ where: { deviceId: dev.id, id: { in: ids.slice(start, start + 100) }, status: "dispatched" }, select: { id: true } });
        stillDispatched.push(...slice.map((r: any) => r.id));
      }
      expect(stillDispatched).toEqual([]);
      const swept: number = await prisma.postureRemediation.count({ where: { deviceId: dev.id, status: "approved" } });
      expect(swept).toBe(400); // 401 rows, minus the one the agent resolved
      expect(out.redelivered).toBe(400);
    } finally {
      await cleanup(dev.id, [t.id]);
    }
  }, 180000);

  it("expires every stale audit request through the same (updatedAt,id) order, ties included", async () => {
    await requireDb("posture-lifecycle: WK-015 audit-request walk");
    const t = await mkTenant("pos-req-" + uid());
    const STALE = new Date(Date.now() - 25 * 60 * 60 * 1000);
    // One LIVE request per device is now a database invariant (the partial
    // unique index). The tie block is therefore one request on each of 401
    // devices, all sharing the same updatedAt millisecond - the same keyset-in-
    // tie case, without synthesizing an illegal state.
    const devices: string[] = [];
    try {
      for (let i = 0; i < 401; i++) {
        const d = await prisma.device.create({
          data: {
            id: `dev_req_${i}_${uid()}`,
            tenantId: t.id,
            hostname: `req-host-${i}`,
            os: "Linux",
            osVersion: "22.04",
            arch: "x64",
            criticality: 2,
            group: "posture-req",
          } as any,
        });
        devices.push(d.id);
        const r: any = await prisma.postureAuditRequest.create({ data: { deviceId: d.id, requestedBy: "test" } as any });
        await prisma.postureAuditRequest.update({ where: { id: r.id }, data: { updatedAt: STALE } });
      }
      const out = await sweepPostureStuck();
      expect(out.expired).toBe(401);
      expect(out.repeats).toBe(0);
      expect(out.deferred).toBe(0);
      expect(out.skipped).toBe(0);
      const left: any[] = await prisma.postureAuditRequest.findMany({ where: { deviceId: { in: devices }, status: "requested" }, select: { id: true } });
      expect(left).toEqual([]);
      const expired: any[] = await prisma.postureAuditRequest.findMany({ where: { deviceId: { in: devices }, status: "failed" }, select: { id: true, reason: true } });
      expect(expired).toHaveLength(401);
      expect(expired.every((r: any) => r.reason === "expired-never-collected")).toBe(true);
    } finally {
      await prisma.postureAuditRequest.deleteMany({ where: { deviceId: { in: devices } } }).catch(() => {});
      await prisma.device.deleteMany({ where: { id: { in: devices } } }).catch(() => {});
      await prisma.tenant.deleteMany({ where: { id: t.id } }).catch(() => {});
    }
  }, 180000);
});

describe("posture findings pagination", () => {
  it("returns {total, page, pageSize} and slices the findings array", async () => {
    await requireDb('posture/posture-lifecycle.test.ts');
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
    await requireDb('posture/posture-lifecycle.test.ts');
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
    await requireDb('posture/posture-lifecycle.test.ts');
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
    await requireDb('posture/posture-lifecycle.test.ts');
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
    await requireDb('posture/posture-lifecycle.test.ts');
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
    await requireDb('posture/posture-lifecycle.test.ts');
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
    await requireDb('posture/posture-lifecycle.test.ts');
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

  it("a report audited before the remediation's last transition verifies nothing", async () => {
    await requireDb('posture/posture-lifecycle.test.ts');
    const t = await mkTenant('pos-vb-' + uid());
    const dev = await mkDevice(t.id);
    try {
      const rem: any = await mkPending(dev.id, 'lynis');
      await verifyPostureRemediations(dev.id, 'audit-old', new Set(['OTHER-0001']), {
        tool: 'lynis', failed: 1, warned: 0, findingCount: 1, passed: 10,
        auditedAt: new Date(Date.now() - 3600_000).toISOString(),
      });
      expect(await statusOf(rem.id)).toBe('verify_pending');
    } finally {
      await cleanup(dev.id, [t.id]);
    }
  });

  it("a report that measured nothing verifies nothing", async () => {
    await requireDb('posture/posture-lifecycle.test.ts');
    const t = await mkTenant('pos-vb-' + uid());
    const dev = await mkDevice(t.id);
    try {
      const rem: any = await mkPending(dev.id, 'lynis');
      await verifyPostureRemediations(dev.id, 'audit-empty', new Set([]), {
        tool: 'lynis', failed: 0, warned: 0, findingCount: 0, passed: 0,
      });
      expect(await statusOf(rem.id)).toBe('verify_pending');
    } finally {
      await cleanup(dev.id, [t.id]);
    }
  });

  it("POSITIVE CONTROL: a newer, non-empty report verifies the absent check", async () => {
    await requireDb('posture/posture-lifecycle.test.ts');
    const t = await mkTenant('pos-vb-' + uid());
    const dev = await mkDevice(t.id);
    try {
      const rem: any = await mkPending(dev.id, 'lynis');
      await verifyPostureRemediations(dev.id, 'audit-newer', new Set(['OTHER-0001']), {
        tool: 'lynis', failed: 1, warned: 0, findingCount: 1, passed: 10,
        auditedAt: new Date(Date.now() + 60_000).toISOString(),
      });
      expect(await statusOf(rem.id)).toBe('verified');
    } finally {
      await cleanup(dev.id, [t.id]);
    }
  });
});
