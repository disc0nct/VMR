import { describe, it, expect } from "vitest";
import request from "supertest";
import jwt from "jsonwebtoken";
import { app } from "../../main.js";
import { prisma, isDbAvailable } from "../../lib/prisma.js";
import { msuCatalogPath } from "../../lib/msu-store.js";
import { ensureTestUser } from '../../../tests/jwt-test-helper.js';
import { requireDb } from '../../../tests/require-db.js';
import { expectAuditChainIntact, expectAuditListScope, verifyEndpoint } from '../../../tests/audit-chain-assertions.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
function bearer(role: string, sub?: string) {
  const s = sub || ('test-' + role.toLowerCase());
  const token = jwt.sign({ sub: s, email: `${s}@test.local`, role, tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' });
  return `Bearer ${token}`;
}
const op = (sub?: string) => bearer('Operator', sub);
const admin = () => bearer('SuperAdmin');
const uid = () => Math.random().toString(36).slice(2, 8);
const isSqlite = () => (process.env.DATABASE_URL || '').startsWith('file:');

async function createDevice(hostname: string) {
  let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
  const dev: any = await prisma.device.create({
    data: { id: 'dev_rem_' + uid(), tenantId: tenant.id, hostname, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'servers' } as any,
  });
  return { tenant, dev };
}

async function createVulnFinding(deviceId: string, tenantId: string, tag: string, opts: { kev?: boolean; risk?: number; fixed?: string; installed?: string } = {}) {
  const kev = !!opts.kev;
  const risk = opts.risk ?? (kev ? 95 : 80);
  const fixed = opts.fixed ?? '3.0.14';
  const installed = opts.installed ?? '3.0.2';
  const cve = `CVE-2099-RT${tag}${uid().toUpperCase().slice(0, 4)}`;
  const vuln: any = await prisma.vulnerability.create({
    data: { cveId: cve, cvss: 9.8, kev, description: 'routes-test fixture', fixedVersion: fixed, aliases: 'openssl' } as any,
  });
  await prisma.software.create({ data: { deviceId, name: 'openssl', version: installed, vendor: 'test' } as any });
  const ev = { software: { name: 'openssl', version: installed } };
  const finding: any = await prisma.finding.create({
    data: {
      tenantId, deviceId, vulnerabilityId: vuln.id, status: 'open', riskScore: risk,
      evidenceJson: (isSqlite() ? JSON.stringify(ev) : ev) as any,
      slaDue: new Date(Date.now() + 86400000),
    } as any,
  });
  return { vuln, finding, cve };
}

async function setSoftware(deviceId: string, version: string) {
  const existing: any = await prisma.software.findFirst({ where: { deviceId, name: 'openssl' } });
  if (existing) await prisma.software.update({ where: { id: existing.id }, data: { version } });
  else await prisma.software.create({ data: { deviceId, name: 'openssl', version, vendor: 'test' } as any });
}

async function cleanup(opts: { deviceId: string; vulnIds?: string[]; policyIds?: string[] }) {
  try { await prisma.software.deleteMany({ where: { deviceId: opts.deviceId } }); } catch {}
  try { await prisma.agent.deleteMany({ where: { deviceId: opts.deviceId } }); } catch {}
  try { await prisma.finding.deleteMany({ where: { deviceId: opts.deviceId } }); } catch {}
  try { await prisma.remediationTask.deleteMany({ where: { deviceId: opts.deviceId } }); } catch {}
  try { await prisma.scan.deleteMany({ where: { deviceId: opts.deviceId } }); } catch {}
  try { await prisma.device.delete({ where: { id: opts.deviceId } }); } catch {}
  for (const v of opts.vulnIds || []) try { await prisma.vulnerability.delete({ where: { id: v } }); } catch {}
  for (const p of opts.policyIds || []) try { await prisma.policy.delete({ where: { id: p } }); } catch {}
}

// Ensure a KEV two-approval governance policy exists. Returns its id plus whether
// this test created it (only owned policies are deleted in cleanup).
async function ensureKevPolicy(): Promise<{ id: string; owned: boolean }> {
  const r = await request(app).post('/api/v1/policies').set('Authorization', admin()).send({
    type: 'auto_remediate',
    name: 'KEV 2-approvals routes-test ' + uid(),
    configJson: { kevRequiresTwoApprovals: true, riskThreshold: 90, requireApproval: true, allowActions: ['pkg_update', 'patch_install'] },
    enabled: true,
  });
  if ([200, 201].includes(r.status) && r.body?.policy?.id) return { id: r.body.policy.id, owned: true };
  const list = await request(app).get('/api/v1/policies?type=auto_remediate').set('Authorization', admin());
  const found = (list.body?.policies || []).find((p: any) => p.configJson?.kevRequiresTwoApprovals === true);
  expect(found?.id).toBeTruthy();
  return { id: found.id, owned: false };
}

describe('remediation routes — approve auth/SoD + result attestation', () => {
  it('happy path: create→approve→schedule→result→verify→rollback', async () => {
        await requireDb('routes');
    const { tenant, dev } = await createDevice('rt-happy-' + uid());
    const { vuln, finding } = await createVulnFinding(dev.id, (tenant as any).id, 'H');
    // Precheck honesty (fix25): dispatch needs fresh agent-reported disk.
    try {
      const diskJson = JSON.stringify({ freeMb: 5000, at: new Date().toISOString() });
      await prisma.agent.upsert({ where: { deviceId: dev.id }, update: { diskJson } as any, create: { deviceId: dev.id, version: 'test', status: 'online', lastHeartbeat: new Date(), diskJson } as any });
    } catch {}
    try {
      const c = await request(app).post('/api/v1/remediations').set('Authorization', op()).send({
        deviceId: dev.id, findingId: finding.id, action: 'pkg_update', params: { pkg: 'openssl', targetVersion: '3.0.14' },
      });
      expect([200, 201].includes(c.status)).toBe(true);
      const taskId = c.body.task.id;
      expect(c.body.task.status).toBe('pending_approval');

      const apr = await request(app).post(`/api/v1/remediations/${taskId}/approve`).set('Authorization', op()).send({});
      expect(apr.status).toBe(200);
      expect(apr.body.task.status).toBe('scheduled');
      expect(apr.body.approvals).toEqual(['test-operator']);

      const sched = await request(app).post(`/api/v1/remediations/${taskId}/schedule`).set('Authorization', op()).send({ windowId: 'immediate', force: true });
      expect([200, 201].includes(sched.status)).toBe(true);
      expect(sched.body.dispatched).toBe(true);

      const res = await request(app).post(`/api/v1/remediations/${taskId}/result`).set('Authorization', op()).send({
        exitCode: 0, stdout: 'upgraded openssl to 3.0.14', attestationSig: 'ed25519:routes-test-agent-sig',
      });
      expect(res.status).toBe(200);
      expect(res.body.task.status).toBe('success');
      // AG-003: a well-formed-but-unverifiable attestationSig is no longer
      // provenance. This post comes from an operator JWT with no device proof,
      // so it is recorded as operator-claimed and carries no signature at all
      // (the server never signs a caller's success). The device-proof half of
      // the contract lives in result-attestation.test.ts.
      expect(res.body.task.resultJson.attestation).toBe('operator-claimed');
      expect(String(res.body.task.resultJson.attestationSig || '')).toBe('');

      await setSoftware(dev.id, '3.0.14');
      const ver = await request(app).post(`/api/v1/remediations/${taskId}/verify`).set('Authorization', op()).send({});
      expect(ver.status).toBe(200);
      expect(ver.body.verified).toBe(true);

      const rb = await request(app).post(`/api/v1/remediations/${taskId}/rollback`).set('Authorization', op()).send({ reason: 'routes-test rollback' });
      expect([200, 201].includes(rb.status)).toBe(true);
      expect(rb.body.task.status).toBe('rolled_back');
      expect(rb.body.rollbackTask).toBeTruthy();
    } finally {
      await cleanup({ deviceId: dev.id, vulnIds: [vuln.id] });
    }
  }, 30000);

  it('approve: anonymous → 401 (never a random approver); spoofed approverId → 409, nothing recorded', async () => {
        await requireDb('routes');
    const { tenant, dev } = await createDevice('rt-auth-' + uid());
    const { vuln, finding } = await createVulnFinding(dev.id, (tenant as any).id, 'A');
    try {
      const c = await request(app).post('/api/v1/remediations').set('Authorization', op()).send({
        deviceId: dev.id, findingId: finding.id, action: 'pkg_update', params: { pkg: 'openssl', targetVersion: '3.0.14' },
      });
      const taskId = c.body.task.id;

      const anon = await request(app).post(`/api/v1/remediations/${taskId}/approve`).send({});
      expect(anon.status).toBe(401);

      const viewer = await request(app).post(`/api/v1/remediations/${taskId}/approve`).set('Authorization', bearer('Viewer')).send({});
      expect(viewer.status).toBe(403);

      // Spoofed identity: JWT says alice, body claims mallory → 409, no approval recorded
      const aliceSub = await ensureTestUser('alice-spoof-' + uid(), 'Operator');
      const spoof = await request(app).post(`/api/v1/remediations/${taskId}/approve`).set('Authorization', op(aliceSub)).send({ approverId: 'mallory' });
      expect(spoof.status).toBe(409);

      // Matching explicit approverId is accepted (dashboard compat)
      const echo = await request(app).post(`/api/v1/remediations/${taskId}/approve`).set('Authorization', op(aliceSub)).send({ approverId: aliceSub });
      expect(echo.status).toBe(200);
      expect(echo.body.approvals).toEqual([aliceSub]);

      // No random apr_xxx identity was ever recorded
      const got = await request(app).get(`/api/v1/remediations/${taskId}`).set('Authorization', op());
      const approvals: string[] = got.body.task?.resultJson?.approvals || [];
      expect(approvals.some((a) => String(a).startsWith('apr_'))).toBe(false);
      expect(approvals).toEqual([aliceSub]);
    } finally {
      await cleanup({ deviceId: dev.id, vulnIds: [vuln.id] });
    }
  });

  it('KEV quorum: same-actor retry is idempotent, distinct second approver schedules', async () => {
        await requireDb('routes');
    const { tenant, dev } = await createDevice('rt-kev-' + uid());
    const { vuln, finding } = await createVulnFinding(dev.id, (tenant as any).id, 'K', { kev: true, risk: 95 });
    const ens = await ensureKevPolicy();
    const aliceSub = await ensureTestUser('alice-rt-' + uid(), 'Operator');
    const bobSub = await ensureTestUser('bob-rt-' + uid(), 'Operator');
    try {
      const c = await request(app).post('/api/v1/remediations').set('Authorization', op()).send({
        deviceId: dev.id, findingId: finding.id, action: 'pkg_update', params: { pkg: 'openssl', targetVersion: '3.0.14' },
      });
      const taskId = c.body.task.id;

      const a1 = await request(app).post(`/api/v1/remediations/${taskId}/approve`).set('Authorization', op(aliceSub)).send({});
      expect(a1.status).toBe(200);
      expect(a1.body.task.status).toBe('pending_approval');
      expect(a1.body.requiresTwo).toBe(true);
      expect(a1.body.approvals).toEqual([aliceSub]);

      // Same actor retry: idempotent, never counts twice toward the quorum
      const dup = await request(app).post(`/api/v1/remediations/${taskId}/approve`).set('Authorization', op(aliceSub)).send({});
      expect(dup.status).toBe(200);
      expect(dup.body.duplicate).toBe(true);
      expect(dup.body.approvals).toEqual([aliceSub]);

      // Distinct second human (own credentials) completes the quorum
      const a2 = await request(app).post(`/api/v1/remediations/${taskId}/approve`).set('Authorization', op(bobSub)).send({});
      expect(a2.status).toBe(200);
      expect(a2.body.task.status).toBe('scheduled');
      expect(a2.body.approvals).toEqual([aliceSub, bobSub]);
    } finally {
      await cleanup({ deviceId: dev.id, vulnIds: [vuln.id] });
    }
  }, 25000); // full 6-step chain on a 100k-audit DB exceeds the 5s default under load

  it('L1: concurrent approvers never lose a quorum vote (optimistic merge)', async () => {
        await requireDb('routes');
    const { tenant, dev } = await createDevice('rt-race-' + uid());
    const vulnIds: string[] = [];
    await ensureKevPolicy();
    try {
      // Several rounds: each fires both human approvals concurrently. The
      // merge loop must converge to [alice, bob] + scheduled every time —
      // the old blind write dropped one vote (quorum stuck at 1/2).
      for (let round = 0; round < 3; round++) {
        // P1 Task 3: the concurrent approvers must be real Users (authRequired
        // reloads the subject to compare its session version before the
        // approval is recorded under that sub).
        const aliceSub = await ensureTestUser(`alice-race-${uid()}`, 'Operator');
        const bobSub = await ensureTestUser(`bob-race-${uid()}`, 'Operator');
        // A FRESH finding per round. This loop used to queue a second task
        // for the same finding while the first was still `scheduled`, which
        // FE-002 now refuses (two open tasks for one finding = two patch
        // attempts on the host). The behaviour under test is the approval
        // merge, not the ability to re-queue an open finding, so the fixture
        // gives each round its own finding and the assertions below are
        // unchanged.
        const { vuln, finding } = await createVulnFinding(dev.id, (tenant as any).id, 'R', { kev: true, risk: 95 });
        vulnIds.push(vuln.id);
        const c = await request(app).post('/api/v1/remediations').set('Authorization', op()).send({
          deviceId: dev.id, findingId: finding.id, action: 'pkg_update', params: { pkg: 'openssl', targetVersion: '3.0.14' },
        });
        expect(c.status).toBe(201);
        const taskId = c.body.task.id;
        const [ra, rb] = await Promise.all([
          request(app).post(`/api/v1/remediations/${taskId}/approve`).set('Authorization', op(aliceSub)).send({}),
          request(app).post(`/api/v1/remediations/${taskId}/approve`).set('Authorization', op(bobSub)).send({}),
        ]);
        expect([ra.status, rb.status].every(s => s === 200)).toBe(true);
        const row: any = await prisma.remediationTask.findUnique({ where: { id: taskId } });
        const approvals: string[] = JSON.parse(String(row.resultJson)).approvals || [];
        expect(approvals).toContain(aliceSub);
        expect(approvals).toContain(bobSub);
        expect(String(row.status)).toBe('scheduled');
      }
    } finally {
      await cleanup({ deviceId: dev.id, vulnIds });
    }
  }, 60000);

  it('result: malformed attestationSig → 400; provenance is honest and the server never signs a success', async () => {
        await requireDb('routes');
    const { tenant, dev } = await createDevice('rt-att-' + uid());
    const { vuln } = await createVulnFinding(dev.id, (tenant as any).id, 'S');
    try {
      const mk = async () => {
        const c = await request(app).post('/api/v1/remediations').set('Authorization', op()).send({
          deviceId: dev.id, action: 'pkg_update', params: { pkg: 'openssl', targetVersion: '3.0.14' },
        });
        const id = c.body.task.id;
        await request(app).post(`/api/v1/remediations/${id}/approve`).set('Authorization', op()).send({});
        await request(app).post(`/api/v1/remediations/${id}/schedule`).set('Authorization', op()).send({ windowId: 'immediate', force: true });
        return id as string;
      };

      const bad1 = await request(app).post(`/api/v1/remediations/${await mk()}/result`).set('Authorization', op()).send({ exitCode: 0, stdout: 'x', attestationSig: 'bogus' });
      expect(bad1.status).toBe(400);
      const bad2 = await request(app).post(`/api/v1/remediations/${await mk()}/result`).set('Authorization', op()).send({ exitCode: 0, stdout: 'x', attestationSig: 'sha256:deadbeef' });
      expect(bad2.status).toBe(400);

      // AG-003: the server-signed fallback is GONE. An operator-posted success is
      // recorded as 'operator-claimed' with no signature at all - the platform
      // never certifies a caller's own success (see result-attestation.test.ts
      // for the device-proof half of the contract).
      const srv = await request(app).post(`/api/v1/remediations/${await mk()}/result`).set('Authorization', op()).send({ exitCode: 0, stdout: 'upgraded' });
      expect(srv.status).toBe(200);
      expect(srv.body.task.resultJson.attestation).toBe('operator-claimed');
      expect(String(srv.body.task.resultJson.attestationSig || '')).toBe('');
      expect(JSON.stringify(srv.body.task.resultJson)).not.toMatch(/"attestation":"server"/);

      // A well-formed but UNVERIFIABLE string is not provenance: it is kept out
      // of the attestation field entirely rather than laundered as 'agent'.
      const ag = await request(app).post(`/api/v1/remediations/${await mk()}/result`).set('Authorization', op()).send({ exitCode: 0, stdout: 'upgraded', attestationSig: 'ed25519:agent-claim-123_ABC' });
      expect(ag.status).toBe(200);
      expect(ag.body.task.resultJson.attestation).toBe('operator-claimed');
      expect(String(ag.body.task.resultJson.attestationSig || '')).toBe('');

      // An operator-posted FAILURE is also operator-claimed: 'none' is reserved
      // for a device report that carried no proof at all.
      const fail = await request(app).post(`/api/v1/remediations/${await mk()}/result`).set('Authorization', op()).send({ exitCode: 1, stdout: 'boom' });
      expect(fail.status).toBe(200);
      expect(fail.body.task.status).toBe('failed');
      expect(fail.body.task.resultJson.attestation).toBe('operator-claimed');
    } finally {
      await cleanup({ deviceId: dev.id, vulnIds: [vuln.id] });
    }
  });
});


describe("POST /api/v1/remediations/:id/reject", () => {
  it("rejects a pending task with reason, terminal state, audit; guards state and role", async () => {
    const { tenant, dev } = await createDevice("rem-reject-" + uid());
    const { vuln } = await createVulnFinding(dev.id, tenant.id, "REJ");
    let task: any;
    try {
      const created = await request(app).post("/api/v1/remediations")
        .set("Authorization", op()).set("Idempotency-Key", "rej-" + uid())
        .send({ deviceId: dev.id, findingId: vuln ? undefined : undefined, action: "pkg_update", params: { pkg: "openssl" } });
      expect(created.status).toBe(201);
      task = created.body.task;
      // Reject without reason -> 400
      const noReason = await request(app).post(`/api/v1/remediations/${task.id}/reject`).set("Authorization", op()).send({});
      expect(noReason.status).toBe(400);
      // Viewer cannot reject
      const viewer = await request(app).post(`/api/v1/remediations/${task.id}/reject`)
        .set("Authorization", bearer("Viewer")).send({ reason: "not needed on this host" });
      expect([401, 403]).toContain(viewer.status);
      // Reject from approved-but-never-dispatched (scheduled, no windowId/result)
      // is safe -> 200 (gate-blocked probes can be cleaned up)
      const approveFirst = await request(app).post(`/api/v1/remediations/${task.id}/approve`).set("Authorization", op()).send({});
      expect(approveFirst.status).toBe(200);
      const early = await request(app).post(`/api/v1/remediations/${task.id}/reject`).set("Authorization", op()).send({ reason: "gate blocked, cleaning up" });
      expect(early.status).toBe(200);
      expect(early.body.task.status).toBe("rejected");
      // A scheduled task that WAS dispatched (windowId + dispatchedAt) still refuses -> 409
      const t1b = await request(app).post("/api/v1/remediations")
        .set("Authorization", op()).set("Idempotency-Key", "rejb-" + uid())
        .send({ deviceId: dev.id, action: "pkg_update", params: { pkg: "openssl" } });
      expect(t1b.status).toBe(201);
      await request(app).post(`/api/v1/remediations/${t1b.body.task.id}/approve`).set("Authorization", op()).send({});
      await prisma.remediationTask.update({
        where: { id: t1b.body.task.id },
        data: { windowId: "immediate", resultJson: JSON.stringify({ dispatchedAt: new Date().toISOString() }) },
      });
      const late = await request(app).post(`/api/v1/remediations/${t1b.body.task.id}/reject`).set("Authorization", op()).send({ reason: "too late" });
      expect(late.status).toBe(409);
      // Second task: happy path
      const t2 = await request(app).post("/api/v1/remediations")
        .set("Authorization", op()).set("Idempotency-Key", "rej2-" + uid())
        .send({ deviceId: dev.id, action: "pkg_update", params: { pkg: "openssl" } });
      expect(t2.status).toBe(201);
      const rej = await request(app).post(`/api/v1/remediations/${t2.body.task.id}/reject`).set("Authorization", op())
        .send({ reason: "Superseded by change window CW-42" });
      expect(rej.status).toBe(200);
      expect(rej.body.task.status).toBe("rejected");
      expect(rej.body.task.resultJson.rejectedBy).toBeTruthy();
      expect(rej.body.task.resultJson.rejectedReason).toBe("Superseded by change window CW-42");
      // Terminal: cannot approve, schedule, or re-reject
      expect((await request(app).post(`/api/v1/remediations/${t2.body.task.id}/approve`).set("Authorization", op()).send({})).status).toBe(409);
      expect((await request(app).post(`/api/v1/remediations/${t2.body.task.id}/reject`).set("Authorization", op()).send({ reason: "again" })).status).toBe(409);
      // Audit chain captured the rejection with reason + actor
      const chain = await request(app).get(`/api/v1/audit?action=remediation.rejected&targetType=remediation`).set("Authorization", admin());
      expect(chain.status).toBe(200);
      const ev = (chain.body.events || []).find((e: any) => e.targetId === t2.body.task.id);
      expect(ev?.afterJson?.reason).toBe("Superseded by change window CW-42");
      expect(ev?.afterJson?.rejectedBy).toBeTruthy();
    } finally {
      await cleanup({ deviceId: dev.id, vulnIds: [vuln.id] });
    }
  });
});


describe("POST /api/v1/remediations/bulk (optimized batch ops)", () => {
  async function mkTask(devId: string, tag: string) {
    const { tenant } = await (async () => { let t = await prisma.tenant.findFirst({ where: { name: "default" } }); if (!t) t = await prisma.tenant.create({ data: { name: "default" } as any }); return { tenant: t }; })();
    const { vuln, finding } = await createVulnFinding(devId, tenant.id, tag);
    const r = await request(app).post("/api/v1/remediations").set("Authorization", op()).set("Idempotency-Key", "blk-" + uid())
      .send({ deviceId: devId, findingId: finding.id, action: "pkg_update", params: { pkg: "openssl", targetVersion: "3.0.14" } });
    expect([200, 201]).toContain(r.status);
    return { task: r.body.task, vuln, finding };
  }

  it("bulk-approves N pending tasks in ONE request; audit chain stays valid", async () => {
    const { tenant, dev } = await createDevice("rem-bulk-" + uid());
    const ids: string[] = [];
    const vulnIds: string[] = [];
    try {
      for (const tag of ["B1", "B2", "B3"]) { const m = await mkTask(dev.id, tag); ids.push(m.task.id); vulnIds.push(m.vuln.id); }
      const r = await request(app).post("/api/v1/remediations/bulk").set("Authorization", op())
        .send({ ids, action: "approve", reason: "bulk test approval" });
      expect(r.status).toBe(200);
      expect(r.body.results.filter((x: any) => x.ok).length).toBe(3);
      for (const id of ids) {
        const t = await prisma.remediationTask.findUnique({ where: { id } });
        expect((t as any).status).toBe("scheduled");
      }
      const au = await request(app).get("/api/v1/audit?action=remediation.approved").set("Authorization", admin());
      const mine = (au.body.events || []).filter((e: any) => ids.includes(e.targetId));
      expect(mine.length).toBe(3);
      // The chain claim belongs on the endpoint that can DECIDE it - see
      // tests/audit-chain-assertions.ts for why, and for the four other suites that
      // asked the LIST endpoint the same unanswerable question.
      await expectAuditChainIntact(
        await verifyEndpoint(admin()),
        'remediation/routes.test.ts: after a batch triage',
      );
      // And the list endpoint keeps the assertion it CAN make.
      expectAuditListScope(
        await request(app).get("/api/v1/audit?limit=50").set("Authorization", admin()),
        'remediation/routes.test.ts: list scope after a batch triage',
      );    } finally {
      await cleanup({ deviceId: dev.id, vulnIds });
    }
  });

  it("bulk-rejects with reason, then bulk-deletes terminal tasks; live states refuse", async () => {
    const { tenant, dev } = await createDevice("rem-bulkdel-" + uid());
    const vulnIds: string[] = [];
    try {
      const m1 = await mkTask(dev.id, "D1"); vulnIds.push(m1.vuln.id);
      const m2 = await mkTask(dev.id, "D2"); vulnIds.push(m2.vuln.id);
      const m3 = await mkTask(dev.id, "D3"); vulnIds.push(m3.vuln.id);
      const rej = await request(app).post("/api/v1/remediations/bulk").set("Authorization", op())
        .send({ ids: [m1.task.id, m2.task.id], action: "reject", reason: "Bulk rejection: superseded by CW-42" });
      expect(rej.status).toBe(200);
      expect(rej.body.results.every((x: any) => x.ok)).toBe(true);
      const t1 = await prisma.remediationTask.findUnique({ where: { id: m1.task.id } });
      expect((t1 as any).status).toBe("rejected");
      expect((t1 as any).resultJson?.rejectedReason || JSON.parse((t1 as any).resultJson || "{}").rejectedReason).toBe("Bulk rejection: superseded by CW-42");
      // approve m3 -> scheduled but DISPATCHED (windowId + dispatchedAt) -> bulk
      // delete must refuse it, delete the two rejected
      await request(app).post(`/api/v1/remediations/${m3.task.id}/approve`).set("Authorization", op()).send({});
      await prisma.remediationTask.update({
        where: { id: m3.task.id },
        data: { windowId: "immediate", resultJson: JSON.stringify({ dispatchedAt: new Date().toISOString() }) },
      });
      const del = await request(app).post("/api/v1/remediations/bulk").set("Authorization", op())
        .send({ ids: [m1.task.id, m2.task.id, m3.task.id], action: "delete" });
      expect(del.status).toBe(200);
      const byId = Object.fromEntries(del.body.results.map((x: any) => [x.id, x]));
      expect(byId[m1.task.id].ok).toBe(true);
      expect(byId[m2.task.id].ok).toBe(true);
      expect(byId[m3.task.id].ok).toBe(false);
      expect(byId[m3.task.id].error).toMatch(/Cannot delete/i);
      expect(await prisma.remediationTask.findUnique({ where: { id: m1.task.id } })).toBeNull();
    } finally {
      await cleanup({ deviceId: dev.id, vulnIds });
    }
  });

  it("bulk guards: role, shape, unknown action", async () => {
    const v = await request(app).post("/api/v1/remediations/bulk").set("Authorization", bearer("Viewer")).send({ ids: ["x"], action: "approve" });
    expect([401, 403]).toContain(v.status);
    expect((await request(app).post("/api/v1/remediations/bulk").set("Authorization", op()).send({ ids: [], action: "approve" })).status).toBe(400);
    expect((await request(app).post("/api/v1/remediations/bulk").set("Authorization", op()).send({ ids: Array.from({ length: 101 }, (_, i) => "id" + i), action: "approve" })).status).toBe(400);
    expect((await request(app).post("/api/v1/remediations/bulk").set("Authorization", op()).send({ ids: ["x"], action: "nuke" })).status).toBe(400);
    expect((await request(app).post("/api/v1/remediations/bulk").set("Authorization", op()).send({ ids: ["nope"], action: "reject", reason: "long enough reason here" })).status).toBe(200);
  });
});

describe("KB catalog stamping + wusa-exit verification", () => {
  const fs = require("node:fs");
  // One resolver for the MSU catalog: under vitest it is the per-run mirror the
  // provisioner staged (VMR_TEST_MSU_ROOT), never the live agent/dist.
  const catalogPath = msuCatalogPath();

  it("stamps msuUrl+sha256 into patch_install params when the KB is catalogued", async () => {
        await requireDb('routes');
    const crypto = require("node:crypto");
    const sha = crypto.createHash("sha256").update("MSU-TEST-BYTES").digest("hex");
    // Save + restore the surrounding catalog (the KB gate reads it live): a
    // fixture write+rm here previously deleted it and broke T05's dispatch.
    const realCatalog = fs.existsSync(catalogPath) ? fs.readFileSync(catalogPath, "utf8") : null;
    fs.writeFileSync(catalogPath, JSON.stringify({ "7777777": { file: "KB7777777.msu", sha256: sha } }));
    const { tenant, dev } = await createDevice("rt-msu-" + uid());
    const { vuln, finding } = await createVulnFinding(dev.id, (tenant as any).id, "M");
    try {
      const c = await request(app).post("/api/v1/remediations").set("Authorization", op()).send({
        deviceId: dev.id, findingId: finding.id, action: "patch_install", params: { kb: "KB7777777" },
      });
      expect(c.status).toBe(201);
      expect(c.body.task.paramsJson.msuUrl).toContain("/api/v1/agent/msu/7777777");
      expect(c.body.task.paramsJson.msuSha256).toBe(sha);
      expect(c.body.task.paramsJson.msuSkipped).toBeUndefined();
    } finally {
      if (realCatalog !== null) fs.writeFileSync(catalogPath, realCatalog);
      else fs.rmSync(catalogPath, { force: true });
      await cleanup({ deviceId: dev.id, vulnIds: [vuln.id] });
    }
  });

  it("does NOT stamp msuUrl when the catalog entry lacks sha256 (agent fail-closes) — records msuSkipped", async () => {
        await requireDb('routes');
    const realCatalog = fs.existsSync(catalogPath) ? fs.readFileSync(catalogPath, "utf8") : null;
    fs.writeFileSync(catalogPath, JSON.stringify({ "8888888": { file: "KB8888888.msu" } }));
    const { tenant, dev } = await createDevice("rt-msu-nosha-" + uid());
    const { vuln, finding } = await createVulnFinding(dev.id, (tenant as any).id, "N");
    try {
      const c = await request(app).post("/api/v1/remediations").set("Authorization", op()).send({
        deviceId: dev.id, findingId: finding.id, action: "patch_install", params: { kb: "KB8888888" },
      });
      expect(c.status).toBe(201);
      expect(c.body.task.paramsJson.msuUrl).toBeUndefined();
      expect(c.body.task.paramsJson.msuSha256).toBeUndefined();
      expect(c.body.task.paramsJson.msuSkipped).toBe("catalog entry missing sha256");
    } finally {
      if (realCatalog !== null) fs.writeFileSync(catalogPath, realCatalog);
      else fs.rmSync(catalogPath, { force: true });
      await cleanup({ deviceId: dev.id, vulnIds: [vuln.id] });
    }
  });

  it("verifies a KB patch_install from the wusa exit code (0 or 3010)", async () => {
        await requireDb('routes');
    const { tenant, dev } = await createDevice("rt-kb-verify-" + uid());
    const { vuln, finding } = await createVulnFinding(dev.id, (tenant as any).id, "V");
    try {
      const c = await request(app).post("/api/v1/remediations").set("Authorization", op()).send({
        deviceId: dev.id, findingId: finding.id, action: "patch_install", params: { kb: "KB4012212" },
      });
      const taskId = c.body.task.id;
      await request(app).post(`/api/v1/remediations/${taskId}/approve`).set("Authorization", op()).send({});
      await request(app).post(`/api/v1/remediations/${taskId}/schedule`).set("Authorization", op()).send({ windowId: "immediate" });
      const good = await request(app).post(`/api/v1/remediations/${taskId}/result`).set("Authorization", op()).send({
        exitCode: 3010, stdout: "wusa: installation complete, reboot required",
      });
      expect(good.status).toBe(200);
      const ver = await request(app).post(`/api/v1/remediations/${taskId}/verify`).set("Authorization", op()).send({});
      expect(ver.status).toBe(200);
      expect(ver.body.verified).toBe(true);
      // Legacy agents report no kbPresent marker — manual verify falls back
      // to the exit code with an explicit kbPresentUnknown flag in evidence.
      expect(ver.body.evidence.method).toBe("wusa-exit-code+kb-present");
      expect(ver.body.evidence.kbPresentUnknown).toBe(true);
    } finally {
      await cleanup({ deviceId: dev.id, vulnIds: [vuln.id] });
    }
  });
});
