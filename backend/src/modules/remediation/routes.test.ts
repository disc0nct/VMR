import { describe, it, expect } from "vitest";
import request from "supertest";
import jwt from "jsonwebtoken";
import { app } from "../../main.js";
import { prisma, isDbAvailable } from "../../lib/prisma.js";

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
function bearer(role: string, sub?: string) {
  const s = sub || ('test-' + role.toLowerCase());
  const token = jwt.sign({ sub: s, email: `${s}@test.local`, role, tenantId: 't_default' }, JWT_SECRET, { expiresIn: '1h' });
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
    if (!(await isDbAvailable())) return;
    const { tenant, dev } = await createDevice('rt-happy-' + uid());
    const { vuln, finding } = await createVulnFinding(dev.id, (tenant as any).id, 'H');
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
      expect(res.body.task.resultJson.attestation).toBe('agent');
      expect(res.body.task.resultJson.attestationSig).toBe('ed25519:routes-test-agent-sig');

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
  });

  it('approve: anonymous → 401 (never a random approver); spoofed approverId → 409, nothing recorded', async () => {
    if (!(await isDbAvailable())) return;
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
      const aliceSub = 'alice-spoof-' + uid();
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
    if (!(await isDbAvailable())) return;
    const { tenant, dev } = await createDevice('rt-kev-' + uid());
    const { vuln, finding } = await createVulnFinding(dev.id, (tenant as any).id, 'K', { kev: true, risk: 95 });
    const ens = await ensureKevPolicy();
    const aliceSub = 'alice-rt-' + uid();
    const bobSub = 'bob-rt-' + uid();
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
      await cleanup({ deviceId: dev.id, vulnIds: [vuln.id], policyIds: ens.owned ? [ens.id] : [] });
    }
  });

  it('result: malformed attestationSig → 400; empty → server-signed fallback; provenance recorded', async () => {
    if (!(await isDbAvailable())) return;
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

      // Empty sig on success → server-signed fallback, provenance 'server'
      const srv = await request(app).post(`/api/v1/remediations/${await mk()}/result`).set('Authorization', op()).send({ exitCode: 0, stdout: 'upgraded' });
      expect(srv.status).toBe(200);
      expect(srv.body.task.resultJson.attestation).toBe('server');
      expect(String(srv.body.task.resultJson.attestationSig)).toMatch(/^ed25519:/);

      // Well-formed agent sig → provenance 'agent', sig preserved verbatim
      const ag = await request(app).post(`/api/v1/remediations/${await mk()}/result`).set('Authorization', op()).send({ exitCode: 0, stdout: 'upgraded', attestationSig: 'ed25519:agent-claim-123_ABC' });
      expect(ag.status).toBe(200);
      expect(ag.body.task.resultJson.attestation).toBe('agent');
      expect(ag.body.task.resultJson.attestationSig).toBe('ed25519:agent-claim-123_ABC');

      // Failed result with no sig → 'none'
      const fail = await request(app).post(`/api/v1/remediations/${await mk()}/result`).set('Authorization', op()).send({ exitCode: 1, stdout: 'boom' });
      expect(fail.status).toBe(200);
      expect(fail.body.task.status).toBe('failed');
      expect(fail.body.task.resultJson.attestation).toBe('none');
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
      // Reject from non-pending -> 409 (transition first)
      const approveFirst = await request(app).post(`/api/v1/remediations/${task.id}/approve`).set("Authorization", op()).send({});
      expect(approveFirst.status).toBe(200);
      const late = await request(app).post(`/api/v1/remediations/${task.id}/reject`).set("Authorization", op()).send({ reason: "too late" });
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
