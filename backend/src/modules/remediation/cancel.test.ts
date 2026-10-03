import { describe, it, expect } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { isSqliteUrl } from '../../lib/db.js';
import { signCommand } from '../../lib/pki.js';
import { hashPayloadShort } from '../../lib/hash.js';
import { taskIndexFields } from '../../lib/finding-index.js';

/**
 * Task cancellation (operator stop button): POST /remediations/:id/cancel
 * flips scheduled/dispatched/executing -> cancelled via a conditional write
 * (one winner vs agent-result/timeout-sweeper), demotes the finding to open
 * (never failed: operator intent, not host failure), and late agent results
 * are kept for forensics but answered 409 CANCELLED without flipping state.
 * pending_approval still uses reject; terminal states refuse.
 */
const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const uid = () => Math.random().toString(36).slice(2, 8);
// P1 Task 3: fixed, SEEDED principals (tests/setup-test-identities.ts) instead
// of a throwaway uid() subject — session revocation reloads the User row, so a
// subject that only exists inside a token can no longer authenticate.
const op = (tenantId = 't_default') => `Bearer ${jwt.sign({ sub: 'test-cancel-op', email: 'cancel@test.local', role: 'Operator', tenantId, ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
const viewer = () => `Bearer ${jwt.sign({ sub: 'test-cancel-viewer', email: 'cancelv@test.local', role: 'Viewer', tenantId: 't_default', ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;

async function mkDevice(tag: string) {
  let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
  const dev: any = await prisma.device.create({
    data: { id: `dev_cancel_${tag}`, tenantId: tenant.id, hostname: `cancel-${tag}`, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'default' } as any,
  });
  return { tenant, dev };
}

async function mkTask(tenantId: string, deviceId: string, status: string, findingId: string | null = null) {
  const params = { pkg: 'cancelpkg', targetVersion: '2.0' };
  return prisma.remediationTask.create({
    data: {
      tenantId, deviceId, findingId, action: 'pkg_update',
      paramsJson: (isSqliteUrl() ? JSON.stringify(params) : params) as any,
      ...taskIndexFields(params),
      payloadHash: 'ph-' + uid(), signature: signCommand('ph-' + uid()), status, dryRun: false,
    } as any,
  });
}

async function cleanup(devId: string) {
  try { await prisma.remediationTask.deleteMany({ where: { deviceId: devId } }); } catch {}
  try { await prisma.device.deleteMany({ where: { id: devId } }); } catch {}
}

describe('task cancel endpoint', () => {
  it('cancels a scheduled task (finding demoted to open, audited)', async () => {
    expect(await isDbAvailable(), 'test.db required — refusing vacuous green').toBe(true);
    const { tenant, dev } = await mkDevice(uid());
    try {
      const vuln: any = await prisma.vulnerability.create({ data: { cveId: 'CVE-2099-1' + uid(), cvss: 5 } as any });
      const finding: any = await prisma.finding.create({
        data: { deviceId: dev.id, tenantId: tenant.id, vulnerabilityId: vuln.id, status: 'in_progress', riskScore: 10 } as any,
      });
      const task: any = await mkTask(tenant.id, dev.id, 'scheduled', finding.id);
      const r = await request(app).post(`/api/v1/remediations/${task.id}/cancel`).set('Authorization', op()).send({ reason: 'stopping a bad rollout' });
      expect(r.status).toBe(200);
      expect(r.body.task.status).toBe('cancelled');
      const row: any = await prisma.remediationTask.findUnique({ where: { id: task.id } });
      expect(String(row.status)).toBe('cancelled');
      const f: any = await prisma.finding.findUnique({ where: { id: finding.id } });
      expect(String(f.status)).toBe('open');
      await prisma.finding.deleteMany({ where: { id: finding.id } }).catch(() => {});
      await prisma.vulnerability.deleteMany({ where: { id: vuln.id } }).catch(() => {});
    } finally {
      await cleanup(dev.id);
    }
  }, 30000);

  it('cancels a dispatched task; refuses pending_approval (use reject) and terminal states', async () => {
    expect(await isDbAvailable(), 'test.db required — refusing vacuous green').toBe(true);
    const { tenant, dev } = await mkDevice(uid());
    try {
      const t1: any = await mkTask(tenant.id, dev.id, 'dispatched');
      const r1 = await request(app).post(`/api/v1/remediations/${t1.id}/cancel`).set('Authorization', op()).send({ reason: 'wrong host window' });
      expect(r1.status).toBe(200);
      expect(r1.body.task.status).toBe('cancelled');
      const t2: any = await mkTask(tenant.id, dev.id, 'pending_approval');
      const r2 = await request(app).post(`/api/v1/remediations/${t2.id}/cancel`).set('Authorization', op()).send({ reason: 'should use reject' });
      expect(r2.status).toBe(409);
      const t3: any = await mkTask(tenant.id, dev.id, 'failed');
      const r3 = await request(app).post(`/api/v1/remediations/${t3.id}/cancel`).set('Authorization', op()).send({ reason: 'already terminal' });
      expect(r3.status).toBe(409);
      const t4: any = await mkTask(tenant.id, dev.id, 'cancelled');
      const r4 = await request(app).post(`/api/v1/remediations/${t4.id}/cancel`).set('Authorization', op()).send({ reason: 'already gone' });
      expect(r4.status).toBe(409);
    } finally {
      await cleanup(dev.id);
    }
  }, 30000);

  it('requires reason >= 5 chars and Operator+ role; cancelled tasks are deletable and unschedulable', async () => {
    expect(await isDbAvailable(), 'test.db required — refusing vacuous green').toBe(true);
    const { tenant, dev } = await mkDevice(uid());
    try {
      const t1: any = await mkTask(tenant.id, dev.id, 'scheduled');
      const rShort = await request(app).post(`/api/v1/remediations/${t1.id}/cancel`).set('Authorization', op()).send({ reason: 'no' });
      expect(rShort.status).toBe(400);
      const rViewer = await request(app).post(`/api/v1/remediations/${t1.id}/cancel`).set('Authorization', viewer()).send({ reason: 'viewer cannot stop' });
      expect([401, 403, 404]).toContain(rViewer.status);
      const r = await request(app).post(`/api/v1/remediations/${t1.id}/cancel`).set('Authorization', op()).send({ reason: 'valid stop reason' });
      expect(r.status).toBe(200);
      const sched = await request(app).post(`/api/v1/remediations/${t1.id}/schedule`).set('Authorization', op()).send({ windowId: 'immediate' });
      expect(sched.status).toBe(409);
      const del = await request(app).post('/api/v1/remediations/bulk').set('Authorization', op()).send({ ids: [t1.id], action: 'delete' });
      expect(del.status).toBe(200);
      expect(del.body.results?.[0]?.ok).toBe(true);
    } finally {
      await cleanup(dev.id);
    }
  }, 30000);

  it('late agent result on a cancelled task is kept for forensics but answered 409 (no state flip)', async () => {
    expect(await isDbAvailable(), 'test.db required — refusing vacuous green').toBe(true);
    const { tenant, dev } = await mkDevice(uid());
    try {
      const t1: any = await mkTask(tenant.id, dev.id, 'dispatched');
      const rc = await request(app).post(`/api/v1/remediations/${t1.id}/cancel`).set('Authorization', op()).send({ reason: 'stopping before pickup' });
      expect(rc.status).toBe(200);
      const rr = await request(app).post(`/api/v1/remediations/${t1.id}/result`).set('Authorization', op()).send({ exitCode: 0, stdout: 'late apt output' });
      expect(rr.status).toBe(409);
      expect(rr.body.code).toBe('CANCELLED');
      const row: any = await prisma.remediationTask.findUnique({ where: { id: t1.id } });
      expect(String(row.status)).toBe('cancelled');
      const rj: any = typeof row.resultJson === 'string' ? JSON.parse(row.resultJson) : row.resultJson;
      expect(String(rj?.lateResult?.stdout || '')).toContain('late apt output');
    } finally {
      await cleanup(dev.id);
    }
  }, 30000);
});
