import { describe, it, expect } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const op = () => `Bearer ${jwt.sign({ sub: 'test-operator', email: 'operator@test.local', role: 'Operator', tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
const uid = () => Math.random().toString(36).slice(2, 8);

async function ensureDevice(tag: string) {
  let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
  const dev: any = await prisma.device.create({
    data: { id: 'dev_su_' + tag + '_' + uid(), tenantId: tenant.id, hostname: 'su-' + tag, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'servers' } as any,
  });
  return dev.id;
}

async function cleanupTasks(ids: string[], deviceId?: string) {
  try { await prisma.remediationTask.deleteMany({ where: { id: { in: ids } } }); } catch {}
  try { await prisma.agent.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.scan.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.finding.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.software.deleteMany({ where: { deviceId } }); } catch {}
  if (deviceId) { try { await prisma.device.delete({ where: { id: deviceId } }); } catch {} }
}

// self_update fleet rollout (v2): the agent already executes self_update
// (download + sha-verify + staged swap), but the create allow-list rejected
// the action, so rollout was impossible through the audited pipeline.
describe('self_update task creation (fleet rollout)', () => {
  it('creates a self_update task with binaryUrl + binarySha256', { timeout: 60000 }, async () => {
        await requireDb('self-update');
    const deviceId = await ensureDevice('create');
    const ids: string[] = [];
    try {
      const c = await request(app).post('/api/v1/remediations').set('Authorization', op()).send({
        deviceId, action: 'self_update',
        params: { binaryUrl: 'http://vmr:3001/api/v1/agent/download/vmr-agent-linux-amd64', binarySha256: 'a'.repeat(64), reason: 'fleet rollout' },
      });
      expect(c.status).toBe(201);
      ids.push(c.body.task.id);
      expect(c.body.task.status).toBe('pending_approval');
    } finally {
      await cleanupTasks(ids, deviceId);
    }
  });

  it('rejects self_update without binaryUrl/binarySha256 (agent would refuse)', { timeout: 60000 }, async () => {
        await requireDb('self-update');
    const deviceId = await ensureDevice('noval');
    try {
      const c = await request(app).post('/api/v1/remediations').set('Authorization', op()).send({
        deviceId, action: 'self_update', params: { reason: 'missing url' },
      });
      expect(c.status).toBe(400);
    } finally {
      await cleanupTasks([], deviceId);
    }
  });
});

// self_update verify gap: these tasks carry no findingId, so the verify
// endpoint used to fail them with method=no-finding even when the rollout
// genuinely succeeded. Device-truth (agent version carries the rolled-out
// build hash + exit 0) now verifies them.
describe('self_update verify (no-finding gap)', () => {
  const SHA = 'b'.repeat(64); // sha12 = bbbbbbbbbbbb
  const GOOD_VERSION = '0.2.0+bbbbbbbbbbbb';

  async function driveToSuccess(deviceId: string, sha: string) {
    const c = await request(app).post('/api/v1/remediations').set('Authorization', op()).send({
      deviceId, action: 'self_update',
      params: { binaryUrl: 'http://vmr:3001/api/v1/agent/download/vmr-agent-linux-amd64', binarySha256: sha, reason: 'verify gap test' },
    });
    expect(c.status).toBe(201);
    const taskId = c.body.task.id as string;
    expect(await request(app).post(`/api/v1/remediations/${taskId}/approve`).set('Authorization', op()).send({})).toMatchObject({ status: 200 });
    const sched = await request(app).post(`/api/v1/remediations/${taskId}/schedule`).set('Authorization', op()).send({ windowId: 'immediate', force: true });
    expect([200, 201]).toContain(sched.status);
    const res = await request(app).post(`/api/v1/remediations/${taskId}/result`).set('Authorization', op()).send({
      exitCode: 0, stdout: 'self_update staged ok',
    });
    expect(res.status).toBe(200);
    expect(res.body.task.status).toBe('success');
    return taskId;
  }

  it('verifies when exit 0 and agent version carries the rolled-out hash', { timeout: 60000 }, async () => {
        await requireDb('self-update');
    const deviceId = await ensureDevice('verifyok');
    let taskId = '';
    try {
      await prisma.agent.upsert({
        where: { deviceId }, create: { deviceId, version: GOOD_VERSION } as any, update: { version: GOOD_VERSION },
      });
      taskId = await driveToSuccess(deviceId, SHA);
      const ver = await request(app).post(`/api/v1/remediations/${taskId}/verify`).set('Authorization', op()).send({});
      expect(ver.status).toBe(200);
      expect(ver.body.verified).toBe(true);
      expect(ver.body.evidence.method).toBe('agent-version+exit-code');
      const t = await prisma.remediationTask.findUnique({ where: { id: taskId } });
      expect((t as any)?.status).toBe('verified');
    } finally {
      await cleanupTasks(taskId ? [taskId] : [], deviceId);
    }
  });

  it('stays failed when the agent never picked up the new build', { timeout: 60000 }, async () => {
        await requireDb('self-update');
    const deviceId = await ensureDevice('verifyno');
    let taskId = '';
    try {
      await prisma.agent.upsert({
        where: { deviceId }, create: { deviceId, version: '0.1.0+aaaaaaaaaaaa' } as any, update: { version: '0.1.0+aaaaaaaaaaaa' },
      });
      taskId = await driveToSuccess(deviceId, SHA);
      const ver = await request(app).post(`/api/v1/remediations/${taskId}/verify`).set('Authorization', op()).send({});
      expect(ver.status).toBe(200);
      expect(ver.body.verified).toBe(false);
      const t = await prisma.remediationTask.findUnique({ where: { id: taskId } });
      expect((t as any)?.status).toBe('failed');
    } finally {
      await cleanupTasks(taskId ? [taskId] : [], deviceId);
    }
  });
});
