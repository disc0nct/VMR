import { describe, it, expect } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import crypto from 'node:crypto';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';

/**
 * F3 task-level retry: terminal `failed` tasks with retryable outcomes
 * (TOOL_MISSING, generic failures, precheck failures) can be re-queued
 * without manual re-creation. Retry CLONES into a fresh pending_approval
 * task (terminal rows stay terminal — the schedule guard forbids reuse);
 * NOT_APPLICABLE is excluded (re-dispatching a build-mismatched KB is
 * doomed — pick a build-accurate KB instead).
 */
const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const op = () => `Bearer ${jwt.sign({ sub: 'test-operator', email: 'op@test.local', role: 'Operator', tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
const uid = () => Math.random().toString(36).slice(2, 8);

async function mkFailedTask(deviceId: string, tenantId: string, errorCode: string | null, action = 'pkg_update', params: any = { pkg: 'retry-pkg' }) {
  const isSqlite = (process.env.DATABASE_URL || '').startsWith('file:');
  const payloadHash = 'sha256:' + crypto.createHash('sha256').update(JSON.stringify(params)).digest('hex').slice(0, 16);
  const { signCommand } = await import('../../lib/pki.js');
  return prisma.remediationTask.create({
    data: {
      tenantId, deviceId, action,
      paramsJson: (isSqlite ? JSON.stringify(params) : params) as any,
      payloadHash, signature: signCommand(payloadHash), status: 'failed', dryRun: false,
      resultJson: (isSqlite ? JSON.stringify({ exitCode: 1, ...(errorCode ? { errorCode } : {}) }) : { exitCode: 1, ...(errorCode ? { errorCode } : {}) }) as any,
    } as any,
  });
}

describe('POST /remediations/:id/retry', () => {
  it('clones a TOOL_MISSING failure into a fresh pending_approval task', async () => {
        await requireDb('retry');
    let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
    const tag = uid();
    const dev: any = await prisma.device.create({
      data: { id: 'dev_retry_' + tag, tenantId: tenant.id, hostname: 'retry-' + tag, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'lab' } as any,
    });
    try {
      const failed = await mkFailedTask(dev.id, tenant.id, 'TOOL_MISSING');
      const r = await request(app).post(`/api/v1/remediations/${failed.id}/retry`).set('Authorization', op()).send({});
      expect(r.status).toBe(201);
      expect(r.body.task.id).not.toBe(failed.id);
      expect(r.body.task.status).toBe('pending_approval');
      expect(r.body.task.action).toBe('pkg_update');
      expect(r.body.retryOf).toBe(failed.id);
      const orig: any = await prisma.remediationTask.findUnique({ where: { id: failed.id } });
      expect(orig.status).toBe('failed');
    } finally {
      try { await prisma.remediationTask.deleteMany({ where: { deviceId: dev.id } }); } catch {}
      try { await prisma.agent.deleteMany({ where: { deviceId: dev.id } }); } catch {}
      try { await prisma.scan.deleteMany({ where: { deviceId: dev.id } }); } catch {}
      try { await prisma.device.delete({ where: { id: dev.id } }); } catch {}
    }
  });

  it('refuses non-failed tasks and NOT_APPLICABLE failures', async () => {
        await requireDb('retry');
    let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
    const tag = uid();
    const dev: any = await prisma.device.create({
      data: { id: 'dev_retry2_' + tag, tenantId: tenant.id, hostname: 'retry2-' + tag, os: 'Windows', osVersion: '10.0.19045', arch: 'x64', criticality: 2, group: 'lab' } as any,
    });
    try {
      const na = await mkFailedTask(dev.id, tenant.id, 'NOT_APPLICABLE', 'patch_install', { kb: 'KB000000' });
      const r1 = await request(app).post(`/api/v1/remediations/${na.id}/retry`).set('Authorization', op()).send({});
      expect(r1.status).toBe(409);
      expect(r1.body.code).toBe('NOT_APPLICABLE');
      const pending = await mkFailedTask(dev.id, tenant.id, null);
      await prisma.remediationTask.update({ where: { id: pending.id }, data: { status: 'pending_approval' } });
      const r2 = await request(app).post(`/api/v1/remediations/${pending.id}/retry`).set('Authorization', op()).send({});
      expect(r2.status).toBe(409);
    } finally {
      try { await prisma.remediationTask.deleteMany({ where: { deviceId: dev.id } }); } catch {}
      try { await prisma.agent.deleteMany({ where: { deviceId: dev.id } }); } catch {}
      try { await prisma.scan.deleteMany({ where: { deviceId: dev.id } }); } catch {}
      try { await prisma.device.delete({ where: { id: dev.id } }); } catch {}
    }
  });

  it('404s unknown tasks', async () => {
    const r = await request(app).post('/api/v1/remediations/t_nope_xyz/retry').set('Authorization', op()).send({});
    expect(r.status).toBe(404);
  });
});
