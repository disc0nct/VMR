import { describe, it, expect } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { remediationRouter } from './routes.js';

// Locks the remediation error response shapes: every error keeps the legacy
// { error: string } field (existing clients/tests) and gains a stable code.

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
function bearer(role: string, sub?: string) {
  const s = sub || ('test-' + role.toLowerCase());
  const token = jwt.sign({ sub: s, email: `${s}@test.local`, role, tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' });
  return `Bearer ${token}`;
}
const op = (sub?: string) => bearer('Operator', sub);
const uid = () => Math.random().toString(36).slice(2, 8);

function expectErrorShape(res: any, status: number, code: string) {
  expect(res.status).toBe(status);
  expect(typeof res.body?.error).toBe('string');
  expect(res.body.error.length).toBeGreaterThan(0);
  expect(res.body.code).toBe(code);
}

function scrubMemory(ids: string[]) {
  try {
    const mem: any[] = (remediationRouter as any).memoryTasks || [];
    (remediationRouter as any).memoryTasks = mem.filter((t: any) => !ids.includes(t.id));
  } catch {}
}

async function cleanupTasks(ids: string[], deviceId?: string) {
  scrubMemory(ids);
  try {
    if (await isDbAvailable()) {
      if (ids.length) await prisma.remediationTask.deleteMany({ where: { id: { in: ids } } });
      if (deviceId) await prisma.device.delete({ where: { id: deviceId } });
    }
  } catch {}
}

// Real device row when the DB is up (the /result agent gate resolves the
// task to a device); a synthetic id is fine for the memory fallback.
async function ensureDevice(tag: string): Promise<string> {
  if (await isDbAvailable()) {
    let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
    const dev: any = await prisma.device.create({
      data: { id: 'dev_shape_' + uid(), tenantId: tenant.id, hostname: `shape-${tag}-` + uid(), os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'servers' } as any,
    });
    return dev.id;
  }
  return 'dev_shape_' + uid();
}

describe('remediation error shapes (legacy { error } + taxonomy code)', () => {
  it('create with an invalid body -> 400 VALIDATION', async () => {
    const r = await request(app).post('/api/v1/remediations').set('Authorization', op()).send({});
    expectErrorShape(r, 400, 'VALIDATION');
    expect(r.body.error).toContain('deviceId');
  });

  it('approve unknown id -> 404 NOT_FOUND', async () => {
    const r = await request(app).post('/api/v1/remediations/shape-missing-' + uid() + '/approve').set('Authorization', op()).send({});
    expectErrorShape(r, 404, 'NOT_FOUND');
  });

  it('approve twice -> second is 409 CONFLICT', async () => {
    const deviceId = await ensureDevice('approve409');
    const ids: string[] = [];
    try {
      const c = await request(app).post('/api/v1/remediations').set('Authorization', op()).send({
        deviceId, action: 'pkg_update', params: { pkg: 'openssl', targetVersion: '3.0.14' },
      });
      expect([200, 201].includes(c.status)).toBe(true);
      const taskId = c.body.task.id;
      ids.push(taskId);
      const first = await request(app).post(`/api/v1/remediations/${taskId}/approve`).set('Authorization', op()).send({});
      expect(first.status).toBe(200);
      const second = await request(app).post(`/api/v1/remediations/${taskId}/approve`).set('Authorization', op()).send({});
      expectErrorShape(second, 409, 'CONFLICT');
      expect(second.body.error).toContain('Cannot approve from scheduled');
    } finally {
      await cleanupTasks(ids, deviceId);
    }
  });

  it('rollback of system_reboot -> 422 with code', async () => {
    const deviceId = await ensureDevice('rollback422');
    const ids: string[] = [];
    try {
      const c = await request(app).post('/api/v1/remediations').set('Authorization', op()).send({
        deviceId, action: 'system_reboot', params: {},
      });
      expect([200, 201].includes(c.status)).toBe(true);
      const taskId = c.body.task.id;
      ids.push(taskId);
      const apr = await request(app).post(`/api/v1/remediations/${taskId}/approve`).set('Authorization', op()).send({});
      expect(apr.status).toBe(200);
      const sched = await request(app).post(`/api/v1/remediations/${taskId}/schedule`).set('Authorization', op()).send({ windowId: 'immediate', force: true });
      expect([200, 201].includes(sched.status)).toBe(true);
      const done = await request(app).post(`/api/v1/remediations/${taskId}/result`).set('Authorization', op()).send({ exitCode: 0, stdout: 'rebooted' });
      expect(done.status).toBe(200);
      const rb = await request(app).post(`/api/v1/remediations/${taskId}/rollback`).set('Authorization', op()).send({ reason: 'shape test rollback' });
      expectErrorShape(rb, 422, 'PRECHECK_FAILED');
      expect(rb.body.error).toContain('no automated inverse');
    } finally {
      await cleanupTasks(ids, deviceId);
    }
  }, 30000);

  it('breaker reset as non-admin -> 403 FORBIDDEN', async () => {
    const r = await request(app).post('/api/v1/remediations/breaker/reset').set('Authorization', op()).send({});
    expectErrorShape(r, 403, 'FORBIDDEN');
    expect(r.body.error).toBe('Forbidden: SuperAdmin required');
  });
});
