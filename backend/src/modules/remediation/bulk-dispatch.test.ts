import { describe, it, expect } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';

/**
 * Bulk dispatch (fleet remediation at scale): POST /remediations/bulk with
 * action=dispatch drives each id through dispatchTaskCore. Per-item verdicts
 * distinguish dispatched / busy-retryable (mutex/window/rate-limit, row
 * stays scheduled) / refused (terminal or gate).
 */
const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const uid = () => Math.random().toString(36).slice(2, 8);
const op = (sub?: string) => {
  const s = sub || 'test-bd-op';
  return `Bearer ${jwt.sign({ sub: s, email: `${s}@test.local`, role: 'Operator', tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
};
const viewer = () => `Bearer ${jwt.sign({ sub: 'test-bd-v', email: 'bdv@test.local', role: 'Viewer', tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;

async function mkDevice(tag: string) {
  let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
  const dev: any = await prisma.device.create({
    data: { id: `dev_bd_${tag}`, tenantId: tenant.id, hostname: `bd-${tag}`, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'default' } as any,
  });
  return { tenant, dev };
}

async function mkScheduled(deviceId: string, pkg: string) {
  const c = await request(app).post('/api/v1/remediations').set('Authorization', op()).send({
    deviceId, action: 'pkg_update', params: { pkg, targetVersion: '9.9' },
  });
  expect(c.status).toBe(201);
  const a = await request(app).post(`/api/v1/remediations/${c.body.task.id}/approve`).set('Authorization', op()).send({});
  expect(a.status).toBe(200);
  return c.body.task.id as string;
}

async function cleanup(devId: string) {
  try { await prisma.remediationTask.deleteMany({ where: { deviceId: devId } }); } catch {}
  try { await prisma.device.deleteMany({ where: { id: devId } }); } catch {}
}

describe('bulk dispatch', () => {
  it('Viewer is refused (403); bad action is 400', async () => {
    expect(await isDbAvailable(), 'test.db required').toBe(true);
    const r = await request(app).post('/api/v1/remediations/bulk').set('Authorization', viewer()).send({ ids: ['x'], action: 'dispatch' });
    expect(r.status).toBe(403);
    const bad = await request(app).post('/api/v1/remediations/bulk').set('Authorization', op()).send({ ids: ['x'], action: 'warp' });
    expect(bad.status).toBe(400);
  }, 30000);

  it('dispatches a scheduled task; refuses terminal rows with codes', async () => {
    expect(await isDbAvailable(), 'test.db required').toBe(true);
    const { dev } = await mkDevice(uid());
    try {
      const okId = await mkScheduled(dev.id, 'bdpkg-ok');
      const deadId = await mkScheduled(dev.id, 'bdpkg-dead');
      // park one row terminal via reject (pending_approval would also do — rejected is terminal)
      const rej = await request(app).post(`/api/v1/remediations/${deadId}/reject`).set('Authorization', op()).send({ reason: 'doomed for test' });
      expect(rej.status).toBe(200);
      const r = await request(app).post('/api/v1/remediations/bulk').set('Authorization', op()).send({ ids: [okId, deadId, 't_missing'], action: 'dispatch', force: true });
      expect(r.status).toBe(200);
      const byId: any = Object.fromEntries((r.body.results || []).map((x: any) => [x.id, x]));
      expect(byId[okId].ok).toBe(true);
      expect(byId[okId].status).toBe('dispatched');
      expect(byId[deadId].ok).toBe(false);
      expect(byId[deadId].code).toBe('CONFLICT');
      expect(byId['t_missing'].ok).toBe(false);
      expect(r.body.ok).toBe(1);
    } finally {
      await cleanup(dev.id);
    }
  }, 60000);

  it('second same-host dispatch reports busy (pkg mutex), row stays scheduled', async () => {
    expect(await isDbAvailable(), 'test.db required').toBe(true);
    const { dev } = await mkDevice(uid());
    try {
      const id1 = await mkScheduled(dev.id, 'bdpkg-busy-1');
      const id2 = await mkScheduled(dev.id, 'bdpkg-busy-2');
      const r = await request(app).post('/api/v1/remediations/bulk').set('Authorization', op()).send({ ids: [id1, id2], action: 'dispatch', force: true });
      expect(r.status).toBe(200);
      const byId: any = Object.fromEntries((r.body.results || []).map((x: any) => [x.id, x]));
      const first = byId[id1];
      const second = byId[id2];
      expect(first.ok).toBe(true);
      expect(second.ok).toBe(false);
      expect(second.busy).toBe(true);
      expect(second.code).toBe('PACKAGE_OP_BUSY');
      // loser row untouched — still scheduled for the next tick/batch
      const row: any = await prisma.remediationTask.findUnique({ where: { id: id2 } });
      expect(String(row.status)).toBe('scheduled');
      expect(r.body.busy).toBe(1);
    } finally {
      await cleanup(dev.id);
    }
  }, 60000);
});
