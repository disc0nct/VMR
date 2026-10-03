import { describe, it, expect } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { wasNeverDispatched } from './routes.js';
import { requireDb } from '../../../tests/require-db.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const op = () => `Bearer ${jwt.sign({ sub: 'test-operator', email: 'op@test.local', role: 'Operator', tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
const admin = () => `Bearer ${jwt.sign({ sub: 'test-admin', email: 'sa@test.local', role: 'SuperAdmin', tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
const uid = () => Math.random().toString(36).slice(2, 8);

async function setup() {
  let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
  const dev: any = await prisma.device.create({
    data: { id: 'dev_rej_' + uid(), tenantId: tenant.id, hostname: 'rej-' + uid(), os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'servers' } as any,
  });
  return { tenant, dev };
}

async function cleanup(deviceId: string) {
  try { await prisma.remediationTask.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.agent.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.scan.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.device.delete({ where: { id: deviceId } }); } catch {}
}

async function mkPending(deviceId: string) {
  const c = await request(app).post('/api/v1/remediations').set('Authorization', op()).send({
    deviceId, action: 'pkg_update', params: { pkg: 'rej-probe', targetVersion: '1.0' },
  });
  expect(c.status).toBe(201);
  return c.body.task.id as string;
}

async function approveToScheduled(taskId: string) {
  const a = await request(app).post(`/api/v1/remediations/${taskId}/approve`).set('Authorization', op()).send({});
  expect(a.status).toBe(200);
  expect(a.body.task.status).toBe('scheduled');
}

describe('Reject/delete from scheduled (never-dispatched only)', () => {
  it('unit: wasNeverDispatched distinguishes queue vs live', () => {
    expect(wasNeverDispatched({ status: 'scheduled', windowId: null, resultJson: null })).toBe(true);
    expect(wasNeverDispatched({ status: 'scheduled', windowId: null, resultJson: '{}' })).toBe(true);
    expect(wasNeverDispatched({ status: 'scheduled', windowId: 'immediate', resultJson: null })).toBe(false);
    expect(wasNeverDispatched({ status: 'scheduled', windowId: null, resultJson: JSON.stringify({ dispatchedAt: new Date().toISOString() }) })).toBe(false);
    expect(wasNeverDispatched({ status: 'scheduled', windowId: null, resultJson: JSON.stringify({ exitCode: 0 }) })).toBe(false);
    expect(wasNeverDispatched({ status: 'scheduled', windowId: null, resultJson: JSON.stringify({ awxJobId: 42 }) })).toBe(false);
  });

  it('allows reject on scheduled-never-dispatched, then terminal', async () => {
        await requireDb('reject-scheduled');
    const { dev } = await setup();
    try {
      const id = await mkPending(dev.id);
      await approveToScheduled(id);
      const rej = await request(app).post(`/api/v1/remediations/${id}/reject`).set('Authorization', op()).send({ reason: 'superseded by CW-99, never dispatched' });
      expect(rej.status).toBe(200);
      expect(rej.body.task.status).toBe('rejected');
      // Re-reject stays 409 (terminal)
      const again = await request(app).post(`/api/v1/remediations/${id}/reject`).set('Authorization', op()).send({ reason: 'again!' });
      expect(again.status).toBe(409);
    } finally {
      await cleanup(dev.id);
    }
  });

  it('allows delete on scheduled-never-dispatched', async () => {
        await requireDb('reject-scheduled');
    const { dev } = await setup();
    try {
      const id = await mkPending(dev.id);
      await approveToScheduled(id);
      const del = await request(app).post('/api/v1/remediations/bulk').set('Authorization', op()).send({ ids: [id], action: 'delete' });
      expect(del.status).toBe(200);
      expect(del.body.results[0].ok).toBe(true);
      expect(await prisma.remediationTask.findUnique({ where: { id } })).toBeNull();
    } finally {
      await cleanup(dev.id);
    }
  });

  it('keeps 409 for scheduled-dispatched (windowId/result present) and for dispatched', async () => {
        await requireDb('reject-scheduled');
    const { dev } = await setup();
    try {
      const id = await mkPending(dev.id);
      await approveToScheduled(id);
      // Simulate a dispatch: schedule sets windowId + dispatched status
      const s = await request(app).post(`/api/v1/remediations/${id}/schedule`).set('Authorization', op()).send({ windowId: 'immediate', force: true });
      expect([200].includes(s.status)).toBe(true);
      expect(s.body.task.status).toBe('dispatched');
      const rej = await request(app).post(`/api/v1/remediations/${id}/reject`).set('Authorization', op()).send({ reason: 'too late, already live' });
      expect(rej.status).toBe(409);
      // Manually craft a scheduled task with dispatchedAt to prove the guard (never-dispatched check)
      const id2 = await mkPending(dev.id);
      await approveToScheduled(id2);
      await prisma.remediationTask.update({ where: { id: id2 }, data: { resultJson: JSON.stringify({ dispatchedAt: new Date().toISOString() }) } as any });
      const rej2 = await request(app).post(`/api/v1/remediations/${id2}/reject`).set('Authorization', op()).send({ reason: 'dispatched marker present' });
      expect(rej2.status).toBe(409);
      void admin;
    } finally {
      await cleanup(dev.id);
    }
  });
});
