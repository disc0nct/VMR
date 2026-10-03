import { describe, it, expect } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';

/**
 * F1 pre-approval readiness preview: approving a task runs the schedule-time
 * gates in dry-run advisory mode and returns gatePreview — so two humans
 * never approve a task that is doomed at dispatch (live E2E: approved KB +
 * manager-less pkg_update tasks that could only fail at schedule). Advisory
 * only: preview NEVER blocks approval (host state may change before dispatch).
 */
const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const op = () => `Bearer ${jwt.sign({ sub: 'test-operator', email: 'op@test.local', role: 'Operator', tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
const uid = () => Math.random().toString(36).slice(2, 8);

async function mkPending(deviceId: string, action: string, params: any) {
  const c = await request(app).post('/api/v1/remediations').set('Authorization', op()).send({ deviceId, action, params });
  expect(c.status).toBe(201);
  return c.body.task.id as string;
}

async function setupDevice(os: string, managers: Record<string, boolean> | null) {
  let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
  const tag = uid();
  const dev: any = await prisma.device.create({
    data: { id: 'dev_gprev_' + tag, tenantId: tenant.id, hostname: 'gprev-' + tag, os, osVersion: '22.04', arch: 'x64', criticality: 2, group: 'lab' } as any,
  });
  if (managers) {
    await prisma.agent.create({ data: { deviceId: dev.id, version: '0.1.0', status: 'active' } as any });
    await prisma.agent.update({ where: { deviceId: dev.id }, data: { managersJson: JSON.stringify(managers) } as any });
  }
  return dev;
}

async function cleanup(deviceId: string) {
  try { await prisma.remediationTask.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.agent.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.scan.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.device.delete({ where: { id: deviceId } }); } catch {}
}

describe('approve gatePreview (advisory)', () => {
  it('pkg_update on unknown Linux host previews managers ok, kb null', async () => {
        await requireDb('approve-gate-preview');
    const dev = await setupDevice('Linux', null);
    try {
      const id = await mkPending(dev.id, 'pkg_update', { pkg: 'gprev-pkg', targetVersion: '1.0' });
      const r = await request(app).post(`/api/v1/remediations/${id}/approve`).set('Authorization', op()).send({});
      expect(r.status).toBe(200);
      expect(r.body.gatePreview).toBeDefined();
      expect(r.body.gatePreview.managers.ok).toBe(true);
      expect(r.body.gatePreview.kb).toBeNull();
    } finally {
      await cleanup(dev.id);
    }
  });

  it('pkg_update on manager-less Windows host previews managers blocked (approval still granted)', async () => {
        await requireDb('approve-gate-preview');
    const dev = await setupDevice('Windows', { winget: false, choco: false });
    try {
      const id = await mkPending(dev.id, 'pkg_update', { pkg: 'gprev-pkg', targetVersion: '1.0' });
      const r = await request(app).post(`/api/v1/remediations/${id}/approve`).set('Authorization', op()).send({});
      expect(r.status).toBe(200);
      expect(r.body.task.status).toMatch(/pending_approval|scheduled/);
      expect(r.body.gatePreview.managers.ok).toBe(false);
      expect(String(r.body.gatePreview.managers.reason || '')).toMatch(/winget|choco/i);
    } finally {
      await cleanup(dev.id);
    }
  });

  it('patch_install with uncatalogued KB previews kb blocked', async () => {
        await requireDb('approve-gate-preview');
    const dev = await setupDevice('Windows', null);
    try {
      const id = await mkPending(dev.id, 'patch_install', { kb: 'KB000000' });
      const r = await request(app).post(`/api/v1/remediations/${id}/approve`).set('Authorization', op()).send({});
      expect(r.status).toBe(200);
      expect(r.body.gatePreview.kb.ok).toBe(false);
      expect(r.body.gatePreview.managers).toBeNull();
    } finally {
      await cleanup(dev.id);
    }
  });
});
