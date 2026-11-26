import { describe, it, expect } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
function bearer(role: string) {
  const token = jwt.sign({ sub: 'test-' + role.toLowerCase(), email: `${role.toLowerCase()}@test.local`, role, tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' });
  return `Bearer ${token}`;
}
const op = () => bearer('Operator');
const uid = () => Math.random().toString(36).slice(2, 8);

async function cleanupDevice(deviceId: string) {
  try { await prisma.software.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.agent.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.finding.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.remediationTask.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.scan.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.device.delete({ where: { id: deviceId } }); } catch {}
}

describe('POST /scans/trigger fleet-wide guard', () => {
  it('empty body {} never triggers a fleet scan (400 VALIDATION)', async () => {
    const r = await request(app).post('/api/v1/scans/trigger').set('Authorization', op()).send({});
    expect(r.status).toBe(400);
    expect(typeof r.body.error).toBe('string');
    expect(r.body.code).toBe('VALIDATION');
  });

  it('{ confirmAll:false } without targets is also 400', async () => {
    const r = await request(app).post('/api/v1/scans/trigger').set('Authorization', op()).send({ confirmAll: false });
    expect(r.status).toBe(400);
  });

  it('non-boolean confirmAll is 400', async () => {
    const r = await request(app).post('/api/v1/scans/trigger').set('Authorization', op()).send({ confirmAll: 'yes' });
    expect(r.status).toBe(400);
  });

  it('existing single-device trigger still works', async () => {
    await requireDb('modules/scan/fleet.test.ts');
    let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
    const dev: any = await prisma.device.create({
      data: { id: 'dev_fleet_' + uid(), tenantId: tenant.id, hostname: 'fleet-single-' + uid(), os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'servers' } as any,
    });
    const r = await request(app).post('/api/v1/scans/trigger').set('Authorization', op()).send({ deviceId: dev.id });
    expect(r.status).toBe(201);
    expect(r.body.scans?.length).toBe(1);
    expect(r.body.scans[0].deviceId).toBe(dev.id);
    await cleanupDevice(dev.id);
  });

  it('{ confirmAll:true } triggers scans for devices with an active agent row', async () => {
    const dbOk = await isDbAvailable();
    if (!dbOk) {
      // Fallback: fleet = devices seen in the in-memory scan store (seeded dev_001/dev_003).
      const r = await request(app).post('/api/v1/scans/trigger').set('Authorization', op()).send({ confirmAll: true });
      expect(r.status).toBe(201);
      expect((r.body.scans || []).length).toBeGreaterThanOrEqual(1);
      expect(r.body.fleet).toBe(true);
      return;
    }
    let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
    const tag = uid();
    const dev: any = await prisma.device.create({
      data: { id: 'dev_fleet_' + tag, tenantId: tenant.id, hostname: 'fleet-all-' + tag, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'servers' } as any,
    });
    await prisma.agent.create({
      data: { deviceId: dev.id, version: '0.1.0', status: 'active', lastHeartbeat: new Date() } as any,
    });
    const r = await request(app).post('/api/v1/scans/trigger').set('Authorization', op()).send({ confirmAll: true });
    expect(r.status).toBe(201);
    expect(r.body.fleet).toBe(true);
    expect((r.body.scans || []).some((s: any) => s.deviceId === dev.id)).toBe(true);
    // Cleanup exactly the scans this trigger created (shared dev.db — leave others alone).
    for (const s of r.body.scans || []) {
      await prisma.scan.delete({ where: { id: s.id } }).catch(() => {});
    }
    await cleanupDevice(dev.id);
  });
});

describe('PUT /devices/:id rename/group/criticality update', () => {
  it('updates allowed fields, rejects unknown fields and empty bodies, 404s unknown ids', async () => {
    const created = await request(app).post('/api/v1/devices').set('Authorization', op()).send({ hostname: 'put-test-' + uid(), os: 'Linux', osVersion: '22.04' });
    expect(created.status).toBe(201);
    const id = created.body.device.id;
    expect(String(created.body.device.hostId)).toMatch(/^HOST-[a-z0-9-]+-[0-9A-Z]{8}$/);
    const hostId = created.body.device.hostId;

    const ok = await request(app).put(`/api/v1/devices/${id}`).set('Authorization', op()).send({ group: 'put-group', criticality: 4, hostname: 'put-renamed' });
    expect(ok.status).toBe(200);
    expect(ok.body.device.group).toBe('put-group');
    expect(ok.body.device.criticality).toBe(4);
    expect(ok.body.device.hostname).toBe('put-renamed');
    expect(ok.body.device.hostId).toBe(hostId);

    const detail = await request(app).get(`/api/v1/devices/${id}`).set('Authorization', op());
    expect(detail.status).toBe(200);
    expect(detail.body.device.hostId).toBe(hostId);

    const strict = await request(app).put(`/api/v1/devices/${id}`).set('Authorization', op()).send({ group: 'x', nope: 1 });
    expect(strict.status).toBe(400);

    const empty = await request(app).put(`/api/v1/devices/${id}`).set('Authorization', op()).send({});
    expect(empty.status).toBe(400);

    const missing = await request(app).put('/api/v1/devices/dev_does_not_exist_xyz').set('Authorization', op()).send({ group: 'x' });
    expect(missing.status).toBe(404);

    // Cleanup (no agent row → immediate delete).
    const del = await request(app).delete(`/api/v1/devices/${id}`).set('Authorization', op());
    expect([200, 202]).toContain(del.status);
    if (await isDbAvailable()) await cleanupDevice(id);
  });
});
