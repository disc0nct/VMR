import { describe, it, expect } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const bearer = (role = 'Operator') => `Bearer ${jwt.sign({ sub: 'test-' + role.toLowerCase(), email: `${role}@test.local`, role, tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
const uid = () => Math.random().toString(36).slice(2, 8);

async function setup() {
  let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
  const dev: any = await prisma.device.create({
    data: { id: 'dev_ip_' + uid(), tenantId: tenant.id, hostname: 'ip-' + uid(), os: 'Linux', osVersion: '20.04', arch: 'x64', criticality: 2, group: 'servers' } as any,
  });
  await prisma.agent.create({ data: { deviceId: dev.id, version: '0.1.0', status: 'active', ipAddress: '10.9.9.9' } as any });
  return { tenant, dev };
}

async function cleanup(deviceId: string) {
  try { await prisma.software.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.finding.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.remediationTask.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.agent.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.scan.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.device.delete({ where: { id: deviceId } }); } catch {}
}

async function agentIp(deviceId: string) {
  const a: any = await prisma.agent.findUnique({ where: { deviceId } });
  return a?.ipAddress ?? null;
}

// IP regression: an ingest carrying an empty ipAddress must never blank the
// stored IP back to "unknown" (live fleet rows were NULLed in the field).
describe('agent IP persistence across ingests', () => {
  it('ingest WITHOUT ipAddress preserves the stored IP (never blanks it)', { timeout: 120000 }, async () => {
        await requireDb('ip-persist');
    const { dev } = await setup();
    try {
      expect(await agentIp(dev.id)).toBe('10.9.9.9');
      const r = await request(app).post(`/api/v1/agents/${dev.id}/inventory`).set('Authorization', bearer()).send({
        os: 'Linux', osVersion: '20.04', arch: 'x64', collectors: { software: [] },
      });
      expect(r.status).toBe(200);
      expect(await agentIp(dev.id)).toBe('10.9.9.9');
    } finally {
      await cleanup(dev.id);
    }
  });

  it('ingest WITH ipAddress refreshes the stored IP', { timeout: 120000 }, async () => {
        await requireDb('ip-persist');
    const { dev } = await setup();
    try {
      const r = await request(app).post(`/api/v1/agents/${dev.id}/inventory`).set('Authorization', bearer()).send({
        os: 'Linux', osVersion: '20.04', arch: 'x64', ipAddress: '192.168.99.7', collectors: { software: [] },
      });
      expect(r.status).toBe(200);
      expect(await agentIp(dev.id)).toBe('192.168.99.7');
    } finally {
      await cleanup(dev.id);
    }
  });

  it('ingest with an EMPTY ipAddress never blanks the stored IP', { timeout: 120000 }, async () => {
        await requireDb('ip-persist');
    const { dev } = await setup();
    try {
      const r = await request(app).post(`/api/v1/agents/${dev.id}/inventory`).set('Authorization', bearer()).send({
        os: 'Linux', osVersion: '20.04', arch: 'x64', ipAddress: '', collectors: { software: [] },
      });
      expect(r.status).toBe(200);
      expect(await agentIp(dev.id)).toBe('10.9.9.9');
    } finally {
      await cleanup(dev.id);
    }
  });
});
