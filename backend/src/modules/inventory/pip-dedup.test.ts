import { describe, it, expect } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { reconcileDuplicateSoftware, normalizeEcosystemName, isEcosystemRow } from './routes.js';
import { requireDb } from '../../../tests/require-db.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const bearer = (role = 'Operator') => `Bearer ${jwt.sign({ sub: 'test-' + role.toLowerCase(), email: `${role}@test.local`, role, tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
const uid = () => Math.random().toString(36).slice(2, 8);

async function setup() {
  let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
  const dev: any = await prisma.device.create({
    data: { id: 'dev_pip_' + uid(), tenantId: tenant.id, hostname: 'pip-' + uid(), os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'servers' } as any,
  });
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

describe('Pip case-insensitive dedup', () => {
  it('unit: normalization helpers', () => {
    expect(isEcosystemRow('pip')).toBe(true);
    expect(isEcosystemRow('PIP')).toBe(true);
    expect(isEcosystemRow('npm')).toBe(true);
    expect(isEcosystemRow('osquery')).toBe(false);
    expect(normalizeEcosystemName('Django', 'pip')).toBe('django');
    expect(normalizeEcosystemName('Django', 'PIP')).toBe('django');
    expect(normalizeEcosystemName('React', 'npm')).toBe('react');
    expect(normalizeEcosystemName('OpenSSL', 'deb')).toBe('OpenSSL');
  });

  it('ingest reconciles Django 2.2 + django 4.2.30 to one lowercase row (newest wins)', { timeout: 90000 }, async () => {
        await requireDb('pip-dedup');
    const { dev } = await setup();
    try {
      const r = await request(app).post(`/api/v1/agents/${dev.id}/inventory`).set('Authorization', bearer()).send({
        os: 'Linux', osVersion: '22.04', arch: 'x64',
        collectors: { software: [
          { name: 'Django', version: '2.2', vendor: 'pip' },
          { name: 'django', version: '4.2.30', vendor: 'pip' },
        ] },
      });
      expect(r.status).toBe(200);
      const rows: any[] = await prisma.software.findMany({ where: { deviceId: dev.id } });
      const django = rows.filter((x: any) => String(x.name).toLowerCase() === 'django');
      expect(django.length).toBe(1);
      expect(django[0].name).toBe('django');
      expect(django[0].version).toBe('4.2.30');
      // Reverse order also keeps newest (no downgrade to 2.2)
      const r2 = await request(app).post(`/api/v1/agents/${dev.id}/inventory`).set('Authorization', bearer()).send({
        os: 'Linux', osVersion: '22.04', arch: 'x64',
        collectors: { software: [{ name: 'Django', version: '2.2', vendor: 'pip' }] },
      });
      expect(r2.status).toBe(200);
      const rows2: any[] = await prisma.software.findMany({ where: { deviceId: dev.id } });
      const d2 = rows2.filter((x: any) => String(x.name).toLowerCase() === 'django');
      expect(d2.length).toBe(1);
      expect(d2[0].version).toBe('4.2.30');
    } finally {
      await cleanup(dev.id);
    }
  });

  it('npm names also normalize to lowercase', { timeout: 90000 }, async () => {
        await requireDb('pip-dedup');
    const { dev } = await setup();
    try {
      const r = await request(app).post(`/api/v1/agents/${dev.id}/inventory`).set('Authorization', bearer()).send({
        os: 'Linux', osVersion: '22.04', arch: 'x64',
        collectors: { software: [{ name: 'React', version: '18.0.0', vendor: 'npm' }] },
      });
      expect(r.status).toBe(200);
      const rows: any[] = await prisma.software.findMany({ where: { deviceId: dev.id } });
      expect(rows.some((x: any) => x.name === 'react')).toBe(true);
    } finally {
      await cleanup(dev.id);
    }
  });

  it('one-shot reconciliation merges existing duplicates, keeps highest version', async () => {
        await requireDb('pip-dedup');
    const { dev } = await setup();
    try {
      await prisma.software.create({ data: { deviceId: dev.id, name: 'Django', version: '2.2', vendor: 'pip' } as any });
      await prisma.software.create({ data: { deviceId: dev.id, name: 'django', version: '4.2.30', vendor: 'pip' } as any });
      await prisma.software.create({ data: { deviceId: dev.id, name: 'DJANGO', version: '3.0', vendor: 'pip' } as any });
      const before: any[] = await prisma.software.findMany({ where: { deviceId: dev.id } });
      expect(before.length).toBe(3);
      const out = await reconcileDuplicateSoftware();
      expect(out.removed).toBeGreaterThanOrEqual(2);
      const after: any[] = await prisma.software.findMany({ where: { deviceId: dev.id } });
      const django = after.filter((x: any) => String(x.name).toLowerCase() === 'django');
      expect(django.length).toBe(1);
      expect(django[0].version).toBe('4.2.30');
      expect(django[0].name).toBe('django');
    } finally {
      await cleanup(dev.id);
    }
  });
});
