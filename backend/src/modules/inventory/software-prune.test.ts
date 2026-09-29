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
    data: { id: 'dev_prune_' + uid(), tenantId: tenant.id, hostname: 'prune-' + uid(), os: 'Linux', osVersion: '20.04', arch: 'x64', criticality: 2, group: 'servers' } as any,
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

async function ingest(devId: string, software: any[]) {
  const r = await request(app).post(`/api/v1/agents/${devId}/inventory`).set('Authorization', bearer()).send({
    os: 'Linux', osVersion: '20.04', arch: 'x64', collectors: { software },
  });
  expect(r.status).toBe(200);
  return r.body;
}

async function names(devId: string) {
  const rows: any[] = await prisma.software.findMany({ where: { deviceId: devId } });
  return rows.map((x: any) => `${x.vendor || ''}:${x.name}@${x.version}`).sort();
}

// R8 BUG-1: software rows are upsert-only — an uninstalled package survives
// full rescans forever. A later full inventory cycle must prune rows whose
// package is absent, scoped per vendor so additive/partial reporters
// (pip/npm enrichment is fail-soft) can never wipe another scope.
describe('software prune on uninstall (R8 BUG-1)', () => {
  it('removes a row absent from a later full cycle, keeps the rest', { timeout: 120000 }, async () => {
        await requireDb('software-prune');
    const { dev } = await setup();
    try {
      await ingest(dev.id, [
        { name: 'r8-prune-keep', version: '1.0', vendor: 'deb' },
        { name: 'r8-prune-gone', version: '2.0', vendor: 'deb' },
      ]);
      expect(await names(dev.id)).toEqual(['deb:r8-prune-gone@2.0', 'deb:r8-prune-keep@1.0']);
      await ingest(dev.id, [{ name: 'r8-prune-keep', version: '1.1', vendor: 'deb' }]);
      expect(await names(dev.id)).toEqual(['deb:r8-prune-keep@1.1']);
    } finally {
      await cleanup(dev.id);
    }
  });

  it('never prunes scopes absent from the payload (partial-reporter safety)', { timeout: 120000 }, async () => {
        await requireDb('software-prune');
    const { dev } = await setup();
    try {
      await ingest(dev.id, [
        { name: 'r8-prune-deb', version: '1.0', vendor: 'deb' },
        { name: 'r8-prune-pip', version: '1.0', vendor: 'pip' },
      ]);
      // pip-only follow-up must update pip rows but leave deb rows alone,
      // even though no deb rows were reported this cycle.
      await ingest(dev.id, [{ name: 'r8-prune-pip', version: '2.0', vendor: 'pip' }]);
      expect(await names(dev.id)).toEqual(['deb:r8-prune-deb@1.0', 'pip:r8-prune-pip@2.0']);
    } finally {
      await cleanup(dev.id);
    }
  });

  it('an empty software array never wipes stored rows', { timeout: 120000 }, async () => {
        await requireDb('software-prune');
    const { dev } = await setup();
    try {
      await ingest(dev.id, [{ name: 'r8-prune-safe', version: '1.0', vendor: 'deb' }]);
      await ingest(dev.id, []);
      expect(await names(dev.id)).toEqual(['deb:r8-prune-safe@1.0']);
    } finally {
      await cleanup(dev.id);
    }
  });
});
