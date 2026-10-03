import { describe, it, expect } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';

// GET /remediations/counts: exact per-status totals (no 500-row cap) with the
// same request-tenant scoping as the list route. Tab badges must stay exact
// past any queue size.
const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const uid = () => Math.random().toString(36).slice(2, 8);
function bearer(role = 'Operator', tenantId = 't_default') {
  return `Bearer ${jwt.sign({ sub: `test-${role.toLowerCase()}`, email: `counts-${uid()}@test.local`, role, tenantId , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
}

describe('remediation counts endpoint', () => {
  it('returns exact per-status counts + total, tenant-scoped', async () => {
        await requireDb('counts');
    const tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    const tid = tenant!.id;
    const tag = uid();
    const dev: any = await prisma.device.create({ data: { id: 'dev_cnt_' + tag, tenantId: tid, hostname: 'cnt-' + tag, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'default' } as any });
    const otherTenant = await prisma.tenant.create({ data: { name: 'cnt-tenant-' + tag } as any });
    const devB: any = await prisma.device.create({ data: { id: 'dev_cnt_b_' + tag, tenantId: otherTenant.id, hostname: 'cnt-b-' + tag, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'default' } as any });
    try {
      const mk = (deviceId: string, t: string, status: string) =>
        prisma.remediationTask.create({ data: { tenantId: t, deviceId, action: 'pkg_update', paramsJson: JSON.stringify({ pkg: 'openssl' }), payloadHash: 'ph-' + uid(), status } as any });
      await mk(dev.id, tid, 'pending_approval');
      await mk(dev.id, tid, 'pending_approval');
      await mk(dev.id, tid, 'failed');
      await mk(devB.id, otherTenant.id, 'pending_approval'); // foreign tenant: excluded
      const r = await request(app).get('/api/v1/remediations/counts').set('Authorization', bearer());
      expect(r.status).toBe(200);
      expect(typeof r.body.total).toBe('number');
      expect(r.body.total).toBeGreaterThanOrEqual(3);
      expect(r.body.counts?.pending_approval).toBeGreaterThanOrEqual(2);
      expect(r.body.counts?.failed).toBeGreaterThanOrEqual(1);
      // Tenant scoping (strong): a JWT for the fresh foreign tenant sees
      // EXACTLY its 1 task — nothing leaks across.
      const rb = await request(app).get('/api/v1/remediations/counts').set('Authorization', bearer('Operator', otherTenant.id));
      expect(rb.status).toBe(200);
      expect(rb.body.total).toBe(1);
      expect(rb.body.counts?.pending_approval).toBe(1);
    } finally {
      await prisma.remediationTask.deleteMany({ where: { deviceId: { in: [dev.id, devB.id] } } }).catch(() => {});
      await prisma.device.deleteMany({ where: { id: { in: [dev.id, devB.id] } } }).catch(() => {});
      await prisma.tenant.delete({ where: { id: otherTenant.id } }).catch(() => {});
    }
  }, 30000);

  it('scopes counts by ?deviceId like the list route (was: fleet-global)', async () => {
        await requireDb('counts');
    const tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    const tid = tenant!.id;
    const tag = uid();
    const devA: any = await prisma.device.create({ data: { id: 'dev_cntA_' + tag, tenantId: tid, hostname: 'cntA-' + tag, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'default' } as any });
    const devB: any = await prisma.device.create({ data: { id: 'dev_cntB_' + tag, tenantId: tid, hostname: 'cntB-' + tag, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'default' } as any });
    try {
      const mk = (deviceId: string, status: string) =>
        prisma.remediationTask.create({ data: { tenantId: tid, deviceId, action: 'pkg_update', paramsJson: JSON.stringify({ pkg: 'openssl' }), payloadHash: 'ph-' + uid(), status } as any });
      await mk(devA.id, 'pending_approval');
      await mk(devA.id, 'failed');
      await mk(devB.id, 'pending_approval');
      const ra = await request(app).get(`/api/v1/remediations/counts?deviceId=${devA.id}`).set('Authorization', bearer());
      expect(ra.status).toBe(200);
      expect(ra.body.total).toBe(2);
      expect(ra.body.counts?.pending_approval).toBe(1);
      expect(ra.body.counts?.failed).toBe(1);
      const rb = await request(app).get(`/api/v1/remediations/counts?deviceId=${devB.id}`).set('Authorization', bearer());
      expect(rb.status).toBe(200);
      expect(rb.body.total).toBe(1);
      const rn = await request(app).get('/api/v1/remediations/counts?deviceId=dev_does_not_exist_' + tag).set('Authorization', bearer());
      expect(rn.status).toBe(200);
      expect(rn.body.total).toBe(0);
    } finally {
      await prisma.remediationTask.deleteMany({ where: { deviceId: { in: [devA.id, devB.id] } } }).catch(() => {});
      await prisma.device.deleteMany({ where: { id: { in: [devA.id, devB.id] } } }).catch(() => {});
    }
  }, 30000);
});
