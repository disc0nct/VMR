import { describe, it, expect } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';

// Virtual "in progress" filter: ?status=in_progress matches dispatched AND
// executing (the queue UI merged the two tabs — identical treatment
// everywhere). Legacy ?status=dispatched / ?status=executing keep working
// as exact matches.
const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const uid = () => Math.random().toString(36).slice(2, 8);
function bearer() {
  return `Bearer ${jwt.sign({ sub: 'test-inprog-op', email: `inprog-${uid()}@test.local`, role: 'Operator', tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
}

describe('remediation in_progress virtual status', () => {
  it('matches dispatched+executing, excludes scheduled; legacy values still exact', async () => {
        await requireDb('status-filter');
    const tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    const tid = tenant!.id;
    const tag = uid();
    const dev: any = await prisma.device.create({ data: { id: 'dev_inp_' + tag, tenantId: tid, hostname: 'inp-' + tag, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'default' } as any });
    try {
      const mk = (status: string) =>
        prisma.remediationTask.create({ data: { tenantId: tid, deviceId: dev.id, action: 'pkg_update', paramsJson: JSON.stringify({ pkg: 'openssl' }), payloadHash: 'ph-' + uid(), status } as any });
      await mk('dispatched');
      await mk('executing');
      await mk('scheduled');
      const merged = await request(app).get(`/api/v1/remediations?deviceId=${dev.id}&sort=status&dir=asc&limit=10`).set('Authorization', bearer());
      // baseline sanity: all three present unfiltered for this device
      expect(merged.body.total).toBeGreaterThanOrEqual(3);
      const r = await request(app).get(`/api/v1/remediations?deviceId=${dev.id}&status=in_progress&limit=10`).set('Authorization', bearer());
      expect(r.status).toBe(200);
      const got = (r.body.tasks || []).map((t: any) => t.status).sort();
      expect(got).toEqual(['dispatched', 'executing']);
      expect(r.body.total).toBe(2);
      const legacy = await request(app).get(`/api/v1/remediations?deviceId=${dev.id}&status=dispatched&limit=10`).set('Authorization', bearer());
      expect(legacy.body.total).toBe(1);
      expect(legacy.body.tasks?.[0]?.status).toBe('dispatched');
    } finally {
      await prisma.remediationTask.deleteMany({ where: { deviceId: dev.id } }).catch(() => {});
      await prisma.device.deleteMany({ where: { id: dev.id } }).catch(() => {});
    }
  }, 30000);
});
