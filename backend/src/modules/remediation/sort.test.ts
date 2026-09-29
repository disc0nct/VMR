import { describe, it, expect } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';

// GET /remediations sorting (?sort=created|updated|status|action|device,
// ?dir=asc|desc; unknown keys fall back to newest-first). The queue page
// sorts server-side — the server owns the order across pages.
const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const uid = () => Math.random().toString(36).slice(2, 8);
function bearer() {
  return `Bearer ${jwt.sign({ sub: 'test-sort-op', email: `sort-${uid()}@test.local`, role: 'Operator', tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
}

describe('remediation list sorting', () => {
  it('sort=status orders by status; unknown sort falls back to newest-first; envelope echoes sort+dir', async () => {
        await requireDb('sort');
    const tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    const tid = tenant!.id;
    const tag = uid();
    const dev: any = await prisma.device.create({ data: { id: 'dev_sort_' + tag, tenantId: tid, hostname: 'sort-' + tag, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'default' } as any });
    try {
      const mk = (status: string, action: string, createdAt: Date) =>
        prisma.remediationTask.create({ data: { tenantId: tid, deviceId: dev.id, action, paramsJson: JSON.stringify({ pkg: 'openssl' }), payloadHash: 'ph-' + uid(), status, createdAt } as any });
      // 'failed' < 'pending_approval' lexicographically but pending_approval
      // is NEWER — status-sort and default-sort disagree (order proves key).
      await mk('pending_approval', 'pkg_update', new Date());
      await mk('failed', 'pkg_update', new Date(Date.now() - 60000));
      const byStatus = await request(app).get(`/api/v1/remediations?deviceId=${dev.id}&sort=status&dir=asc&limit=10`).set('Authorization', bearer());
      expect(byStatus.status).toBe(200);
      const got = (byStatus.body.tasks || []).map((t: any) => t.status);
      expect(got).toEqual(['failed', 'pending_approval']);
      expect(byStatus.body.sort).toBe('status');
      expect(byStatus.body.dir).toBe('asc');
      const fallback = await request(app).get(`/api/v1/remediations?deviceId=${dev.id}&sort=nonsense&limit=10`).set('Authorization', bearer());
      expect(fallback.status).toBe(200);
      const gotDefault = (fallback.body.tasks || []).map((t: any) => t.status);
      expect(gotDefault).toEqual(['pending_approval', 'failed']);
      expect(fallback.body.sort).toBe('created');
      expect(fallback.body.dir).toBe('desc');
      const badDir = await request(app).get(`/api/v1/remediations?deviceId=${dev.id}&sort=status&dir=sideways&limit=10`).set('Authorization', bearer());
      expect(badDir.body.dir).toBe('asc'); // key default wins on bad dir
    } finally {
      await prisma.remediationTask.deleteMany({ where: { deviceId: dev.id } }).catch(() => {});
      await prisma.device.deleteMany({ where: { id: dev.id } }).catch(() => {});
    }
  }, 30000);
});
