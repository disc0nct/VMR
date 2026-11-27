import { describe, it, expect } from 'vitest';
import { prisma } from '../lib/prisma.js';
import { requireDb } from '../../tests/require-db.js';
import { sweepPostureRetention } from './posture-sweep.js';

// Retention pin: audits older than 90d are deleted EXCEPT the latest audit
// per device (exact grouped max — no newest-window that can miss a latest,
// no per-device fallback queries). A device whose ONLY audit is old keeps it.
const uid = () => Math.random().toString(36).slice(2, 8);
const DAY = 24 * 60 * 60 * 1000;

async function mkAudit(deviceId: string, daysAgo: number) {
  const a: any = await prisma.postureAudit.create({
    data: { deviceId, tool: 'lynis', toolVersion: '3.1.7', score: 60, grade: 'D' } as any,
  });
  if (daysAgo > 0) {
    await prisma.postureAudit.update({ where: { id: a.id }, data: { createdAt: new Date(Date.now() - daysAgo * DAY) } as any });
  }
  return a;
}

describe('posture-sweep retention', () => {
  it('deletes old non-latest audits, keeps recent latest and old sole-latest', async () => {
    // BE-036: this returned early when the probe missed. The grouped-max retention
    // rule and its "a device whose ONLY audit is old keeps it" exception were
    // then never exercised, and the case reported success.
    await requireDb('worker/posture-sweep.test.ts');
    let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
    const tag = uid();
    const d1: any = await prisma.device.create({ data: { id: 'dev_psw_' + tag, tenantId: tenant.id, hostname: 'psw-' + tag, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'default' } as any });
    const d2: any = await prisma.device.create({ data: { id: 'dev_psw2_' + tag, tenantId: tenant.id, hostname: 'psw2-' + tag, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'default' } as any });
    try {
      const a1 = await mkAudit(d1.id, 100);
      const a2 = await mkAudit(d1.id, 95);
      const a3 = await mkAudit(d1.id, 0);
      const b1 = await mkAudit(d2.id, 100); // sole audit: latest by definition
      const out = await sweepPostureRetention();
      expect(out.auditsDeleted).toBeGreaterThanOrEqual(2);
      expect(await prisma.postureAudit.findUnique({ where: { id: a1.id } })).toBeNull();
      expect(await prisma.postureAudit.findUnique({ where: { id: a2.id } })).toBeNull();
      expect(await prisma.postureAudit.findUnique({ where: { id: a3.id } })).toBeTruthy();
      expect(await prisma.postureAudit.findUnique({ where: { id: b1.id } })).toBeTruthy();
    } finally {
      await prisma.postureFinding.deleteMany({ where: { deviceId: { in: [d1.id, d2.id] } } }).catch(() => {});
      await prisma.postureAudit.deleteMany({ where: { deviceId: { in: [d1.id, d2.id] } } }).catch(() => {});
      await prisma.device.deleteMany({ where: { id: { in: [d1.id, d2.id] } } }).catch(() => {});
    }
  }, 60000);

  it('keeps an old audit referenced by a completed audit request', async () => {
    await requireDb('worker/posture-sweep.test.ts');
    let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
    const tag = uid();
    const dev: any = await prisma.device.create({ data: { id: 'dev_psw_req_' + tag, tenantId: tenant.id, hostname: 'psw-req-' + tag, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'default' } as any });
    let req: any = null;
    try {
      const old = await mkAudit(dev.id, 100);
      await mkAudit(dev.id, 0); // latest, kept by the max rule
      req = await prisma.postureAuditRequest.create({
        data: { deviceId: dev.id, requestedBy: 'test', status: 'completed', auditId: old.id } as any,
      });

      await sweepPostureRetention();
      expect(await prisma.postureAudit.findUnique({ where: { id: old.id } }), 'request-referenced audit was deleted').toBeTruthy();

      // POSITIVE CONTROL: once the reference is gone, the same audit is stale
      // and non-latest, so the next pass must delete it.
      await prisma.postureAuditRequest.delete({ where: { id: req.id } });
      req = null;
      await sweepPostureRetention();
      expect(await prisma.postureAudit.findUnique({ where: { id: old.id } })).toBeNull();
    } finally {
      if (req) await prisma.postureAuditRequest.deleteMany({ where: { id: req.id } }).catch(() => {});
      await prisma.postureAuditRequest.deleteMany({ where: { deviceId: dev.id } }).catch(() => {});
      await prisma.postureFinding.deleteMany({ where: { deviceId: dev.id } }).catch(() => {});
      await prisma.postureAudit.deleteMany({ where: { deviceId: dev.id } }).catch(() => {});
      await prisma.device.deleteMany({ where: { id: dev.id } }).catch(() => {});
    }
  }, 60000);
});
