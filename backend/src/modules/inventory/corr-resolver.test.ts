import { describe, it, expect } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';

// Round-6 LIVE E2E regression (the purged-package class): correlation findings
// whose evidence package DISAPPEARS from a later inventory must resolve to
// verified_fixed EVEN WHEN that inventory carries no trivy section. The
// version-compare resolver was historically nested inside if(trivy) and
// silently skipped post-remediation (task-triggered) inventories - 4,074
// purged linux-headers findings on the live Lubuntu host stayed open until the
// 2026-09-15 E2E exposed it.

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const uid = () => Math.random().toString(36).slice(2, 8);

async function bearer() {
  return `Bearer ${jwt.sign({ sub: 'diag-op', email: 'diag-op@test.local', role: 'Operator', tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
}

describe('correlation absence resolver (trivy-optional)', () => {
  it('closes correlation finding when its package vanishes from a NO-TRIVY inventory', async () => {
    if (!(await isDbAvailable())) return;
    const t = await prisma.tenant.findFirst({ where: { name: 'default' } });
    const pkgName = 'ft-vanish-' + uid();
    const dev: any = await prisma.device.create({ data: { id: 'dev_vn_' + uid(), tenantId: t!.id, hostname: 'vn-' + uid(), os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'default' } as any });
    const v: any = await prisma.vulnerability.create({ data: { cveId: 'CVE-2099-' + (String(Date.now()).slice(-5) + uid()).replace(/[^0-9]/g, '7'), cvss: 7.2, fixedVersion: '2.0', aliases: pkgName } as any });
    const ev = { software: { name: pkgName, version: '1.0', vendor: 'debian' }, matchedAlias: true };
    await prisma.software.create({ data: { deviceId: dev.id, name: pkgName, version: '1.0', vendor: 'debian' } as any });
    const f: any = await prisma.finding.create({ data: { tenantId: t!.id, deviceId: dev.id, vulnerabilityId: v.id, status: 'open', riskScore: 60, evidenceJson: JSON.stringify(ev) } as any });
    try {
      // POST the SAME software list minus the remediated package; NO trivy key.
      const payload = {
        hostname: dev.hostname, os: 'Linux', osVersion: 'Ubuntu 22.04', arch: 'x64',
        collectors: { software: [{ name: 'keep-alive-pkg', version: '1', vendor: 'debian' }, { name: 'bundler', version: '2', vendor: 'debian' }] },
      };
      const r = await request(app).post('/api/v1/devices/' + dev.id + '/inventory').set('Authorization', await bearer()).send(payload);
      expect(r.status).toBe(200);
      const after: any = await prisma.finding.findUnique({ where: { id: f.id } });
      expect(after?.status).toBe('verified_fixed');
      expect(String(after?.dismissedReason || after?.evidenceJson || '')).toBeTruthy();
    } finally {
      await prisma.finding.deleteMany({ where: { deviceId: dev.id } }).catch(() => {});
      await prisma.software.deleteMany({ where: { deviceId: dev.id } }).catch(() => {});
      await prisma.remediationTask.deleteMany({ where: { deviceId: dev.id } }).catch(() => {});
      await prisma.scan.deleteMany({ where: { deviceId: dev.id } }).catch(() => {});
      await prisma.device.delete({ where: { id: dev.id } }).catch(() => {});
      await prisma.vulnerability.delete({ where: { id: v.id } }).catch(() => {});
    }
  }, 60000);
});
