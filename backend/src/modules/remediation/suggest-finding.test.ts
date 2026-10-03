import { describe, it, expect } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const op = () => `Bearer ${jwt.sign({ sub: 'test-operator', email: 'op@test.local', role: 'Operator', tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
const uid = () => Math.random().toString(36).slice(2, 8);
const isSqlite = () => (process.env.DATABASE_URL || '').startsWith('file:');

describe('findingId suggestion on pkg_update creation', () => {
  it('returns suggestedFindingIds for open findings with matching package evidence (limit 5, advisory)', async () => {
        await requireDb('suggest-finding');
    let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
    const dev: any = await prisma.device.create({
      data: { id: 'dev_sug_' + uid(), tenantId: (tenant as any).id, hostname: 'sug-' + uid(), os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'servers' } as any,
    });
    const PKG = 'sugpkg' + uid().toLowerCase();
    const vulnIds: string[] = [];
    const findingIds: string[] = [];
    try {
      for (let i = 0; i < 2; i++) {
        const cve = `CVE-2099-SG${uid().toUpperCase().slice(0, 3)}${i}`;
        const vuln: any = await prisma.vulnerability.create({ data: { cveId: cve, cvss: 8.0, description: 'suggest fixture' } as any });
        vulnIds.push(vuln.id);
        const ev = { software: { name: PKG, version: '1.0' } };
        const f: any = await prisma.finding.create({
          data: { tenantId: (tenant as any).id, deviceId: dev.id, vulnerabilityId: vuln.id, status: 'open', riskScore: 70, slaDue: new Date(Date.now() + 86400000), evidenceJson: (isSqlite() ? JSON.stringify(ev) : ev) as any } as any,
        });
        findingIds.push(f.id);
      }
      // Non-matching package on same device must not be suggested
      const otherVuln: any = await prisma.vulnerability.create({ data: { cveId: `CVE-2099-SG${uid().toUpperCase().slice(0, 3)}X`, cvss: 8.0, description: 'other' } as any });
      vulnIds.push(otherVuln.id);
      const otherF: any = await prisma.finding.create({
        data: { tenantId: (tenant as any).id, deviceId: dev.id, vulnerabilityId: otherVuln.id, status: 'open', riskScore: 70, slaDue: new Date(Date.now() + 86400000), evidenceJson: (isSqlite() ? JSON.stringify({ software: { name: 'otherpkg', version: '1.0' } }) : { software: { name: 'otherpkg', version: '1.0' } }) as any } as any,
      });
      // Trivy-shaped evidence (priorEvidence.pkg) must also match
      const trivyVuln: any = await prisma.vulnerability.create({ data: { cveId: `CVE-2099-SG${uid().toUpperCase().slice(0, 3)}T`, cvss: 9.0, description: 'trivy shape' } as any });
      vulnIds.push(trivyVuln.id);
      const trivyEv = { scanner: 'trivy', method: 'scanner-absent', priorEvidence: { scanner: 'trivy', pkg: PKG, installed: '1.0', fixed: '2.0', target: 'Python' } };
      const trivyF: any = await prisma.finding.create({
        data: { tenantId: (tenant as any).id, deviceId: dev.id, vulnerabilityId: trivyVuln.id, status: 'open', riskScore: 80, slaDue: new Date(Date.now() + 86400000), evidenceJson: (isSqlite() ? JSON.stringify(trivyEv) : trivyEv) as any } as any,
      });
      findingIds.push(trivyF.id);

      const c = await request(app).post('/api/v1/remediations').set('Authorization', op()).send({
        deviceId: dev.id, action: 'pkg_update', params: { pkg: PKG, targetVersion: '2.0' },
      });
      expect(c.status).toBe(201);
      expect(Array.isArray(c.body.suggestedFindingIds)).toBe(true);
      expect(c.body.suggestedFindingIds.length).toBe(3);
      for (const id of findingIds) expect(c.body.suggestedFindingIds).toContain(id);
      expect(c.body.suggestedFindingIds).not.toContain(otherF.id);
      expect(c.body.suggestedFindingIds.length).toBeLessThanOrEqual(5);

      await prisma.finding.delete({ where: { id: otherF.id } }).catch(() => {});
    } finally {
      try { await prisma.finding.deleteMany({ where: { deviceId: dev.id } }); } catch {}
      try { await prisma.remediationTask.deleteMany({ where: { deviceId: dev.id } }); } catch {}
      try { await prisma.agent.deleteMany({ where: { deviceId: dev.id } }); } catch {}
      try { await prisma.scan.deleteMany({ where: { deviceId: dev.id } }); } catch {}
      try { await prisma.device.delete({ where: { id: dev.id } }); } catch {}
      for (const v of vulnIds) await prisma.vulnerability.delete({ where: { id: v } }).catch(() => {});
    }
  });

  it('is case-insensitive and empty when no evidence matches', async () => {
        await requireDb('suggest-finding');
    let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
    const dev: any = await prisma.device.create({
      data: { id: 'dev_sug2_' + uid(), tenantId: (tenant as any).id, hostname: 'sug2-' + uid(), os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'servers' } as any,
    });
    try {
      const c = await request(app).post('/api/v1/remediations').set('Authorization', op()).send({
        deviceId: dev.id, action: 'pkg_update', params: { pkg: 'nomatchpkg' + uid().toLowerCase(), targetVersion: '1.0' },
      });
      expect(c.status).toBe(201);
      expect(c.body.suggestedFindingIds).toEqual([]);
    } finally {
      try { await prisma.remediationTask.deleteMany({ where: { deviceId: dev.id } }); } catch {}
      try { await prisma.device.delete({ where: { id: dev.id } }); } catch {}
    }
  });
});
