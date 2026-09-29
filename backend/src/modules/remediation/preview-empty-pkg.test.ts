import { describe, it, expect } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const sa = () => `Bearer ${jwt.sign({ sub: 'test-super', email: 'sa@test.local', role: 'SuperAdmin', tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
const uid = () => Math.random().toString(36).slice(2, 8);

async function mkDevice(hostname: string) {
  let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
  const dev: any = await prisma.device.create({
    data: { id: 'dev_pEP_' + uid(), tenantId: tenant.id, hostname, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'servers' } as any,
  });
  await prisma.agent.create({ data: { deviceId: dev.id, version: '0.1.0', status: 'active', lastHeartbeat: new Date() } as any });
  return { tenant, dev };
}

async function cleanup(devIds: string[], cves: string[], policyId?: string) {
  for (const id of devIds) {
    try { await prisma.remediationTask.deleteMany({ where: { deviceId: id } }); } catch {}
    try { await prisma.finding.deleteMany({ where: { deviceId: id } }); } catch {}
    try { await prisma.software.deleteMany({ where: { deviceId: id } }); } catch {}
    try { await prisma.agent.deleteMany({ where: { deviceId: id } }); } catch {}
    try { await prisma.device.delete({ where: { id } }); } catch {}
  }
  if (cves.length) {
    try {
      const vs: any[] = await prisma.vulnerability.findMany({ where: { cveId: { in: cves } }, select: { id: true } });
      const ids = vs.map((v: any) => v.id);
      if (ids.length) {
        await prisma.finding.deleteMany({ where: { vulnerabilityId: { in: ids } } }).catch(() => {});
        await prisma.vulnerability.deleteMany({ where: { id: { in: ids } } }).catch(() => {});
      }
    } catch {}
  }
  if (policyId) await prisma.policy.delete({ where: { id: policyId } }).catch(() => {});
  await prisma.platformSetting.upsert({ where: { key: 'auto_remediation_enabled' }, update: { value: 'false' }, create: { key: 'auto_remediation_enabled', value: 'false' } }).catch(() => {});
}

describe('Preview empty-pkg guard (HIGH)', () => {
  it('NEVER puts empty/missing/whitespace pkg in wouldCreate — blocked with reason', async () => {
        await requireDb('preview-empty-pkg');
    await prisma.platformSetting.upsert({ where: { key: 'auto_remediation_enabled' }, update: { value: 'true' }, create: { key: 'auto_remediation_enabled', value: 'true' } });
    let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
    const pol = await prisma.policy.create({ data: { tenantId: tenant.id, type: 'auto_remediate', name: 'empty-pkg-' + uid(), enabled: true, configJson: JSON.stringify({ riskThreshold: 10, requireApproval: true, allowActions: ['pkg_update'] }) } as any });

    const { dev } = await mkDevice('emptypkg-' + uid());
    const cveEmpty = 'CVE-2099-EP' + uid().toUpperCase().slice(0, 4);
    const cveWs = 'CVE-2099-EW' + uid().toUpperCase().slice(0, 4);
    const cveEol = 'EOL-TESTOS-2099';
    const cves = [cveEmpty, cveWs];
    try {
      const mkVulnFinding = async (cve: string, evidence: any) => {
        const vuln: any = await prisma.vulnerability.create({ data: { cveId: cve, cvss: 9.8, kev: false, description: 'empty-pkg fixture', fixedVersion: '9.9.9' } as any });
        await prisma.finding.create({
          data: { tenantId: (tenant as any).id, deviceId: dev.id, vulnerabilityId: vuln.id, status: 'open', riskScore: 95, slaDue: new Date(), evidenceJson: JSON.stringify(evidence) as any } as any,
        });
      };
      await mkVulnFinding(cveEmpty, {});
      await mkVulnFinding(cveWs, { software: { name: '   ', version: '1.0' } });
      // EOL-style detector: lifecycle evidence, no package
      const eolVuln: any = await prisma.vulnerability.upsert({ where: { cveId: cveEol }, update: {}, create: { cveId: cveEol, description: 'eol detector', aliases: 'lifecycle-detector' } as any }).catch(() => null);
      if (eolVuln) {
        await prisma.finding.create({
          data: { tenantId: (tenant as any).id, deviceId: dev.id, vulnerabilityId: eolVuln.id, status: 'open', riskScore: 95, slaDue: new Date(), evidenceJson: JSON.stringify({ lifecycle: { state: 'eol' } }) as any } as any,
        }).catch(() => {});
        cves.push(cveEol);
      }

      const r = await request(app).post('/api/v1/remediations/preview').set('Authorization', sa());
      expect(r.status).toBe(200);
      // No wouldCreate entry may carry an empty/missing pkg
      for (const e of (r.body.wouldCreate || [])) {
        expect(String(e.pkg || '').trim().length).toBeGreaterThan(0);
      }
      // Each package-less finding for this device is blocked with the explicit reason
      const blockedForDev = (r.body.blocked || []).filter((e: any) => e.deviceId === dev.id && !String(e.pkg || '').trim());
      expect(blockedForDev.length).toBeGreaterThanOrEqual(2);
      for (const b of blockedForDev) {
        expect(String(b.reason || '')).toContain('no package evidence');
      }
    } finally {
      await cleanup([dev.id], cves, pol.id);
    }
  });
});
