import { describe, it, expect, afterAll } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { findings as memFindings } from '../vuln/routes.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
function bearer(role: string) {
  return `Bearer ${jwt.sign({ sub: 'test-' + role.toLowerCase(), email: `${role.toLowerCase()}@test.local`, role, tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
}

// Audit fix 2c: report endpoints cap their in-memory load via ?limit
// (default 1000). With limit=1 exactly ONE finding feeds the metrics, so
// metrics.findings.total must be 1 even if the fleet holds more.
describe('report summary cap (?limit threading, audit fix 2c)', () => {
  const CVES = ['CVE-2099-03911', 'CVE-2099-03912'];
  const devId = 'dev_rep_cap_' + Math.random().toString(36).slice(2, 6);
  const made: { findingIds: string[]; vulnIds: string[]; deviceId: string; memIds: string[] } = { findingIds: [], vulnIds: [], deviceId: devId, memIds: [] };

  it('limit=1 caps the slice: metrics.findings.total === 1', async () => {
    const dbOk = await isDbAvailable();
    if (dbOk) {
      let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
      if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
      await prisma.device.create({ data: { id: devId, tenantId: tenant.id, hostname: 'report-cap-e2e', os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 3, group: 'servers' } as any }).catch(() => null);
      for (const cve of CVES) {
        let vuln = await prisma.vulnerability.findUnique({ where: { cveId: cve } });
        if (!vuln) vuln = await prisma.vulnerability.create({ data: { cveId: cve, cvss: 9.8, kev: true, description: 'report cap fixture' } as any });
        const f = await prisma.finding.create({ data: { tenantId: tenant.id, deviceId: devId, vulnerabilityId: vuln.id, status: 'open', riskScore: 95, firstSeen: new Date(), lastSeen: new Date(), slaDue: new Date(Date.now() + 86400000) } as any });
        made.findingIds.push(f.id);
        made.vulnIds.push(vuln.id);
      }
    } else {
      for (const cve of CVES) {
        const vuln = { id: 'v_cap_' + cve.slice(-3), cveId: cve, cvss: 9.8, kev: true, description: 'report cap fixture' };
        const f: any = {
          id: 'f_cap_' + cve.slice(-3), tenantId: 't_default', deviceId: devId, vulnerabilityId: vuln.id,
          vulnerability: vuln, status: 'open', riskScore: 95,
          firstSeen: new Date().toISOString(), lastSeen: new Date().toISOString(),
          slaDue: new Date(Date.now() + 86400000).toISOString(), evidenceJson: {}, device: { id: devId, group: 'servers' },
        };
        memFindings.push(f);
        made.memIds.push(f.id);
      }
    }
    const res = await request(app).get('/api/v1/reports/summary?limit=1').set('Authorization', bearer('Analyst'));
    expect(res.status).toBe(200);
    // exactly one finding loaded into the capped slice (2+ exist for this fixture)
    expect(res.body.findings.total).toBe(1);
  });

  it('limit=2 loads both fixture findings; trends/compliance accept ?limit too', async () => {
    const s = await request(app).get('/api/v1/reports/summary?limit=2').set('Authorization', bearer('Analyst'));
    expect(s.status).toBe(200);
    expect(s.body.findings.total).toBe(2);
    const t = await request(app).get('/api/v1/reports/trends?limit=2').set('Authorization', bearer('Analyst'));
    expect(t.status).toBe(200);
    const c = await request(app).get('/api/v1/reports/compliance?limit=2').set('Authorization', bearer('Analyst'));
    expect(c.status).toBe(200);
  });

  afterAll(async () => {
    const dbOk = await isDbAvailable();
    if (dbOk) {
      await prisma.finding.deleteMany({ where: { id: { in: made.findingIds } } }).catch(() => {});
      await prisma.device.deleteMany({ where: { id: devId } }).catch(() => {});
      if (made.vulnIds.length) {
        await prisma.vulnerability.deleteMany({ where: { id: { in: made.vulnIds } } }).catch(() => {});
      }
    }
    for (const id of made.memIds) {
      const i = memFindings.findIndex((f: any) => f.id === id);
      if (i >= 0) memFindings.splice(i, 1);
    }
  });
});
