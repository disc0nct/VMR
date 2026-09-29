import { describe, it, expect, afterAll } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
function bearer(role: string) {
  return `Bearer ${jwt.sign({ sub: 'test-' + role.toLowerCase(), email: `${role.toLowerCase()}@test.local`, role, tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
}

// /reports/summary caps findings.total at the ?limit slice while fleet totals
// are uncapped — consumers misread the capped number as the fleet size.
// Backward-compatible fix under test: existing fields keep their (capped)
// values, and every capped section gains `totalCapped: boolean` +
// `totalUncapped: number`.
describe('report summary totals clarity (totalCapped/totalUncapped)', () => {
  const devId = 'dev_rep_clr_' + Math.random().toString(36).slice(2, 6);
  const CVES = ['CVE-2099-03921', 'CVE-2099-03922'];
  const made: { findingIds: string[]; vulnIds: string[] } = { findingIds: [], vulnIds: [] };

  async function seed() {
    let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
    await prisma.device.create({ data: { id: devId, tenantId: tenant.id, hostname: 'report-clarity-e2e', os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 3, group: 'servers' } as any }).catch(() => null);
    for (const cve of CVES) {
      let vuln = await prisma.vulnerability.findUnique({ where: { cveId: cve } });
      if (!vuln) vuln = await prisma.vulnerability.create({ data: { cveId: cve, cvss: 9.8, kev: true, description: 'totals clarity fixture' } as any });
      const f = await prisma.finding.create({ data: { tenantId: tenant.id, deviceId: devId, vulnerabilityId: vuln.id, status: 'open', riskScore: 95, firstSeen: new Date(), lastSeen: new Date(), slaDue: new Date(Date.now() + 86400000) } as any });
      made.findingIds.push(f.id);
      made.vulnIds.push(vuln.id);
    }
  }

  it('limit=1: slice stays capped but flags itself and names the uncapped total', async () => {
        await requireDb('totals-clarity');
    await seed();
    const res = await request(app).get('/api/v1/reports/summary?limit=1').set('Authorization', bearer('Analyst'));
    expect(res.status).toBe(200);
    const f = res.body.findings;
    // existing capped semantics untouched
    expect(f.total).toBe(1);
    // new clarity fields
    expect(typeof f.totalCapped).toBe('boolean');
    expect(typeof f.totalUncapped).toBe('number');
    expect(f.totalUncapped).toBeGreaterThanOrEqual(f.total);
    expect(f.totalCapped).toBe(f.totalUncapped > f.total);
    // uncapped count agrees with the exact fleet total (same population)
    if (f.fleet) {
      expect(f.totalUncapped).toBe(f.fleet.total);
      expect(f.totalCapped).toBe(true); // seeded DB holds far more than 1 finding
    }
  });

  it('default summary carries the clarity pair on findings, devices and remediation', async () => {
        await requireDb('totals-clarity');
    const res = await request(app).get('/api/v1/reports/summary').set('Authorization', bearer('Analyst'));
    expect(res.status).toBe(200);
    for (const section of [res.body.findings, res.body.devices, res.body.remediation]) {
      expect(typeof section.totalCapped).toBe('boolean');
      expect(typeof section.totalUncapped).toBe('number');
      expect(section.totalUncapped).toBeGreaterThanOrEqual(section.total);
      expect(section.totalCapped).toBe(section.totalUncapped > section.total);
    }
    expect(res.body.findings.totalUncapped).toBe(res.body.findings.fleet.total);
  });

  afterAll(async () => {
    if (!(await isDbAvailable())) return;
    await prisma.finding.deleteMany({ where: { id: { in: made.findingIds } } }).catch(() => {});
    await prisma.device.deleteMany({ where: { id: devId } }).catch(() => {});
    if (made.vulnIds.length) await prisma.vulnerability.deleteMany({ where: { id: { in: made.vulnIds } } }).catch(() => {});
  });
});
