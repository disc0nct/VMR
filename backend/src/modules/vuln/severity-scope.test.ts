import { describe, it, expect, afterAll } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
// BE-036: `requireDb()` replaces the skip guard; the `afterAll` `isDbAvailable()`
// is a teardown question and stays.
import { requireDb } from '../../../tests/require-db.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const analyst = () => `Bearer ${jwt.sign({ sub: 'test-analyst', email: 'a@test.local', role: 'Analyst', tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
const uid = () => Math.random().toString(36).slice(2, 8);
const isSqlite = () => (process.env.DATABASE_URL || '').startsWith('file:');

const DEV = 'dev_sevscope_' + uid();
const CVES = ['CVE-2099-SS' + uid().toUpperCase().slice(0, 3) + 'A', 'CVE-2099-SS' + uid().toUpperCase().slice(0, 3) + 'B', 'CVE-2099-SS' + uid().toUpperCase().slice(0, 3) + 'C'];
let createdFindingIds: string[] = [];
let createdVulnIds: string[] = [];

async function setup() {
  let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
  await prisma.device.upsert({
    where: { id: DEV },
    update: {},
    create: { id: DEV, tenantId: (tenant as any).id, hostname: 'sevscope-host', os: 'Linux', osVersion: '22.04', arch: 'x64', group: 'servers', criticality: 3 } as any,
  }).catch(() => {});
  const specs = [
    { cve: CVES[0], risk: 95, kev: true },   // critical + kev
    { cve: CVES[1], risk: 75, kev: false },  // high, not kev
    { cve: CVES[2], risk: 50, kev: true },   // medium + kev
  ];
  for (const s of specs) {
    const vuln: any = await prisma.vulnerability.upsert({
      where: { cveId: s.cve },
      update: { kev: s.kev },
      create: { cveId: s.cve, cvss: 8.0, kev: s.kev, description: 'severity-scope fixture ' + s.cve } as any,
    });
    createdVulnIds.push(vuln.id);
    const f: any = await prisma.finding.create({
      data: { tenantId: (tenant as any).id, deviceId: DEV, vulnerabilityId: vuln.id, status: 'open', riskScore: s.risk, slaDue: new Date(Date.now() + 86400000), evidenceJson: (isSqlite() ? JSON.stringify({ test: true }) : { test: true }) as any } as any,
    });
    createdFindingIds.push(f.id);
  }
}

async function teardown() {
  for (const id of createdFindingIds) await prisma.finding.delete({ where: { id } }).catch(() => {});
  for (const id of createdVulnIds) await prisma.vulnerability.delete({ where: { id } }).catch(() => {});
  await prisma.device.delete({ where: { id: DEV } }).catch(() => {});
  createdFindingIds = [];
  createdVulnIds = [];
}

describe('Scoped severity filter (deviceId x severity x kev)', () => {
  it('applies risk-band cutoffs when deviceId is present and composes with kev', async () => {
    await requireDb('vuln/severity-scope.test.ts');
    await setup();
    try {
      // critical>=90 scoped to device
      const crit = await request(app).get(`/api/v1/findings?deviceId=${DEV}&severity=critical`).set('Authorization', analyst());
      expect(crit.status).toBe(200);
      expect(crit.body.findings.length).toBeGreaterThan(0);
      for (const f of crit.body.findings) {
        expect(f.deviceId).toBe(DEV);
        expect(Number(f.riskScore)).toBeGreaterThanOrEqual(90);
      }
      // high 70-89 scoped
      const high = await request(app).get(`/api/v1/findings?deviceId=${DEV}&severity=high`).set('Authorization', analyst());
      expect(high.status).toBe(200);
      for (const f of high.body.findings) {
        expect(f.deviceId).toBe(DEV);
        expect(Number(f.riskScore)).toBeGreaterThanOrEqual(70);
        expect(Number(f.riskScore)).toBeLessThanOrEqual(89);
      }
      // deviceId x severity x kev composition: critical + kev=true => only the critical kev row
      const critKev = await request(app).get(`/api/v1/findings?deviceId=${DEV}&severity=critical&kev=true`).set('Authorization', analyst());
      expect(critKev.status).toBe(200);
      expect(critKev.body.findings.length).toBe(1);
      expect(critKev.body.findings[0].vulnerability.cveId).toBe(CVES[0]);
      // medium + kev=true => only the medium kev row
      const medKev = await request(app).get(`/api/v1/findings?deviceId=${DEV}&severity=medium&kev=true`).set('Authorization', analyst());
      expect(medKev.status).toBe(200);
      expect(medKev.body.findings.length).toBe(1);
      expect(medKev.body.findings[0].vulnerability.cveId).toBe(CVES[2]);
      // high + kev=true => none (the high row is not kev)
      const highKev = await request(app).get(`/api/v1/findings?deviceId=${DEV}&severity=high&kev=true`).set('Authorization', analyst());
      expect(highKev.status).toBe(200);
      expect(highKev.body.findings.length).toBe(0);
      // low band scoped => none of our fixtures
      const low = await request(app).get(`/api/v1/findings?deviceId=${DEV}&severity=low`).set('Authorization', analyst());
      expect(low.status).toBe(200);
      expect(low.body.findings.length).toBe(0);
    } finally {
      await teardown();
    }
  });

  afterAll(async () => {
    if (await isDbAvailable()) await teardown().catch(() => {});
  });
});
