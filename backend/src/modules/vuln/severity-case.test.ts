import { describe, it, expect, afterAll } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { prisma } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';
import { normalizeSeverityBand } from './routes.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const analyst = () => `Bearer ${jwt.sign({ sub: 'test-analyst', email: 'a@test.local', role: 'Analyst', tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
const uid = () => Math.random().toString(36).slice(2, 8);
const isSqlite = () => (process.env.DATABASE_URL || '').startsWith('file:');

// ?severity= is case-insensitive: `high`, `High`, `HIGH` (and surrounding
// whitespace) all resolve to the canonical 70–89 band in both the DB and
// fallback paths. Previously a capitalized value could silently miss the band
// and return the unfiltered set.
describe('findings ?severity= case-insensitivity', () => {
  it('normalizeSeverityBand maps every casing to the same band', () => {
    expect(normalizeSeverityBand('high')).toEqual({ gte: 70, lte: 89 });
    expect(normalizeSeverityBand('High')).toEqual({ gte: 70, lte: 89 });
    expect(normalizeSeverityBand('HIGH')).toEqual({ gte: 70, lte: 89 });
    expect(normalizeSeverityBand('  hIgH  ')).toEqual({ gte: 70, lte: 89 });
    expect(normalizeSeverityBand('critical')).toEqual({ gte: 90 });
    expect(normalizeSeverityBand('Critical')).toEqual({ gte: 90 });
    expect(normalizeSeverityBand('CRITICAL')).toEqual({ gte: 90 });
    expect(normalizeSeverityBand('medium')).toEqual({ gte: 40, lte: 69 });
    expect(normalizeSeverityBand('Medium')).toEqual({ gte: 40, lte: 69 });
    expect(normalizeSeverityBand('low')).toEqual({ gte: 0, lte: 39 });
    expect(normalizeSeverityBand('Low')).toEqual({ gte: 0, lte: 39 });
    expect(normalizeSeverityBand('all')).toBeNull();
    expect(normalizeSeverityBand('All')).toBeNull();
    expect(normalizeSeverityBand('ALL')).toBeNull();
    expect(normalizeSeverityBand('')).toBeNull();
    expect(normalizeSeverityBand(undefined)).toBeNull();
    expect(normalizeSeverityBand('nonsense')).toBeNull();
  });

  it('API: high/High/HIGH return the identical filtered set', async () => {
    await requireDb('vuln/severity-case.test.ts');
    const tag = uid();
    const devId = 'dev_sevcase_' + tag;
    const cveHigh = 'CVE-2099-SC' + tag.toUpperCase().slice(0, 4) + 'H';
    const cveCrit = 'CVE-2099-SC' + tag.toUpperCase().slice(0, 4) + 'C';
    const createdFindingIds: string[] = [];
    const createdVulnIds: string[] = [];
    try {
      let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
      if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
      await prisma.device.create({
        data: { id: devId, tenantId: (tenant as any).id, hostname: 'sevcase-host', os: 'Linux', osVersion: '22.04', arch: 'x64', group: 'servers', criticality: 3 } as any,
      }).catch(() => null);
      const mk = async (cve: string, risk: number) => {
        const vuln: any = await prisma.vulnerability.upsert({
          where: { cveId: cve },
          update: {},
          create: { cveId: cve, cvss: 8.0, kev: false, description: 'severity-case fixture ' + cve } as any,
        });
        createdVulnIds.push(vuln.id);
        const f: any = await prisma.finding.create({
          data: {
            tenantId: (tenant as any).id, deviceId: devId, vulnerabilityId: vuln.id,
            status: 'open', riskScore: risk, slaDue: new Date(Date.now() + 86400000),
            evidenceJson: (isSqlite() ? JSON.stringify({ test: true }) : { test: true }) as any,
          } as any,
        });
        createdFindingIds.push(f.id);
        return f;
      };
      await mk(cveHigh, 75); // high band 70–89
      await mk(cveCrit, 95); // critical band >= 90

      const get = (sev: string) =>
        request(app).get(`/api/v1/findings?deviceId=${devId}&severity=${encodeURIComponent(sev)}`).set('Authorization', analyst());
      const lower = await get('high');
      const capital = await get('High');
      const upper = await get('HIGH');
      expect(lower.status).toBe(200);
      expect(capital.status).toBe(200);
      expect(upper.status).toBe(200);
      for (const r of [lower, capital, upper]) {
        expect(r.body.findings.length).toBe(1);
        expect(r.body.findings[0].vulnerability.cveId).toBe(cveHigh);
        expect(Number(r.body.findings[0].riskScore)).toBeGreaterThanOrEqual(70);
        expect(Number(r.body.findings[0].riskScore)).toBeLessThanOrEqual(89);
      }
      // Same ids regardless of casing.
      expect(capital.body.findings.map((f: any) => f.id)).toEqual(lower.body.findings.map((f: any) => f.id));
      expect(upper.body.findings.map((f: any) => f.id)).toEqual(lower.body.findings.map((f: any) => f.id));

      // Critical casing agrees too, and excludes the high row.
      const critLower = await get('critical');
      const critCap = await get('Critical');
      expect(critLower.body.findings.length).toBe(1);
      expect(critCap.body.findings.map((f: any) => f.id)).toEqual(critLower.body.findings.map((f: any) => f.id));
      expect(critLower.body.findings[0].vulnerability.cveId).toBe(cveCrit);
    } finally {
      for (const id of createdFindingIds) await prisma.finding.delete({ where: { id } }).catch(() => {});
      for (const id of createdVulnIds) await prisma.vulnerability.delete({ where: { id } }).catch(() => {});
      await prisma.device.delete({ where: { id: devId } }).catch(() => {});
    }
  });

  afterAll(async () => {
    // Per-test finally blocks own their fixtures; nothing shared to sweep.
  });
});
