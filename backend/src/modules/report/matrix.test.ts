import { describe, it, expect, afterAll } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { findings as memFindings } from '../vuln/routes.js';
import { computeOsSeverityMatrix, bucketOsForMatrix } from './summary.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
function bearer(role: string) {
  return `Bearer ${jwt.sign({ sub: 'test-' + role.toLowerCase(), email: `${role.toLowerCase()}@test.local`, role, tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
}

function cell(matrix: any[], os: string, band: string): number {
  const row = matrix.find((r: any) => r.os === os);
  if (!row) throw new Error('missing os row ' + os);
  return row[band];
}

describe('report summary osSeverityMatrix', () => {
  it('exposes Windows/Linux/Other rows and buckets sum to findings.total', async () => {
    const res = await request(app).get('/api/v1/reports/summary').set('Authorization', bearer('Analyst'));
    expect(res.status).toBe(200);
    const m = res.body.osSeverityMatrix;
    expect(Array.isArray(m)).toBe(true);
    expect(m.map((r: any) => r.os).sort()).toEqual(['Linux', 'Other', 'Windows']);
    for (const row of m) {
      for (const k of ['critical', 'high', 'medium', 'low']) {
        expect(typeof row[k]).toBe('number');
        expect(row[k]).toBeGreaterThanOrEqual(0);
      }
    }
    const sum = m.reduce((a: number, r: any) => a + r.critical + r.high + r.medium + r.low, 0);
    expect(sum).toBe(res.body.findings.total);
  });

  it('bands follow riskScore thresholds (>=90/70/40)', () => {
    const mk = (riskScore: number, os: string) => ({ riskScore, device: { os } });
    // Boundaries: 90 critical, 89 high, 70 high, 69 medium, 40 medium, 39 low
    const m = computeOsSeverityMatrix([
      mk(95, 'Windows'), mk(90, 'Windows'),
      mk(89, 'Linux'), mk(70, 'Linux'),
      mk(69, 'Linux'), mk(40, 'Other'),
      mk(39, 'Other'), mk(0, 'Other'),
    ]);
    expect(cell(m, 'Windows', 'critical')).toBe(2);
    expect(cell(m, 'Windows', 'high')).toBe(0);
    expect(cell(m, 'Linux', 'high')).toBe(2);
    expect(cell(m, 'Linux', 'medium')).toBe(1);
    expect(cell(m, 'Other', 'medium')).toBe(1);
    expect(cell(m, 'Other', 'low')).toBe(2);
  });

  it('buckets mirror the OS split (windows/linux/ubuntu/debian, else Other)', () => {
    expect(bucketOsForMatrix({ device: { os: 'Windows 11' } })).toBe('Windows');
    expect(bucketOsForMatrix({ device: { os: 'WINDOWS Server' } })).toBe('Windows');
    expect(bucketOsForMatrix({ device: { os: 'Ubuntu 22.04' } })).toBe('Linux');
    expect(bucketOsForMatrix({ device: { os: 'Debian 12' } })).toBe('Linux');
    expect(bucketOsForMatrix({ device: { os: 'Linux' } })).toBe('Linux');
    expect(bucketOsForMatrix({ device: { os: 'macOS 14' } })).toBe('Other');
    expect(bucketOsForMatrix({ device: { os: '' } })).toBe('Other');
    expect(bucketOsForMatrix({})).toBe('Other');
  });

  it('empty-fleet matrix is zeros', () => {
    expect(computeOsSeverityMatrix([])).toEqual([
      { os: 'Windows', critical: 0, high: 0, medium: 0, low: 0 },
      { os: 'Linux', critical: 0, high: 0, medium: 0, low: 0 },
      { os: 'Other', critical: 0, high: 0, medium: 0, low: 0 },
    ]);
  });

  // Proves the matrix counts the same finding set the summary uses. The slice
  // is capped (?limit, max 5000) and the dev fleet exceeds the cap, so the
  // total may stay pinned at the cap while a high-risk fixture displaces the
  // lowest-risk row: assert the fixture cell grows by 1 and the buckets still
  // sum to the summary total (in a small fleet the total grows instead, but
  // the cell delta and the sum invariant hold either way).
  const devId = 'dev_rep_mtx_' + Math.random().toString(36).slice(2, 6);
  const cve = 'CVE-2099-03971';
  const made: { findingIds: string[]; vulnIds: string[]; memIds: string[] } = { findingIds: [], vulnIds: [], memIds: [] };

  async function snapshot(limit = 5000) {
    const res = await request(app).get(`/api/v1/reports/summary?limit=${limit}`).set('Authorization', bearer('Analyst'));
    expect(res.status).toBe(200);
    return res.body;
  }

  it('fixture finding shifts its matrix cell by exactly 1', async () => {
    const dbOk = await isDbAvailable();
    // Use the max cap so the slice holds the whole dev fleet (<5000 rows);
    // with the default 1000 cap a full fleet would displace instead of grow.
    const before = await snapshot();
    if (dbOk) {
      let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
      if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
      await prisma.device.create({ data: { id: devId, tenantId: tenant.id, hostname: 'report-matrix-e2e', os: 'Windows 11', osVersion: '10.0.22631', arch: 'x64', criticality: 4, group: 'servers' } as any }).catch(() => null);
      let vuln = await prisma.vulnerability.findUnique({ where: { cveId: cve } });
      if (!vuln) vuln = await prisma.vulnerability.create({ data: { cveId: cve, cvss: 9.8, kev: true, description: 'report matrix fixture' } as any });
      const f = await prisma.finding.create({ data: { tenantId: tenant.id, deviceId: devId, vulnerabilityId: vuln.id, status: 'open', riskScore: 95, firstSeen: new Date(), lastSeen: new Date(), slaDue: new Date(Date.now() + 86400000) } as any });
      made.findingIds.push(f.id);
      made.vulnIds.push(vuln.id);
    } else {
      const vuln = { id: 'v_mtx_971', cveId: cve, cvss: 9.8, kev: true, description: 'report matrix fixture' };
      memFindings.push({ id: 'f_mtx_971', tenantId: 't_default', deviceId: devId, vulnerabilityId: vuln.id, vulnerability: vuln, status: 'open', riskScore: 95, firstSeen: new Date().toISOString(), lastSeen: new Date().toISOString(), slaDue: new Date(Date.now() + 86400000).toISOString(), evidenceJson: {}, device: { id: devId, os: 'Windows 11', hostname: 'report-matrix-e2e' } } as any);
      made.memIds.push('f_mtx_971');
    }
    const after = await snapshot();
    const sumOf = (b: any) => b.osSeverityMatrix.reduce((a: number, r: any) => a + r.critical + r.high + r.medium + r.low, 0);
    expect(sumOf(before)).toBe(before.findings.total);
    expect(sumOf(after)).toBe(after.findings.total);
    const winCrit = (b: any) => b.osSeverityMatrix.find((r: any) => r.os === 'Windows').critical;
    expect(winCrit(after) - winCrit(before)).toBe(1);
  });

  afterAll(async () => {
    const dbOk = await isDbAvailable();
    if (dbOk) {
      if (made.findingIds.length) await prisma.finding.deleteMany({ where: { id: { in: made.findingIds } } }).catch(() => {});
      await prisma.device.deleteMany({ where: { id: devId } }).catch(() => {});
      if (made.vulnIds.length) await prisma.vulnerability.deleteMany({ where: { id: { in: made.vulnIds } } }).catch(() => {});
    }
    for (const id of made.memIds) {
      const i = memFindings.findIndex((f: any) => f.id === id);
      if (i >= 0) memFindings.splice(i, 1);
    }
  });
});
