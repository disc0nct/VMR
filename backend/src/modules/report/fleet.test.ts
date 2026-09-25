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

// Dashboard FINDINGS card showed capped-slice numbers (total 1000, severity
// buckets summed to the 500-row default page, not the fleet). metrics.findings
// now carries an exact fleet-wide `fleet` object alongside the capped slice:
// counts via cheap count() queries (no row loading — the OOM cap still
// governs the in-memory slice, and ?limit threading is unchanged).
describe('report summary fleet totals (dashboard FINDINGS card)', () => {
  const devId = 'dev_rep_fleet_' + Math.random().toString(36).slice(2, 6);
  const cve = 'CVE-2099-03991';
  const made: { findingIds: string[]; vulnIds: string[]; memIds: string[] } = { findingIds: [], vulnIds: [], memIds: [] };

  async function fleet(expectSliceOne = true) {
    const res = await request(app).get('/api/v1/reports/summary?limit=1').set('Authorization', bearer('Analyst'));
    expect(res.status).toBe(200);
    // cap semantics preserved: the slice still honors ?limit (only asserted
    // while fixtures are present — after the sweep the slice is empty)
    if (expectSliceOne) expect(res.body.findings.total).toBe(1);
    return res.body.findings.fleet;
  }

  it('exposes exact fleet counts that ignore ?limit', async () => {
    const dbOk = await isDbAvailable();
    if (dbOk) {
      let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
      if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
      await prisma.device.create({ data: { id: devId, tenantId: tenant.id, hostname: 'report-fleet-e2e', os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 3, group: 'servers' } as any }).catch(() => null);
      let vuln = await prisma.vulnerability.findUnique({ where: { cveId: cve } });
      if (!vuln) vuln = await prisma.vulnerability.create({ data: { cveId: cve, cvss: 9.8, kev: true, description: 'report fleet fixture' } as any });
      // critical (95) + KEV + overdue-open: moves total/kev/critical/overdue/severity.critical by exactly 1
      const f = await prisma.finding.create({ data: { tenantId: tenant.id, deviceId: devId, vulnerabilityId: vuln.id, status: 'open', riskScore: 95, firstSeen: new Date(), lastSeen: new Date(), slaDue: new Date(Date.now() - 3600000) } as any });
      made.findingIds.push(f.id);
      made.vulnIds.push(vuln.id);
    } else {
      const vuln = { id: 'v_flt_991', cveId: cve, cvss: 9.8, kev: true, description: 'report fleet fixture' };
      memFindings.push({ id: 'f_flt_991', tenantId: 't_default', deviceId: devId, vulnerabilityId: vuln.id, vulnerability: vuln, status: 'open', riskScore: 95, firstSeen: new Date().toISOString(), lastSeen: new Date().toISOString(), slaDue: new Date(Date.now() - 3600000).toISOString(), evidenceJson: {}, device: { id: devId, group: 'servers' } } as any);
      made.memIds.push('f_flt_991');
    }

    const before = await fleet();
    for (const k of ['total', 'kev', 'critical', 'overdue']) expect(typeof before[k]).toBe('number');

    // severity buckets always sum to the fleet total (the reported invariant)
    const sev = before.severity;
    expect(sev.critical + sev.high + sev.medium + sev.low).toBe(before.total);

    // nextKev is null or a well-formed earliest-SLA open KEV pointer
    if (before.nextKev !== null) {
      expect(typeof before.nextKev.cveId).toBe('string');
      expect(typeof before.nextKev.slaDue).toBe('string');
    }
  });

  it('fixture finding shifts exact counts by exactly 1 (proves full-table scan, not slice)', async () => {
    const a = await fleet();
    // remove the fixture created above, re-read, diff must be exactly 1
    const dbOk = await isDbAvailable();
    if (dbOk) {
      await prisma.finding.deleteMany({ where: { id: { in: made.findingIds } } }).catch(() => {});
      made.findingIds = [];
    } else {
      for (const id of made.memIds) {
        const i = memFindings.findIndex((f: any) => f.id === id);
        if (i >= 0) memFindings.splice(i, 1);
      }
      made.memIds = [];
    }
    const b = await fleet(false);
    expect(a.total - b.total).toBe(1);
    expect(a.kev - b.kev).toBe(1);
    expect(a.critical - b.critical).toBe(1);
    expect(a.overdue - b.overdue).toBe(1);
    expect(a.severity.critical - b.severity.critical).toBe(1);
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
