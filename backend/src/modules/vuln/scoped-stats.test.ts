import { describe, it, expect, afterAll } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { findings, vulns } from './routes.js';
import { ensureTestUser, testToken } from '../../../tests/jwt-test-helper.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const analyst = () =>
  `Bearer ${jwt.sign({ sub: 'test-analyst', email: 'a@test.local', role: 'Analyst', tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
const uid = () => Math.random().toString(36).slice(2, 8);
const isSqlite = () => (process.env.DATABASE_URL || '').startsWith('file:');

const DEV = 'dev_scoped_' + uid();
const OTHER_DEV = 'dev_scoped_other_' + uid();
const CVES = ['CVE-2099-SC' + uid().toUpperCase() + 'A', 'CVE-2099-SC' + uid().toUpperCase() + 'B', 'CVE-2099-SC' + uid().toUpperCase() + 'C'];
let createdFindingIds: string[] = [];
let createdVulnIds: string[] = [];

async function ensureDevice(id: string, tenantId: string) {
  const dbOk = await isDbAvailable();
  if (dbOk) {
    await prisma.device
      .upsert({
        where: { id },
        update: {},
        create: { id, tenantId, hostname: 'scoped-host-' + id, os: 'Linux', osVersion: '22.04', arch: 'x64', group: 'servers', criticality: 3 } as any,
      })
      .catch(() => {});
  }
}

async function createScopedFinding(opts: { cve: string; kev: boolean; risk: number; deviceId: string; slaDue: Date; kevDueDate?: Date }) {
  const dbOk = await isDbAvailable();
  if (dbOk) {
    let tenant: any = await prisma.tenant.findFirst({ where: { name: 'default' } });
    if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
    await ensureDevice(opts.deviceId, (tenant as any).id);
    const vuln: any = await prisma.vulnerability.upsert({
      where: { cveId: opts.cve },
      update: { kev: opts.kev, ...(opts.kevDueDate ? { kevDueDate: opts.kevDueDate } : {}) },
      create: { cveId: opts.cve, cvss: 9.0, kev: opts.kev, ...(opts.kevDueDate ? { kevDueDate: opts.kevDueDate } : {}), description: 'scoped-stats fixture ' + opts.cve } as any,
    });
    createdVulnIds.push(vuln.id);
    const f: any = await prisma.finding.create({
      data: {
        tenantId: (tenant as any).id,
        deviceId: opts.deviceId,
        vulnerabilityId: vuln.id,
        status: 'open',
        riskScore: opts.risk,
        slaDue: opts.slaDue,
        evidenceJson: (isSqlite() ? JSON.stringify({ test: true }) : { test: true }) as any,
      } as any,
    });
    createdFindingIds.push(f.id);
    return f;
  }
  let vuln = vulns.find((v: any) => v.cveId === opts.cve);
  if (!vuln) {
    vuln = { id: 'v_sc_' + uid(), cveId: opts.cve, cvss: 9.0, kev: opts.kev, description: 'scoped-stats fixture ' + opts.cve };
    vulns.push(vuln);
    createdVulnIds.push(vuln.id);
  } else {
    vuln.kev = opts.kev;
  }
  const f: any = {
    id: 'f_sc_' + uid(),
    tenantId: 't_default',
    deviceId: opts.deviceId,
    vulnerabilityId: vuln.id,
    vulnerability: vuln,
    status: 'open',
    riskScore: opts.risk,
    firstSeen: new Date().toISOString(),
    lastSeen: new Date().toISOString(),
    slaDue: opts.slaDue.toISOString(),
    evidenceJson: { test: true },
    device: { id: opts.deviceId, group: 'servers', hostname: 'scoped-host' },
  };
  findings.push(f);
  createdFindingIds.push(f.id);
  return f;
}

async function setup() {
  const past = new Date(Date.now() - 86400000);
  const future = new Date(Date.now() + 86400000);
  // DEV: 1x critical+kev+overdue, 1x high non-kev not-overdue
  await createScopedFinding({ cve: CVES[0], kev: true, risk: 95, deviceId: DEV, slaDue: past });
  await createScopedFinding({ cve: CVES[1], kev: false, risk: 75, deviceId: DEV, slaDue: future });
  // OTHER_DEV: 1x critical+kev not-overdue (must NOT leak into DEV scoped counts)
  await createScopedFinding({ cve: CVES[2], kev: true, risk: 96, deviceId: OTHER_DEV, slaDue: future });
}

async function teardown() {
  try {
    const dbOk = await isDbAvailable();
    if (dbOk) {
      for (const id of createdFindingIds) {
        try { await prisma.finding.delete({ where: { id } }); } catch {}
      }
      for (const id of createdVulnIds) {
        try { await prisma.vulnerability.delete({ where: { id } }); } catch {}
      }
      try { await prisma.device.deleteMany({ where: { id: DEV } }); } catch {}
      try { await prisma.device.deleteMany({ where: { id: OTHER_DEV } }); } catch {}
    } else {
    for (const id of createdFindingIds) {
      const idx = findings.findIndex((f: any) => f.id === id);
      if (idx >= 0) findings.splice(idx, 1);
    }
    for (const id of createdVulnIds) {
      const idx = vulns.findIndex((v: any) => v.id === id);
      if (idx >= 0) vulns.splice(idx, 1);
    }
    }
  } catch {}
  createdFindingIds = [];
  createdVulnIds = [];
}

describe('findings scopedStats (per-device counts alongside global stats)', () => {
  it('deviceId-filtered request returns scopedStats.total == total and scopedStats.total <= stats.total', async () => {
    await setup();
    try {
      const res = await request(app).get(`/api/v1/findings?deviceId=${DEV}`).set('Authorization', analyst());
      expect(res.status).toBe(200);
      expect(res.body.scopedStats).toBeDefined();
      expect(res.body.scopedStats.total).toBe(res.body.total);
      expect(res.body.scopedStats.total).toBeLessThanOrEqual(res.body.stats.total);
      // kev/critical/overdue scoped counts respect deviceId (2 rows on DEV:
      // 1 kev, 1 critical, 1 overdue - the OTHER_DEV critical+kev row excluded)
      expect(res.body.scopedStats.kevCount).toBe(1);
      expect(res.body.scopedStats.critical).toBe(1);
      expect(res.body.scopedStats.overdue).toBe(1);
    } finally {
      await teardown();
    }
  });

  it('unfiltered request has scopedStats == stats', async () => {
    // includeDismissed=true disables the default dismissed/exclusion hiding so
    // the active filter set is empty (single-tenant fleet) and scoped == global.
    // limit=1 keeps the payload tiny; stats/scopedStats are pre-pagination.
    const res = await request(app).get('/api/v1/findings?includeDismissed=true&limit=1').set('Authorization', analyst());
    expect(res.status).toBe(200);
    expect(res.body.scopedStats).toBeDefined();
    expect(res.body.scopedStats).toEqual(res.body.stats);
  });

  /**
   * P1 Task 5: the list built `if (tenantId) where.tenantId = tenantId`, so a
   * claim that resolved to NO tenant removed the predicate entirely and the
   * caller got the platform's findings AND its platform-wide stats. An
   * unidentifiable tenant is a controlled failure, not a licence to aggregate
   * everything.
   */
  it('an unresolvable tenant claim is refused and never becomes a platform-wide stat', async () => {
    await setup();
    const sub = `scoped-ghost-${uid()}`;
    try {
      await ensureTestUser(sub, 'Analyst');
      const ghost = `scoped-claim-does-not-exist-${uid()}`;
      const res = await request(app)
        .get('/api/v1/findings')
        .set('Authorization', `Bearer ${testToken({ sub, role: 'Analyst', tenantId: ghost })}`);
      expect([404, 503], `-> ${res.status} ${JSON.stringify(res.body).slice(0, 200)}`).toContain(res.status);
      const body = JSON.stringify(res.body);
      expect(body).not.toContain(DEV);
      expect(body).not.toContain(OTHER_DEV);
      // No aggregate at all — a zeroed dashboard is a different lie from a
      // platform-wide one, but the honest answer here is "I cannot scope you".
      expect(res.body.stats ?? null).toBeNull();
      expect(res.body.scopedStats ?? null).toBeNull();
    } finally {
      await prisma.user.deleteMany({ where: { id: sub } }).catch(() => {});
      await teardown();
    }
  });

  it('a past CISA KEV deadline counts overdue even when the SLA is in the future (F-01)', async () => {
    const cve = 'CVE-2099-KEVSC' + uid().toUpperCase();
    await createScopedFinding({
      cve, kev: true, risk: 95, deviceId: DEV,
      slaDue: new Date(Date.now() + 30 * 86400000),
      kevDueDate: new Date(Date.now() - 86400000),
    });
    try {
      const res = await request(app).get(`/api/v1/findings?deviceId=${DEV}`).set('Authorization', analyst());
      expect(res.status).toBe(200);
      // Positive control: the row's SLA really is in the future.
      const row = res.body.findings.find((f: any) => f.vulnerability?.cveId === cve);
      expect(row, 'the fixture was not returned').toBeTruthy();
      expect(new Date(row.slaDue).getTime()).toBeGreaterThan(Date.now());
      expect(res.body.scopedStats.overdue, 'a past KEV deadline was not counted').toBe(1);
      expect(row.overdue).toBe(true);
      expect(row.overdueSource).toBe('kev');
      expect(row.effectiveDue).toBe(new Date(row.vulnerability.kevDueDate).toISOString());
    } finally {
      await teardown();
    }
  });

  afterAll(async () => {
    await teardown().catch(() => {});
  });
});
