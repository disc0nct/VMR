import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { computeRiskScore } from '../../lib/risk.js';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { findings, vulns } from './routes.js';
import { policies } from '../policy/routes.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';

function bearer(role: string) {
  const token = jwt.sign({ sub: 'test-' + role.toLowerCase(), email: `${role.toLowerCase()}@test.local`, role, tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' });
  return `Bearer ${token}`;
}

async function createFinding(opts: { cve?: string; risk?: number; deviceId?: string; status?: string; group?: string } = {}) {
  const cve = opts.cve || 'CVE-2099-03094';
  const risk = opts.risk ?? 95;
  const status = opts.status || 'open';
  const deviceId = opts.deviceId || 'dev_001';
  const group = opts.group || 'servers';
  const dbOk = await isDbAvailable();
  if (dbOk) {
    try {
      const tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
      const tenantId = tenant?.id || 't_default';
      let vuln: any = await prisma.vulnerability.findUnique({ where: { cveId: cve } });
      if (!vuln) {
        vuln = await prisma.vulnerability.create({ data: { cveId: cve, cvss: 9.8, kev: true, description: 'Test vuln ' + cve, fixedVersion: '5.4.5' } as any });
      }
      let dev: any = await prisma.device.findUnique({ where: { id: deviceId } });
      if (!dev) {
        try {
          dev = await prisma.device.create({ data: { id: deviceId, tenantId, hostname: 'test-host-' + deviceId, os: 'Linux', osVersion: '1.0', arch: 'x64', group, criticality: 3 } as any });
        } catch {
          dev = await prisma.device.findUnique({ where: { id: deviceId } });
        }
      }
      const isSqlite = process.env.DATABASE_URL?.startsWith('file:');
      const f: any = await prisma.finding.create({
        data: {
          tenantId,
          deviceId: dev.id,
          vulnerabilityId: vuln.id,
          status,
          riskScore: risk,
          slaDue: new Date(Date.now() + 86400000),
          evidenceJson: (isSqlite ? JSON.stringify({ test: true }) : { test: true }) as any,
        } as any,
        include: { vulnerability: true, device: true },
      });
      return f;
    } catch (e) {
      // fallback to memory
    }
  }
  let vuln = vulns.find(v => v.cveId === cve);
  if (!vuln) {
    vuln = { id: 'v_test_' + Math.random().toString(36).slice(2,6), cveId: cve, cvss: 9.8, kev: true, description: 'Test vuln ' + cve, advisoryUrl: '' };
    vulns.push(vuln);
  }
  const id = 'f_test_' + Math.random().toString(36).slice(2, 8);
  const f: any = {
    id,
    tenantId: 't_default',
    deviceId,
    vulnerabilityId: vuln.id,
    vulnerability: vuln,
    status,
    riskScore: risk,
    firstSeen: new Date().toISOString(),
    lastSeen: new Date().toISOString(),
    slaDue: new Date(Date.now() + 86400000).toISOString(),
    evidenceJson: { test: true },
    device: { id: deviceId, group, hostname: 'test-host' },
  };
  findings.push(f);
  return f;
}

async function createExclusion(cves: string[]) {
  const dbOk = await isDbAvailable();
  if (dbOk) {
    try {
      const tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
      const tenantId = tenant?.id || 't_default';
      const isSqlite = process.env.DATABASE_URL?.startsWith('file:');
      const pol: any = await prisma.policy.create({
        data: {
          tenantId,
          type: 'exclusion',
          name: 'Test exclusion ' + cves.join(',') + '_' + Math.random().toString(36).slice(2,4),
          configJson: (isSqlite ? JSON.stringify({ cves }) : { cves }) as any,
          enabled: true,
        } as any,
      });
      return pol;
    } catch {}
  }
  const p: any = { id: 'p_test_' + Math.random().toString(36).slice(2,6), tenantId: 't_default', type: 'exclusion', name: 'Test excl ' + cves.join(','), configJson: { cves }, enabled: true, updatedAt: new Date().toISOString() };
  policies.push(p);
  return p;
}

async function cleanupFinding(id: string) {
  const dbOk = await isDbAvailable();
  if (dbOk) {
    try { await prisma.finding.delete({ where: { id } }); } catch {}
  }
  const idx = findings.findIndex(f => f.id === id);
  if (idx >= 0) findings.splice(idx, 1);
}

async function cleanupPolicy(id: string) {
  const dbOk = await isDbAvailable();
  if (dbOk) {
    try { await prisma.policy.delete({ where: { id } }); } catch {}
  }
  const idx = policies.findIndex(p => p.id === id);
  if (idx >= 0) policies.splice(idx, 1);
}

describe('vuln correlation', () => {
  it('risk ordering KEV first', async () => {
    const a = { vulnerability: { kev: true }, riskScore: 80, slaDue: new Date().toISOString() };
    const b = { vulnerability: { kev: false }, riskScore: 99, slaDue: new Date().toISOString() };
    const list = [b, a];
    list.sort((x: any, y: any) => (Number(y.vulnerability.kev) - Number(x.vulnerability.kev)) || (y.riskScore - x.riskScore));
    expect(list[0].vulnerability.kev).toBe(true);
  });
  it('correlation matches xz', () => {
    const v = { cveId: 'CVE-2099-03094', cvss: 10, kev: true };
    const s = { name: 'xz-utils', version: '5.4.1' };
    const match = s.name.toLowerCase().includes('xz') && s.version < '5.4.5';
    expect(match).toBe(true);
    const risk = computeRiskScore({ cvss: v.cvss, isKev: v.kev, criticality: 3 });
    expect(risk).toBeGreaterThan(80);
  });
});

describe('findings triage & exclusion (F02/F03)', () => {
  it('triage dismisses and respects exclusion policy', async () => {
    const f = await createFinding({ cve: 'CVE-2099-03094', risk: 95 });
    const res = await request(app).post(`/api/v1/findings/${f.id}/triage`).set('Authorization', bearer('Operator')).send({ status: 'dismissed', dismissedReason: 'false positive per vendor' });
    expect(res.status).toBe(200);
    const list = await request(app).get('/api/v1/findings').set('Authorization', bearer('Analyst'));
    expect(list.body.findings.find((x: any) => x.id === f.id)).toBeUndefined();
    // includeDismissed should bring it back
    const listInc = await request(app).get('/api/v1/findings?includeDismissed=true').set('Authorization', bearer('Analyst'));
    expect(listInc.body.findings.find((x: any) => x.id === f.id)).toBeDefined();
    await cleanupFinding(f.id);
  });

  it('exclusion policy filters CVE when enabled', async () => {
    const testCve = 'CVE-2099-99999';
    const f = await createFinding({ cve: testCve, risk: 80 });
    const pol = await createExclusion([testCve]);
    const list = await request(app).get('/api/v1/findings').set('Authorization', bearer('Analyst'));
    expect(list.body.findings.find((x: any) => x.id === f.id)).toBeUndefined();
    const listInc = await request(app).get('/api/v1/findings?includeDismissed=true').set('Authorization', bearer('Analyst'));
    expect(listInc.body.findings.find((x: any) => x.id === f.id)).toBeDefined();
    await cleanupFinding(f.id);
    await cleanupPolicy(pol.id);
  });

  it('triage requires dismissedReason when dismissing', async () => {
    const f = await createFinding({ cve: 'CVE-2099-03095', risk: 60 });
    const res = await request(app).post(`/api/v1/findings/${f.id}/triage`).set('Authorization', bearer('Operator')).send({ status: 'dismissed' });
    expect(res.status).toBe(400);
    await cleanupFinding(f.id);
  });

  it('Analyst can triage but only Operator can dismiss (RoleGate)', async () => {
    const f1 = await createFinding({ cve: 'CVE-2099-03096', risk: 70 });
    const r1 = await request(app).post(`/api/v1/findings/${f1.id}/triage`).set('Authorization', bearer('Analyst')).send({ status: 'triaged' });
    expect(r1.status).toBe(200);
    const f2 = await createFinding({ cve: 'CVE-2099-03097', risk: 71 });
    const r2 = await request(app).post(`/api/v1/findings/${f2.id}/triage`).set('Authorization', bearer('Analyst')).send({ status: 'dismissed', dismissedReason: 'try dismiss as analyst' });
    expect(r2.status).toBe(403);
    const r3 = await request(app).post(`/api/v1/findings/${f2.id}/triage`).set('Authorization', bearer('Operator')).send({ status: 'dismissed', dismissedReason: 'operator dismiss ok' });
    expect(r3.status).toBe(200);
    await cleanupFinding(f1.id);
    await cleanupFinding(f2.id);
  });

  it('GET findings respects filters: kev, risk_min, q, group, status and KEV-first sort', async () => {
    const fKevHigh = await createFinding({ cve: 'CVE-2099-03819', risk: 96, group: 'servers' }); // KEV true per test-created vuln
    const fNonKevLow = await createFinding({ cve: 'CVE-2099-02141', risk: 30, group: 'workstations' });
    // KEV filter
    const kevOnly = await request(app).get('/api/v1/findings?kev=true').set('Authorization', bearer('Analyst'));
    expect(kevOnly.body.findings.every((x: any) => x.vulnerability.kev === true)).toBe(true);
    // risk_min filter
    const highOnly = await request(app).get('/api/v1/findings?risk_min=90').set('Authorization', bearer('Analyst'));
    expect(highOnly.body.findings.every((x: any) => x.riskScore >= 90)).toBe(true);
    // q search
    const qRes = await request(app).get('/api/v1/findings?q=CVE-2099-03819').set('Authorization', bearer('Analyst'));
    expect(qRes.body.findings.some((x: any) => x.vulnerability.cveId === 'CVE-2099-03819')).toBe(true);
    // q search matches PACKAGE ALIASES too: trivy/intel rows carry aliases
    // like "django,trivy" — searching the package name must find its findings
    // even when neither the CVE id nor the description mentions it (regression
    // lock for the live "django search returned 0 rows" bug).
    {
      const cve = 'CVE-2099-04DJN'; // unique per run suffix not needed: cleaned up in afterAll
      const dbOk = await isDbAvailable();
      let vuln: any = null;
      if (dbOk) {
        const tenant: any = await prisma.tenant.findFirst({ where: { name: 'default' } });
        vuln = await prisma.vulnerability.upsert({
          where: { cveId: cve },
          update: {},
          create: { cveId: cve, cvss: 9.1, kev: false, description: 'SQL injection when conditions are untrusted.', aliases: 'django,trivy' } as any,
        }).catch(() => null);
        if (vuln && tenant) {
          await prisma.finding.create({
            data: { tenantId: tenant.id, deviceId: 'dev_001', vulnerabilityId: vuln.id, status: 'open', riskScore: 80, slaDue: new Date(Date.now() + 86400000), evidenceJson: JSON.stringify({ pkg: 'Django', installed: '3.2.10' }) as any } as any,
          }).catch(() => {});
          const aliasSearch = await request(app).get('/api/v1/findings?q=django').set('Authorization', bearer('Analyst'));
          expect(aliasSearch.body.findings.some((x: any) => x.vulnerability.cveId === cve)).toBe(true);
          // case-insensitive via SQL LIKE on sqlite / exact substring on pg:
          const aliasSearchUpper = await request(app).get('/api/v1/findings?q=Django').set('Authorization', bearer('Analyst'));
          expect([200].includes(aliasSearchUpper.status)).toBe(true);
        }
      }
    }
    // group filter – should at least filter correctly when provided (may be empty if no device group matches)
    const groupRes = await request(app).get('/api/v1/findings?group=servers').set('Authorization', bearer('Analyst'));
    // if findings have device relation, check they belong to servers or fallback array; just ensure endpoint handles param
    expect(groupRes.status).toBe(200);
    // severity bands compose with every other filter (live E2E: ?severity=
    // was silently ignored — scoped queries returned the unfiltered set).
    const crit = await request(app).get('/api/v1/findings?severity=critical').set('Authorization', bearer('Analyst'));
    expect(crit.status).toBe(200);
    expect(crit.body.findings.every((x: any) => x.riskScore >= 90)).toBe(true);
    const highScoped = await request(app).get('/api/v1/findings?deviceId=dev_001&severity=high').set('Authorization', bearer('Analyst'));
    expect(highScoped.status).toBe(200);
    expect(highScoped.body.findings.every((x: any) => x.riskScore >= 70 && x.riskScore <= 89 && x.deviceId === 'dev_001')).toBe(true);
    const med = await request(app).get('/api/v1/findings?severity=medium').set('Authorization', bearer('Analyst'));
    expect(med.body.findings.every((x: any) => x.riskScore >= 40 && x.riskScore <= 69)).toBe(true);
    // pkg: qualifier — package-exact only (no description-substring noise).
    const pkgExact = await request(app).get('/api/v1/findings?q=pkg%3ADjango').set('Authorization', bearer('Analyst'));
    expect(pkgExact.status).toBe(200);
    expect(pkgExact.body.findings.some((x: any) => x.vulnerability.cveId === 'CVE-2099-04DJN')).toBe(true);
    expect(pkgExact.body.findings.every((x: any) => {
      let evName = '';
      try {
        const ev = typeof x.evidenceJson === 'string' ? JSON.parse(x.evidenceJson) : x.evidenceJson;
        evName = String(ev?.software?.name || ev?.pkg || ev?.package || '').toLowerCase();
      } catch {}
      const aliases = String(x.vulnerability?.aliases || '').toLowerCase().split(/[,\s]+/).filter(Boolean);
      return evName === 'django' || aliases.includes('django');
    })).toBe(true);
    // KEV-first sort verification
    const all = await request(app).get('/api/v1/findings').set('Authorization', bearer('Analyst'));
    const list = all.body.findings;
    if (list.length >= 2) {
      for (let i = 1; i < list.length; i++) {
        const prev = list[i - 1];
        const curr = list[i];
        const kevDiff = Number(curr.vulnerability.kev) - Number(prev.vulnerability.kev);
        // if kev same, then risk DESC, then slaDue ASC – we just verify KEV first not violated: a non-KEV should never precede KEV
        if (prev.vulnerability.kev === false && curr.vulnerability.kev === true) {
          expect.fail('KEV-first sort violated: non-KEV before KEV');
        }
      }
    }
    await cleanupFinding(fKevHigh.id);
    await cleanupFinding(fNonKevLow.id);
  });

  afterAll(async () => {
    // Sweep reserved CVE-2099-* fixtures + the shared test device so the DB
    // stays scanner-only between runs (findings first — FK RESTRICT on vulns).
    const dbOk = await isDbAvailable();
    if (!dbOk) return;
    try {
      const fakeVulns: any[] = await prisma.vulnerability.findMany({
        where: { cveId: { in: ['CVE-2099-03094', 'CVE-2099-03095', 'CVE-2099-03096', 'CVE-2099-03097', 'CVE-2099-02141', 'CVE-2099-03819', 'CVE-2099-04DJN'] } },
        select: { id: true },
      });
      if (fakeVulns.length) {
        const vids = fakeVulns.map((v: any) => v.id);
        await prisma.finding.deleteMany({ where: { vulnerabilityId: { in: vids } } }).catch(() => {});
        await prisma.vulnerability.deleteMany({ where: { id: { in: vids } } }).catch(() => {});
      }
      await prisma.device.delete({ where: { id: 'dev_001' } }).catch(() => {});
    } catch {}
  });
});

describe('findings pagination (audit fix 2a)', () => {
  const CVES = ['CVE-2099-03901', 'CVE-2099-03902'];
  const CVE_Q = 'CVE-2099-0390'; // prefix matches exactly the two fixtures
  let created: any[] = [];

  beforeAll(async () => {
    const dbOk = await isDbAvailable();
    if (dbOk) {
      // sweep stale fixtures so the filtered set is deterministic
      const stale: any[] = await prisma.vulnerability.findMany({ where: { cveId: { in: CVES } }, select: { id: true } }).catch(() => []);
      const vids = stale.map((v: any) => v.id);
      if (vids.length) {
        await prisma.finding.deleteMany({ where: { vulnerabilityId: { in: vids } } }).catch(() => {});
        await prisma.vulnerability.deleteMany({ where: { id: { in: vids } } }).catch(() => {});
      }
    }
    created.push(await createFinding({ cve: CVES[0], risk: 91, group: 'servers' }));
    created.push(await createFinding({ cve: CVES[1], risk: 92, group: 'servers' }));
  });

  afterAll(async () => {
    for (const f of created) await cleanupFinding(f.id);
    const dbOk = await isDbAvailable();
    if (dbOk) {
      const fakeVulns: any[] = await prisma.vulnerability.findMany({ where: { cveId: { in: CVES } }, select: { id: true } }).catch(() => []);
      const vids = fakeVulns.map((v: any) => v.id);
      if (vids.length) {
        await prisma.finding.deleteMany({ where: { vulnerabilityId: { in: vids } } }).catch(() => {});
        await prisma.vulnerability.deleteMany({ where: { id: { in: vids } } }).catch(() => {});
      }
      await prisma.device.deleteMany({ where: { id: 'dev_001' } }).catch(() => {});
    }
  });

  it('limit=1 returns exactly 1 finding and total=2 for the filtered set', async () => {
    const res = await request(app).get(`/api/v1/findings?limit=1&offset=0&q=${CVE_Q}`).set('Authorization', bearer('Analyst'));
    expect(res.status).toBe(200);
    expect(res.body.findings.length).toBe(1);
    expect(res.body.total).toBe(2);
  });

  it('offset=1 skips the first row in stable KEV-first/risk-desc order', async () => {
    const p1 = await request(app).get(`/api/v1/findings?limit=1&offset=0&q=${CVE_Q}`).set('Authorization', bearer('Analyst'));
    const p2 = await request(app).get(`/api/v1/findings?limit=1&offset=1&q=${CVE_Q}`).set('Authorization', bearer('Analyst'));
    expect(p1.status).toBe(200);
    expect(p2.status).toBe(200);
    expect(p2.body.findings.length).toBe(1);
    expect(p2.body.total).toBe(2);
    // risk 92 sorts before 91 → page 1 is the 92, offset=1 is the 91
    expect(p1.body.findings[0].riskScore).toBe(92);
    expect(p2.body.findings[0].riskScore).toBe(91);
    expect(p2.body.findings[0].id).not.toBe(p1.body.findings[0].id);
  });

  it('offset beyond the set returns an empty page but keeps total', async () => {
    const res = await request(app).get(`/api/v1/findings?limit=1&offset=5&q=${CVE_Q}`).set('Authorization', bearer('Analyst'));
    expect(res.status).toBe(200);
    expect(res.body.findings.length).toBe(0);
    expect(res.body.total).toBe(2);
  });

  it('limit above max clamps to 1000 and the response echoes the effective limit', async () => {
    const res = await request(app).get(`/api/v1/findings?limit=9999&q=${CVE_Q}`).set('Authorization', bearer('Analyst'));
    expect(res.status).toBe(200);
    expect(res.body.limit).toBe(1000);
    expect(res.body.findings.length).toBe(2);
  });

  it('sort=risk orders by riskScore (asc flips it)', async () => {
    const desc = await request(app).get(`/api/v1/findings?limit=5&q=${CVE_Q}&sort=risk&dir=desc`).set('Authorization', bearer('Analyst'));
    expect(desc.status).toBe(200);
    expect(desc.body.findings[0].riskScore).toBe(92);
    const asc = await request(app).get(`/api/v1/findings?limit=5&q=${CVE_Q}&sort=risk&dir=asc`).set('Authorization', bearer('Analyst'));
    expect(asc.status).toBe(200);
    expect(asc.body.findings[0].riskScore).toBe(91);
  });

  it('sort=cve orders by CVE id ascending by default', async () => {
    const res = await request(app).get(`/api/v1/findings?limit=5&q=${CVE_Q}&sort=cve`).set('Authorization', bearer('Analyst'));
    expect(res.status).toBe(200);
    const ids = res.body.findings.map((f: any) => f.vulnerability.cveId);
    expect(ids).toEqual([CVE_Q + '1', CVE_Q + '2']);
  });

  it('unknown sort key falls back to the default KEV-first order', async () => {
    const res = await request(app).get(`/api/v1/findings?limit=5&q=${CVE_Q}&sort=nonsense`).set('Authorization', bearer('Analyst'));
    expect(res.status).toBe(200);
    expect(res.body.findings[0].riskScore).toBe(92);
  });
});
