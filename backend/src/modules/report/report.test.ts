import { describe, it, expect, beforeAll, afterAll } from "vitest";
import request from "supertest";
import jwt from "jsonwebtoken";
import { app } from "../../main.js";
import { prisma, isDbAvailable } from "../../lib/prisma.js";
import { testToken } from "../../../tests/jwt-test-helper.js";
import { findings as memFindings } from "../vuln/routes.js";

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
function bearer(role: string) {
  return `Bearer ${jwt.sign({ sub: 'test-' + role.toLowerCase(), email: `${role.toLowerCase()}@test.local`, role, tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
}

// P1 Task 14. The compliance doors take a tenant id from the caller's claim, so
// a claim that names no tenant is the interesting case: the answer must be "I
// cannot say which tenant this is", not "here is the default tenant's data".
// `test-analyst` is a catalogued principal (tests/setup-test-identities.ts), and
// `tenantId` is not part of the revocation tuple, so re-pointing its claim is
// legitimate and needs no new User row.
const GHOST_CLAIM = 't_report_ghost_no_such_tenant';
const ghostBearer = () => `Bearer ${testToken({ sub: 'test-analyst', role: 'Analyst', tenantId: GHOST_CLAIM })}`;

describe("Task 8 — report real MTTR/trends/compliance (F11 §22)", () => {
  it("summary MTTR is mean of verified findings, not hardcoded 18", async () => {
    const s = await request(app).get("/api/v1/reports/summary").set("Authorization", bearer("Analyst"));
    expect(s.status).toBe(200);
    expect(typeof s.body.remediation?.mttrHours).toBe("number");
    // Current buggy impl returns 18 whenever findings exist. Real impl returns 0 when no verified_fixed or computed mean.
    // This test will FAIL with buggy code (18) and PASS after fix (0 or real mean !=18 unless coincidental)
    expect(s.body.remediation.mttrHours).not.toBe(18);
  });

  it("summary computes real MTTR as avg(verifiedAt - discoveredAt) for verified_fixed", async () => {
    // Two verified_fixed findings with known intervals: 24h and 72h => pair avg 48h
    const now = Date.now();
    const { isDbAvailable, prisma } = await import("../../lib/prisma.js");
    const dbOk = await isDbAvailable();
    const getMttr = async () => {
      const s = await request(app).get("/api/v1/reports/summary").set("Authorization", bearer("Analyst"));
      expect(s.status).toBe(200);
      return s.body.remediation.mttrHours;
    };
    if (!dbOk) {
      // Fallback-memory mode: isolated store, exact average assertable
      const mk = (h: number) => ({
        id: 'f_mttr_' + Math.random().toString(36).slice(2, 8),
        tenantId: 't_default',
        deviceId: 'dev_001',
        vulnerabilityId: 'v_001',
        vulnerability: { cveId: 'CVE-2099-03819', cvss: 9.8, kev: true, description: 'test' },
        status: 'verified_fixed',
        riskScore: 95,
        firstSeen: new Date(now - h * 3600000).toISOString(),
        lastSeen: new Date(now).toISOString(),
        slaDue: new Date(now + 86400000).toISOString(),
        evidenceJson: {},
      });
      const origLen = memFindings.length;
      memFindings.push(mk(24), mk(72));
      try {
        const mttr = await getMttr();
        expect(typeof mttr).toBe("number");
        expect(Math.abs(mttr - 48)).toBeLessThan(2);
        expect(mttr).not.toBe(18);
      } finally {
        memFindings.splice(origLen, 2);
      }
      return;
    }
    // DB mode: shared dev.db accumulates verified findings from e2e runs, so the
    // global mean drifts. Assert the weighted-average law instead: measure BEFORE,
    // inject a 24h+72h pair, measure AFTER — the mean must move toward 48.
    const m0 = await getMttr();
    expect(typeof m0).toBe("number");
    let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
    const devId = 'dev_mttr_' + Math.random().toString(36).slice(2, 6);
    const dev = await prisma.device.create({ data: { id: devId, tenantId: tenant.id, hostname: 'mttr-e2e', os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 3 } as any }).catch(() => null);
    expect(dev).toBeTruthy();
    let vuln = await prisma.vulnerability.findUnique({ where: { cveId: 'CVE-2099-03819' } });
    if (!vuln) vuln = await prisma.vulnerability.create({ data: { cveId: 'CVE-2099-03819', cvss: 9.8, kev: true, description: 'test' } as any });
    let vuln2 = await prisma.vulnerability.findUnique({ where: { cveId: 'CVE-2099-03820' } });
    if (!vuln2) vuln2 = await prisma.vulnerability.create({ data: { cveId: 'CVE-2099-03820', cvss: 9.1, kev: false, description: 'test 2' } as any });
    // Two findings on one device require two distinct CVEs — Finding is
    // unique per (deviceId, vulnerabilityId) now (dedup guarantee).
    const mkDb = (h: number, v: any) => prisma.finding.create({ data: { tenantId: tenant!.id, deviceId: devId, vulnerabilityId: v.id, status: 'verified_fixed', riskScore: 95, firstSeen: new Date(now - h * 3600000), lastSeen: new Date(now), slaDue: new Date(now + 86400000) } as any });
    const d1 = await mkDb(24, vuln);
    const d2 = await mkDb(72, vuln2);
    try {
      const m1 = await getMttr();
      expect(typeof m1).toBe("number");
      expect(m1).not.toBe(18);
      // weighted mean of (old population, 24, 72) lies strictly between m0 and 48
      const lo = Math.min(m0, 48) - 0.2; // 0.2 epsilon for 0.1 rounding on both reads
      const hi = Math.max(m0, 48) + 0.2;
      expect(m1).toBeGreaterThanOrEqual(lo);
      expect(m1).toBeLessThanOrEqual(hi);
    } finally {
      await prisma.finding.deleteMany({ where: { id: { in: [d1.id, d2.id] } } }).catch(() => {});
      await prisma.device.deleteMany({ where: { hostname: 'mttr-e2e' } }).catch(() => {});
      // sweep the reserved fixture vulns this test may have created
      const fv = await prisma.vulnerability.findMany({ where: { cveId: { in: ['CVE-2099-03819', 'CVE-2099-03820'] } }, select: { id: true } }).catch(() => [] as any[]);
      if (fv.length) {
        await prisma.finding.deleteMany({ where: { vulnerabilityId: { in: fv.map((x: any) => x.id) } } }).catch(() => {});
        await prisma.vulnerability.deleteMany({ where: { id: { in: fv.map((x: any) => x.id) } } }).catch(() => {});
      }
    }
  }, 20000);

  it("trends returns real burndown [{week, open, closed, riskAvg}] for 4 weeks", async () => {
    const r = await request(app).get("/api/v1/reports/trends").set("Authorization", bearer("Analyst"));
    expect(r.status).toBe(200);
    // New real impl returns burndown array
    const burndown = r.body.burndown || r.body.weeks?.length ? r.body : null;
    // Expect burndown array of 4 entries
    const bd = r.body.burndown;
    expect(Array.isArray(bd)).toBe(true);
    expect(bd.length).toBe(4);
    for (const w of bd) {
      expect(w).toHaveProperty('week');
      expect(w).toHaveProperty('open');
      expect(w).toHaveProperty('closed');
      expect(w).toHaveProperty('riskAvg');
      expect(typeof w.open).toBe('number');
      expect(typeof w.closed).toBe('number');
      expect(typeof w.riskAvg).toBe('number');
    }
  });

  it("compliance and summary expose 10 KPI §10: conformité, critiques, taux auto, succès playbooks, MTTR, non conformes, répartition OS/criticité, réapparition, détection→correction, validation", async () => {
    const s = await request(app).get("/api/v1/reports/summary").set("Authorization", bearer("Analyst"));
    expect(s.status).toBe(200);
    const body = s.body;
    // conformité %
    expect(typeof body.compliance?.slaCompliance).toBe("number");
    expect(typeof body.compliance?.cisScore).toBe("number");
    // critiques ouvertes/corrigées
    expect(typeof body.findings?.critical).toBe("number");
    // taux auto
    expect(body.remediation).toHaveProperty('autoRate');
    // succès playbooks
    expect(body.remediation).toHaveProperty('playbookSuccessRate');
    // MTTR
    expect(body.remediation).toHaveProperty('mttrHours');
    // non conformes
    expect(body.compliance).toHaveProperty('nonConformes');
    // répartition OS/criticité
    expect(body).toHaveProperty('distribution');
    expect(body.distribution).toHaveProperty('os');
    expect(body.distribution).toHaveProperty('criticality');
    // réapparition
    expect(body.findings).toHaveProperty('reappeared');
    // temps détection→correction (same as MTTR but separate)
    expect(body.remediation).toHaveProperty('detectionToCorrectionHours');
    // taux validation post
    expect(body.remediation).toHaveProperty('validationRate');
  });
});

describe('P1 Task 14 — the compliance doors fail closed on an unidentified tenant', () => {
  it('GET /compliance, /compliance/pdf and POST /compliance/persist all answer 503', async () => {
    expect(await isDbAvailable(), 'test.db required').toBe(true);
    const before = await prisma.complianceReport.count();
    const read = await request(app).get('/api/v1/reports/compliance').set('Authorization', ghostBearer());
    const pdf = await request(app).get('/api/v1/reports/compliance/pdf').set('Authorization', ghostBearer());
    const persist = await request(app).post('/api/v1/reports/compliance/persist').set('Authorization', ghostBearer()).send({ period: '30d' });
    for (const [name, r] of [['compliance', read], ['pdf', pdf], ['persist', persist]] as const) {
      expect(r.status, `${name} -> ${r.status} ${JSON.stringify(r.body).slice(0, 160)}`).toBe(503);
      expect(r.body?.code, name).toBe('TENANT_SCOPE_UNRESOLVED');
    }
    // A snapshot for a tenant nobody can name would have landed on whichever
    // tenant happened to be called 'default'.
    expect(await prisma.complianceReport.count()).toBe(before);
  }, 60000);

  it('the synthesized live compliance row names the tenant it was computed for', async () => {
    expect(await isDbAvailable(), 'test.db required').toBe(true);
    // A real tenant with no persisted history, so the route synthesizes its
    // live row. Pre-fix that row carried no tenantId at all, so it rendered in
    // this tenant's history table as though it were their own compliance data.
    const tenantId = `t_report_live_${Date.now().toString(36)}`;
    await prisma.tenant.create({ data: { id: tenantId, name: tenantId } as any });
    try {
      const r = await request(app).get('/api/v1/reports/compliance')
        .set('Authorization', `Bearer ${testToken({ sub: 'test-analyst', role: 'Analyst', tenantId })}`);
      expect(r.status).toBe(200);
      expect(Array.isArray(r.body.reports)).toBe(true);
      expect(r.body.reports.length).toBeGreaterThan(0);
      for (const row of r.body.reports) expect(row.tenantId).toBe(tenantId);
    } finally {
      await prisma.complianceReport.deleteMany({ where: { tenantId } }).catch(() => {});
      await prisma.tenant.deleteMany({ where: { id: tenantId } }).catch(() => {});
    }
  }, 60000);
});
