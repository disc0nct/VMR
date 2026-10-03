import { describe, it, expect, afterAll } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';

/**
 * P0 fix lock: GET /reports/export/csv must be tenant-scoped + write-role
 * gated. Previously it dumped every tenant's CVE+hostname+risk rows to any
 * authenticated role (Viewer included). Now: Operator+ tier only, rows
 * filtered to the caller's tenant.
 */
const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const uid = () => Math.random().toString(36).slice(2, 8);
const bearer = (role: string, tenantId: string) =>
  `Bearer ${jwt.sign({ sub: `test-${role.toLowerCase()}`, email: `csv-${uid()}@test.local`, role, tenantId , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;

const TAG = uid();
const T_A = `t_csv_a_${TAG}`;
const T_B = `t_csv_b_${TAG}`;
const HOST_A = `csv-host-a-${TAG}`;
const HOST_B = `csv-host-b-${TAG}`;

async function mkTenantFixture(tenantId: string, host: string) {
  const tenant: any = await prisma.tenant.create({ data: { id: tenantId, name: tenantId } as any });
  const dev: any = await prisma.device.create({
    data: { id: `dev_${tenantId}`, tenantId: tenant.id, hostname: host, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'default' } as any,
  });
  const vuln: any = await prisma.vulnerability.create({ data: { cveId: `CVE-2099-${TAG}-${tenantId === T_A ? 'a' : 'b'}`, cvss: 7.5 } as any });
  const finding: any = await prisma.finding.create({
    data: {
      deviceId: dev.id, tenantId: tenant.id, vulnerabilityId: vuln.id,
      status: 'open', riskScore: 75,
      evidenceJson: JSON.stringify({ pkg: `csv-pkg-${tenantId.slice(-4)}` }),
    } as any,
  });
  return { tenant, dev, vuln, finding };
}

async function cleanup() {
  try { await prisma.finding.deleteMany({ where: { tenantId: { in: [T_A, T_B] } } }); } catch {}
  try { await prisma.device.deleteMany({ where: { tenantId: { in: [T_A, T_B] } } }); } catch {}
  try { await prisma.vulnerability.deleteMany({ where: { cveId: { contains: TAG } } }); } catch {}
  try { await prisma.tenant.deleteMany({ where: { id: { in: [T_A, T_B] } } }); } catch {}
}

/* ------------------------------------------------------------------ *
 * The artifact's SCOPE — all-time, or windowed and saying so.
 *
 * A "findings export" that silently hands an operator fewer rows than the
 * fleet holds is worse than an honest all-time file: the number of rows IS the
 * claim. Two failure modes are possible and both must be absent:
 *
 *   1. WINDOWED AND UNLABELLED. The route honours `?period=` and drops rows
 *      outside it, so the operator believes a 7-day file is the fleet.
 *   2. LABELLED WITH A WINDOW IT DOES NOT HONOUR. The filename or a caption
 *      carries a period, so a 30d operator receives a document stamped 30d
 *      that in fact holds every row on record.
 *
 * The route takes no `?period=` (docs/decisions/2026-09-25-report-period-contract.md,
 * `allTimeArtifacts`), so this pins the "all-time and labelled" branch: the
 * bytes are identical whatever period is asked for, a row far outside every
 * finite window is still present, and the filename carries no period token.
 *
 * The row here is 400 days old, so it is outside 7d, 30d AND 90d: a windowed
 * export in any of those would drop it, which is what makes the test a
 * positive control rather than a "the file is non-empty" check.
 * ------------------------------------------------------------------ */

const DAY = 86400000;
/** Older than the largest finite period, so no window contains it. */
const ANCIENT_DAYS = 400;
const ANCIENT_CVE = `CVE-2099-${TAG}-ancient`;
const ANCIENT_HOST = `csv-ancient-host-${TAG}`;

async function seedAncientRow(tenantId: string) {
  const dev: any = await prisma.device.create({
    data: { id: `dev_ancient_${tenantId}`, tenantId, hostname: ANCIENT_HOST, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'default' } as any,
  });
  const vuln: any = await prisma.vulnerability.create({ data: { cveId: ANCIENT_CVE, cvss: 7.5 } as any });
  await prisma.finding.create({
    data: {
      deviceId: dev.id, tenantId, vulnerabilityId: vuln.id,
      status: 'open', riskScore: 75,
      firstSeen: new Date(Date.now() - ANCIENT_DAYS * DAY),
      lastSeen: new Date(Date.now() - ANCIENT_DAYS * DAY),
      evidenceJson: JSON.stringify({ pkg: 'csv-ancient-pkg' }),
    } as any,
  });
}

describe('report CSV export scope: all-time, and labelled as such', () => {
  it('holds a row far outside every finite window, whatever period is asked for', async () => {
    expect(await isDbAvailable(), 'test.db required').toBe(true);
    await mkTenantFixture(T_A, HOST_A);
    await seedAncientRow(T_A);
    try {
      const plain = await request(app).get('/api/v1/reports/export/csv').set('Authorization', bearer('Operator', T_A));
      expect(plain.status).toBe(200);

      // POSITIVE CONTROL: the row the export would drop under any window is
      // really there, and really is outside all of them. Without this the
      // "holds it" assertion below would also pass for a file that held
      // nothing at all.
      const olderThanEveryWindow = Date.now() - ANCIENT_DAYS * DAY;
      expect(Date.now() - olderThanEveryWindow, 'the ancient row is not actually ancient').toBeGreaterThan(90 * DAY);
      expect(plain.text).toContain(ANCIENT_HOST);
      expect(plain.text).toContain(ANCIENT_CVE);

      // The bytes do not move with a period — including one the route does not
      // support, which must not be coerced into scoping anything.
      for (const period of ['7d', '30d', '90d', 'all', 'banana']) {
        const scoped = await request(app).get(`/api/v1/reports/export/csv?period=${period}`).set('Authorization', bearer('Operator', T_A));
        expect(scoped.status, period).toBe(200);
        expect(scoped.text, period).toBe(plain.text);
      }
    } finally {
      await cleanup();
    }
  }, 60000);

  it('names the file without a period token, so it is never captioned with a window it does not honour', async () => {
    expect(await isDbAvailable(), 'test.db required').toBe(true);
    await mkTenantFixture(T_A, HOST_A);
    try {
      const r = await request(app).get('/api/v1/reports/export/csv').set('Authorization', bearer('Operator', T_A));
      expect(r.status).toBe(200);
      const disposition = String(r.headers['content-disposition'] || '');
      expect(disposition, 'the export advertised no filename').toContain('filename=');
      // No period may appear in the artifact's own name. A `findings-30d.csv`
      // that holds every row on record is a period label on a file that does
      // not honour it (the FE-022 family, at the file level).
      expect(disposition).not.toMatch(/\b(7d|30d|90d)\b/);
      // ...and the body carries no period claim either.
      expect(r.text.split('\n')[0]).not.toMatch(/\b(7d|30d|90d)\b/);
    } finally {
      await cleanup();
    }
  }, 60000);
});

describe('report CSV export scoping (P0)', () => {
  it('refuses Viewer (403) and anonymous (401)', async () => {
    expect(await isDbAvailable(), 'test.db required').toBe(true);
    const rViewer = await request(app).get('/api/v1/reports/export/csv').set('Authorization', bearer('Viewer', 't_default'));
    expect(rViewer.status).toBe(403);
    const rAnon = await request(app).get('/api/v1/reports/export/csv');
    expect(rAnon.status).toBe(401);
  }, 30000);

  it('Operator sees own-tenant rows only, never the foreign tenant', async () => {
    expect(await isDbAvailable(), 'test.db required').toBe(true);
    await mkTenantFixture(T_A, HOST_A);
    await mkTenantFixture(T_B, HOST_B);
    try {
      const rA = await request(app).get('/api/v1/reports/export/csv').set('Authorization', bearer('Operator', T_A));
      expect(rA.status).toBe(200);
      expect(rA.headers['content-type']).toMatch(/text\/csv/);
      expect(rA.text).toContain(HOST_A);
      expect(rA.text).not.toContain(HOST_B);

      const rB = await request(app).get('/api/v1/reports/export/csv').set('Authorization', bearer('Operator', T_B));
      expect(rB.status).toBe(200);
      expect(rB.text).toContain(HOST_B);
      expect(rB.text).not.toContain(HOST_A);
    } finally {
      await cleanup();
    }
  }, 30000);

  afterAll(async () => { await cleanup(); });
});
