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
