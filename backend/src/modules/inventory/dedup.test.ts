// Finding dedup hard-guarantee tests: the (deviceId, vulnerabilityId) unique
// index + race-guarded create paths must make duplicate findings impossible
// even under concurrent inventory POSTs with identical trivy payloads.
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const DEVICE_ID = 'dev_dedup_race_test';
const CVE = 'CVE-2099-DDUP';
const CVE2 = 'CVE-2099-DDU2';

function bearer(role: string) {
  const token = jwt.sign({ sub: 'test-' + role.toLowerCase(), email: `${role.toLowerCase()}@test.local`, role, tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' });
  return `Bearer ${token}`;
}

async function ensureFixture() {
  const tenant: any = await prisma.tenant.findFirst({ where: { name: 'default' } });
  await prisma.vulnerability.upsert({
    where: { cveId: CVE },
    update: {},
    create: { cveId: CVE, cvss: 9.5, kev: false, description: 'dedup race test vuln', aliases: 'dduptest,trivy' } as any,
  }).catch(() => null);
  await prisma.vulnerability.upsert({
    where: { cveId: CVE2 },
    update: {},
    create: { cveId: CVE2, cvss: 8.8, kev: false, description: 'dedup race test vuln 2', aliases: 'dduptest,trivy' } as any,
  }).catch(() => null);
  const dev = await prisma.device.findUnique({ where: { id: DEVICE_ID } });
  if (!dev && tenant) {
    await prisma.device.create({ data: { id: DEVICE_ID, tenantId: tenant.id, hostname: 'dedup-race-host', os: 'Linux', osVersion: '1.0', arch: 'x64', group: 'servers', criticality: 3 } as any }).catch(() => {});
  }
}

async function cleanup() {
  try {
    const vulns: any[] = await prisma.vulnerability.findMany({ where: { cveId: { in: [CVE, CVE2] } }, select: { id: true } });
    if (vulns.length) {
      const ids = vulns.map((v: any) => v.id);
      await prisma.finding.deleteMany({ where: { vulnerabilityId: { in: ids } } }).catch(() => {});
      await prisma.remediationTask.deleteMany({ where: { deviceId: DEVICE_ID } }).catch(() => {});
      await prisma.vulnerability.deleteMany({ where: { id: { in: ids } } }).catch(() => {});
    }
    await prisma.device.delete({ where: { id: DEVICE_ID } }).catch(() => {});
  } catch {}
}

describe('finding dedup guarantee (unique deviceId+vulnerabilityId)', () => {
  beforeAll(async () => {
        await requireDb('dedup');
    await cleanup();
    await ensureFixture();
  });
  afterAll(async () => {
    if (!(await isDbAvailable())) return;
    await cleanup();
  });

  it('concurrent identical trivy ingests create exactly ONE finding per CVE', async () => {
        await requireDb('dedup');
    const payload = {
      hostname: 'dedup-race-host', os: 'Linux', osVersion: '1.0', arch: 'x64',
      collectors: {
        trivy: [
          { cve: CVE, pkg: 'dduptest', installed: '1.0', fixed: '2.0', cvss: 9.5, severity: 'CRITICAL', kev: false },
          { cve: CVE2, pkg: 'dduptest', installed: '1.0', fixed: '2.0', cvss: 8.8, severity: 'HIGH', kev: null },
        ],
      },
    };
    // Fire 5 identical inventory POSTs CONCURRENTLY — the exact race that
    // duplicated findings before the unique index (failover retry + drain +
    // live heartbeat overlap).
    const posts = await Promise.all(
      Array.from({ length: 5 }, () =>
        request(app).post(`/api/v1/agents/${DEVICE_ID}/inventory`).set('Authorization', bearer('Analyst')).send(payload)
      )
    );
    for (const r of posts) expect([200, 404]).toContain(r.status);
    const findings = await prisma.finding.findMany({ where: { device: { id: DEVICE_ID }, vulnerability: { cveId: { in: [CVE, CVE2] } } } });
    expect(findings.length).toBe(2); // exactly one row per CVE — no duplicates
    // kev:null path (CVE2) must NOT have been rejected with a 400
    const seen = new Set(findings.map((f: any) => f.vulnerabilityId));
    expect(seen.size).toBe(2);
  });

  it('kev:null trivy rows are accepted (schema allows nullable KEV)', async () => {
        await requireDb('dedup');
    const r = await request(app)
      .post(`/api/v1/agents/${DEVICE_ID}/inventory`)
      .set('Authorization', bearer('Analyst'))
      .send({ hostname: 'dedup-race-host', os: 'Linux', osVersion: '1.0', arch: 'x64', collectors: { trivy: [{ cve: CVE, pkg: 'dduptest', kev: null as any }] } });
    expect(r.status).toBe(200);
  });
});
