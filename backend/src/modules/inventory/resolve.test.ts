// Scanner-absence + version-compare resolution: after remediation, the next
// inventory cycle must resolve (verify_fixed) open findings whose CVE is no
// longer reported / no longer matches installed software — and must reopen
// them if a later scan sees the vulnerability again.
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const DEVICE_ID = 'dev_resolve_test';
const CVE_A = 'CVE-2099-RSLVA'; // will be remediated (disappears)
const CVE_B = 'CVE-2099-RSLVB'; // stays vulnerable (still reported)
const PKG = 'resolvepkg';

function bearer(role: string) {
  const token = jwt.sign({ sub: 'test-' + role.toLowerCase(), email: `${role.toLowerCase()}@test.local`, role, tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' });
  return `Bearer ${token}`;
}

async function postInventory(trivy: any[]) {
  return request(app)
    .post(`/api/v1/agents/${DEVICE_ID}/inventory`)
    .set('Authorization', bearer('Analyst'))
    .send({ hostname: 'resolve-host', os: 'Linux', osVersion: '1.0', arch: 'x64', collectors: { trivy } });
}

describe('scanner-absence resolution', () => {
  beforeAll(async () => {
        await requireDb('resolve');
    const tenant: any = await prisma.tenant.findFirst({ where: { name: 'default' } });
    await prisma.device.delete({ where: { id: DEVICE_ID } }).catch(() => {});
    await prisma.vulnerability.deleteMany({ where: { cveId: { in: [CVE_A, CVE_B] } } }).catch(() => {});
    if (tenant) {
      await prisma.device.create({ data: { id: DEVICE_ID, tenantId: tenant.id, hostname: 'resolve-host', os: 'Linux', osVersion: '1.0', arch: 'x64', group: 'servers', criticality: 3 } as any });
    }
  });
  afterAll(async () => {
    if (!(await isDbAvailable())) return;
    const vulns: any[] = await prisma.vulnerability.findMany({ where: { cveId: { in: [CVE_A, CVE_B] } }, select: { id: true } });
    if (vulns.length) {
      await prisma.finding.deleteMany({ where: { vulnerabilityId: { in: vulns.map((v: any) => v.id) } } }).catch(() => {});
      await prisma.vulnerability.deleteMany({ where: { id: { in: vulns.map((v: any) => v.id) } } }).catch(() => {});
    }
    await prisma.device.delete({ where: { id: DEVICE_ID } }).catch(() => {});
  });

  it('scan1 discovers both; scan2 misses CVE_A → it resolves verified_fixed, CVE_B stays open; scan3 sees CVE_A again → reopens', async () => {
        await requireDb('resolve');
    // scan 1: both present
    let r = await postInventory([
      { cve: CVE_A, pkg: PKG, installed: '1.0', fixed: '2.0', cvss: 9.1, severity: 'CRITICAL', kev: false },
      { cve: CVE_B, pkg: PKG, installed: '1.0', fixed: '2.0', cvss: 8.0, severity: 'HIGH', kev: false },
    ]);
    expect(r.status).toBe(200);
    const fA1 = await prisma.finding.findFirst({ where: { deviceId: DEVICE_ID, vulnerability: { cveId: CVE_A } } });
    const fB1 = await prisma.finding.findFirst({ where: { deviceId: DEVICE_ID, vulnerability: { cveId: CVE_B } } });
    expect(fA1?.status).toBe('open');
    expect(fB1?.status).toBe('open');

    // scan 2: CVE_A remediated (absent), CVE_B still vulnerable
    r = await postInventory([
      { cve: CVE_B, pkg: PKG, installed: '1.0', fixed: '2.0', cvss: 8.0, severity: 'HIGH', kev: false },
    ]);
    expect(r.status).toBe(200);
    const fA2 = await prisma.finding.findFirst({ where: { deviceId: DEVICE_ID, vulnerability: { cveId: CVE_A } } });
    const fB2 = await prisma.finding.findFirst({ where: { deviceId: DEVICE_ID, vulnerability: { cveId: CVE_B } } });
    expect(fA2?.status).toBe('verified_fixed');
    expect(fB2?.status).toBe('open');

    // scan 3: CVE_A regressed (vulnerable again) → discovery must reopen the SAME row
    r = await postInventory([
      { cve: CVE_A, pkg: PKG, installed: '1.0', fixed: '2.0', cvss: 9.1, severity: 'CRITICAL', kev: false },
      { cve: CVE_B, pkg: PKG, installed: '1.0', fixed: '2.0', cvss: 8.0, severity: 'HIGH', kev: false },
    ]);
    expect(r.status).toBe(200);
    const fA3 = await prisma.finding.findFirst({ where: { deviceId: DEVICE_ID, vulnerability: { cveId: CVE_A } } });
    expect(fA3?.status).toBe('open');
    // same row reused (dedup guarantee) — not a second finding
    const rowsA = await prisma.finding.findMany({ where: { deviceId: DEVICE_ID, vulnerability: { cveId: CVE_A } } });
    expect(rowsA.length).toBe(1);

    // audit: batch_verified was written
    const audit = await prisma.auditEvent.findFirst({ where: { action: 'finding.batch_verified', targetId: DEVICE_ID }, orderBy: { createdAt: 'desc' } });
    expect(audit).toBeTruthy();
  });
});
