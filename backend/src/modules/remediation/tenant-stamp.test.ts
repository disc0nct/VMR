import { describe, it, expect, afterAll } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { processInventoryJob } from '../inventory/routes.js';
import { ensureTestUser, testToken } from '../../../tests/jwt-test-helper.js';

/**
 * W1/W2 lock: ingest findings and manually-created tasks are stamped with
 * the TARGET device's tenant — never the platform default. Previously both
 * paths did findFirst({name:'default'}), attributing tenant-B rows to the
 * default tenant (invisible to B, visible to default-tenant operators).
 */
const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const uid = () => Math.random().toString(36).slice(2, 8);
const TAG = uid();
const T_B = `t_stamp_b_${TAG}`;
const opB = () => `Bearer ${jwt.sign({ sub: 'test-stamp-op', email: 'stamp-op@test.local', role: 'Operator', tenantId: T_B , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;

function trivyBody(cve: string, pkg: string) {
  return {
    hostname: `stamp-${TAG}`,
    os: 'Linux', osVersion: '22.04', arch: 'x64',
    collectors: { trivy: [{ cve, pkg, installed: '1.0', fixed: '2.0', cvss: 9.1, severity: 'CRITICAL', kev: false }] },
  };
}

async function cleanup(devId: string, cves: string[]) {
  try {
    const vulns: any[] = await prisma.vulnerability.findMany({ where: { cveId: { in: cves } }, select: { id: true } });
    if (vulns.length) {
      await prisma.finding.deleteMany({ where: { vulnerabilityId: { in: vulns.map((v: any) => v.id) } } }).catch(() => {});
      await prisma.vulnerability.deleteMany({ where: { id: { in: vulns.map((v: any) => v.id) } } }).catch(() => {});
    }
  } catch {}
  try { await prisma.software.deleteMany({ where: { deviceId: devId } }); } catch {}
  try { await prisma.remediationTask.deleteMany({ where: { deviceId: devId } }); } catch {}
  try { await prisma.agent.deleteMany({ where: { deviceId: devId } }); } catch {}
  try { await prisma.device.delete({ where: { id: devId } }); } catch {}
}

describe('tenant stamps from device (W1/W2)', () => {
  it('ingest findings + manual tasks land in the device tenant, not default', async () => {
    expect(await isDbAvailable(), 'test.db required').toBe(true);
    const tenantB: any = await prisma.tenant.create({ data: { id: T_B, name: T_B } as any });
    const devId = `dev_stamp_${TAG}`;
    const cve = `CVE-2099-STAMP${TAG}`.toUpperCase();
    const pkg = `stamppkg${TAG}`;
    await prisma.device.create({
      data: { id: devId, tenantId: tenantB.id, hostname: `stamp-${TAG}`, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'default' } as any,
    });
    try {
      // W1: trivy ingest stamps the device tenant.
      await processInventoryJob(devId, trivyBody(cve, pkg));
      const finding: any = await prisma.finding.findFirst({ where: { deviceId: devId, vulnerability: { cveId: cve } } });
      expect(finding).toBeTruthy();
      expect(String(finding.tenantId)).toBe(String(tenantB.id));
      // W2: manual task create (tenant-B operator on its own device) stamps
      // it too. deviceInTenant is claim-strict even for SuperAdmin (TN2
      // contract), so the cross-tenant caller here is the owning operator.
      const c = await request(app).post('/api/v1/remediations').set('Authorization', opB()).send({
        deviceId: devId, findingId: finding.id, action: 'pkg_update', params: { pkg, targetVersion: '2.0' },
      });
      expect(c.status).toBe(201);
      expect(String(c.body.task.tenantId)).toBe(String(tenantB.id));
    } finally {
      await cleanup(devId, [cve]);
      try { await prisma.tenant.delete({ where: { id: T_B } }); } catch {}
    }
  }, 60000);

  /**
   * P1 Task 6: the tenant stamp and the finding relation must agree. A task is
   * stamped with its TARGET DEVICE's tenant and may only name a finding of that
   * same device - the two stamps can never disagree, so a task can never be
   * "tenant B, remediating a finding that is not on tenant B's host".
   */
  it('a task stamped with the device tenant may only name that device own finding', async () => {
    expect(await isDbAvailable(), 'test.db required').toBe(true);
    const tag = uid();
    const tenantB = `t_stamp_b2_${tag}`;
    const tenantC = `t_stamp_c_${tag}`;
    const devB = `dev_stamp2_${tag}`;
    const devC = `dev_stampc_${tag}`;
    const cveOwn = `CVE-2099-STAMPB${tag}`.toUpperCase();
    const cveOther = `CVE-2099-STAMPC${tag}`.toUpperCase();
    const pkgOwn = `stamppkgown${tag}`;
    const sub = `t-stamp-op2-${tag}`;
    try {
      await prisma.tenant.create({ data: { id: tenantB, name: tenantB } as any });
      await prisma.tenant.create({ data: { id: tenantC, name: tenantC } as any });
      // A principal of THIS tenant (the suite's shared opB() belongs to T_B).
      // Since P1 Task 3 the row behind the token has to exist and agree on `ver`.
      await ensureTestUser(sub, 'Operator', { tenantId: tenantB });
      const opB2 = () => `Bearer ${testToken({ sub, role: 'Operator', tenantId: tenantB })}`;
      await prisma.device.createMany({ data: [
        { id: devB, tenantId: tenantB, hostname: `stamp2-${tag}`, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'default' },
        { id: devC, tenantId: tenantC, hostname: `stampc-${tag}`, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'default' },
      ] as any });
      await processInventoryJob(devB, trivyBody(cveOwn, pkgOwn));
      await processInventoryJob(devC, trivyBody(cveOther, pkgOwn));
      const own: any = await prisma.finding.findFirst({ where: { deviceId: devB, vulnerability: { cveId: cveOwn } } });
      const other: any = await prisma.finding.findFirst({ where: { deviceId: devC, vulnerability: { cveId: cveOther } } });
      expect(own).toBeTruthy();
      expect(other).toBeTruthy();

      // The same tenant, a different host's finding: refused, and nothing is queued.
      const wrong = await request(app).post('/api/v1/remediations').set('Authorization', opB2()).send({
        deviceId: devB, findingId: other.id, action: 'pkg_update', params: { pkg: pkgOwn, targetVersion: '2.0' },
      });
      expect(wrong.status).toBe(400);
      expect(wrong.body.code).toBe('FINDING_DEVICE_MISMATCH');
      expect(await prisma.remediationTask.count({ where: { findingId: other.id } })).toBe(0);

      // Its own finding: accepted, stamped tenant B, relation carried.
      const ok = await request(app).post('/api/v1/remediations').set('Authorization', opB2()).send({
        deviceId: devB, findingId: own.id, action: 'pkg_update', params: { pkg: pkgOwn, targetVersion: '2.0' },
      });
      expect(ok.status).toBe(201);
      expect(String(ok.body.task.tenantId)).toBe(tenantB);
      expect(ok.body.task.findingId).toBe(own.id);
    } finally {
      await cleanup(devB, [cveOwn]);
      await cleanup(devC, [cveOther]);
      try { await prisma.user.delete({ where: { id: sub } }); } catch {}
      try { await prisma.tenant.deleteMany({ where: { id: { in: [tenantB, tenantC] } } }); } catch {}
    }
  }, 60000);

  afterAll(async () => {
    try { await prisma.tenant.deleteMany({ where: { id: T_B } }); } catch {}
  });
});
