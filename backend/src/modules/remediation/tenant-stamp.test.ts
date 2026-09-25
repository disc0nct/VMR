import { describe, it, expect, afterAll } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { processInventoryJob } from '../inventory/routes.js';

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

  afterAll(async () => {
    try { await prisma.tenant.deleteMany({ where: { id: T_B } }); } catch {}
  });
});
