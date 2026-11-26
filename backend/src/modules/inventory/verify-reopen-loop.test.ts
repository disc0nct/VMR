// Verify/reopen loop: a findingId-linked task verifies (finding →
// verified_fixed), then a fresh correlation ingest with the vulnerable
// version still present REOPENS the finding to open on the SAME row.
// CVE-2099 synthetics only.
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const DEVICE_ID = 'dev_vloop_test';
const CVE = 'CVE-2099-VLOOP1';
const PKG = 'vloopkg';
const VULN_VERSION = '1.0';
const FIXED_VERSION = '2.0';

function bearer(role: string) {
  const token = jwt.sign({ sub: 'test-' + role.toLowerCase(), email: `${role.toLowerCase()}@test.local`, role, tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' });
  return `Bearer ${token}`;
}

async function postInventory() {
  return request(app)
    .post(`/api/v1/agents/${DEVICE_ID}/inventory`)
    .set('Authorization', bearer('Analyst'))
    .send({
      hostname: 'vloop-host', os: 'Linux', osVersion: '1.0', arch: 'x64',
      collectors: { software: [{ name: PKG, version: VULN_VERSION, vendor: 'test' }] },
    });
}

async function setSoftware(version: string) {
  const existing: any = await prisma.software.findFirst({ where: { deviceId: DEVICE_ID, name: PKG } });
  if (existing) await prisma.software.update({ where: { id: existing.id }, data: { version } });
  else await prisma.software.create({ data: { deviceId: DEVICE_ID, name: PKG, version: VULN_VERSION, vendor: 'test' } as any });
}

describe('verify/reopen loop (correlation)', () => {
  beforeAll(async () => {
        await requireDb('verify-reopen-loop');
    const tenant: any = await prisma.tenant.findFirst({ where: { name: 'default' } });
    await prisma.device.delete({ where: { id: DEVICE_ID } }).catch(() => {});
    await prisma.vulnerability.deleteMany({ where: { cveId: CVE } }).catch(() => {});
    if (tenant) {
      await prisma.device.create({ data: { id: DEVICE_ID, tenantId: tenant.id, hostname: 'vloop-host', os: 'Linux', osVersion: '1.0', arch: 'x64', group: 'servers', criticality: 3 } as any });
      await prisma.vulnerability.create({ data: { cveId: CVE, cvss: 9.0, kev: false, description: 'verify/reopen loop fixture', fixedVersion: FIXED_VERSION, aliases: PKG } as any });
    }
  });

  afterAll(async () => {
    if (!(await isDbAvailable())) return;
    const vulns: any[] = await prisma.vulnerability.findMany({ where: { cveId: CVE }, select: { id: true } });
    if (vulns.length) {
      await prisma.finding.deleteMany({ where: { vulnerabilityId: { in: vulns.map((v: any) => v.id) } } }).catch(() => {});
      await prisma.vulnerability.deleteMany({ where: { id: { in: vulns.map((v: any) => v.id) } } }).catch(() => {});
    }
    await prisma.software.deleteMany({ where: { deviceId: DEVICE_ID } }).catch(() => {});
    await prisma.remediationTask.deleteMany({ where: { deviceId: DEVICE_ID } }).catch(() => {});
    await prisma.agent.deleteMany({ where: { deviceId: DEVICE_ID } }).catch(() => {});
    await prisma.scan.deleteMany({ where: { deviceId: DEVICE_ID } }).catch(() => {});
    await prisma.device.delete({ where: { id: DEVICE_ID } }).catch(() => {});
  });

  it('verify flips finding to verified_fixed, then a regressed ingest reopens the SAME row to open', async () => {
        await requireDb('verify-reopen-loop');

    // 1. vulnerable ingest → correlation discovers an open finding
    let r = await postInventory();
    expect(r.status).toBe(200);
    const found1 = await prisma.finding.findFirst({ where: { deviceId: DEVICE_ID, vulnerability: { cveId: CVE } } });
    expect(found1?.status).toBe('open');

    // 2. findingId-linked task through the full flow, then verify on the fixed version
    const c = await request(app).post('/api/v1/remediations').set('Authorization', bearer('Operator')).send({
      deviceId: DEVICE_ID, findingId: found1!.id, action: 'pkg_update',
      params: { pkg: PKG, targetVersion: FIXED_VERSION },
    });
    expect([200, 201]).toContain(c.status);
    const taskId = c.body.task.id as string;
    expect(await request(app).post(`/api/v1/remediations/${taskId}/approve`).set('Authorization', bearer('Operator')).send({})).toMatchObject({ status: 200 });
    const sched = await request(app).post(`/api/v1/remediations/${taskId}/schedule`).set('Authorization', bearer('Operator')).send({ windowId: 'immediate', force: true });
    expect([200, 201]).toContain(sched.status);
    const res = await request(app).post(`/api/v1/remediations/${taskId}/result`).set('Authorization', bearer('Operator')).send({
      exitCode: 0, stdout: `upgraded ${PKG} ${VULN_VERSION} -> ${FIXED_VERSION}`,
    });
    expect(res.status).toBe(200);
    expect(res.body.task.status).toBe('success');

    // agent performed the upgrade: software now at the fixed version
    await setSoftware(FIXED_VERSION);
    const ver = await request(app).post(`/api/v1/remediations/${taskId}/verify`).set('Authorization', bearer('Operator')).send({});
    expect(ver.status).toBe(200);
    expect(ver.body.verified).toBe(true);
    const verifiedTask = await prisma.remediationTask.findUnique({ where: { id: taskId } });
    expect((verifiedTask as any)?.status).toBe('verified');
    const found2 = await prisma.finding.findFirst({ where: { deviceId: DEVICE_ID, vulnerability: { cveId: CVE } } });
    expect(found2?.status).toBe('verified_fixed');

    // 3. regression: vulnerable version back on disk, fresh ingest reopens
    await setSoftware(VULN_VERSION);
    r = await postInventory();
    expect(r.status).toBe(200);
    const found3 = await prisma.finding.findFirst({ where: { deviceId: DEVICE_ID, vulnerability: { cveId: CVE } } });
    expect(found3?.status).toBe('open');
    expect(found3?.id).toBe(found1!.id); // same row reused, not a duplicate
    // F-03: the automatic reopen is in the audit chain, not only in evidenceJson.
    const reopenAudit: any[] = await prisma.auditEvent.findMany({ where: { action: 'finding.reopened', targetId: found1!.id } });
    expect(reopenAudit.length, 'the automatic reopen was not written to the audit chain').toBeGreaterThanOrEqual(1);
    const rows = await prisma.finding.findMany({ where: { deviceId: DEVICE_ID, vulnerability: { cveId: CVE } } });
    expect(rows.length).toBe(1);
  }, 20000);
});
