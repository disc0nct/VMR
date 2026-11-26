/**
 * Verifying a task with NO linked finding must be REFUSED, not answered with a
 * verdict.
 *
 * THE DEFECT. `POST /remediations/:id/verify` fell through to
 * `evidence.method = 'no-finding'; return { verified: false }` for every
 * finding-less action that was not `self_update`/`offline_pkg_install`. The
 * route tail reads that verdict as a failed verification: it flipped the task
 * to `failed` and demoted the linked finding. A `precheck` or `run_scan` that
 * exited 0 was therefore relabelled "The command exited with code 0 and no
 * recognized error pattern." - the operator's working host reported broken.
 *
 * WHAT IS ASSERTED. The refusal is a 409 `NO_FINDING` AND the row keeps the
 * status its own result earned (`success`). A test that only asserted the 409
 * would pass on a route that refused after already mutating the row, so the
 * row is read back from the database.
 *
 * THE POSITIVE CONTROL is the finding-LINKED task in the second case: the same
 * route, with the installed version at the fixed version, must answer 200 and
 * `verified: true`. Without it, a route that 409'd everything would satisfy the
 * first case.
 */
import { afterEach, describe, expect, it } from 'vitest';
import request from 'supertest';
import { app } from '../../main.js';
import { prisma } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';
import { ensureTestUser, testBearer } from '../../../tests/jwt-test-helper.js';

const uid = () => Math.random().toString(36).slice(2, 8);
const fixtures: { deviceId: string; tenantId: string; user: string; cve?: string }[] = [];

async function fixture() {
  requireDb();
  let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
  const user = 'vnofind-' + uid();
  await ensureTestUser(user, 'Operator', { tenantId: tenant.id });
  const device: any = await prisma.device.create({
    data: {
      id: 'dev_vnofind_' + uid(), tenantId: tenant.id, hostname: 'vnofind-' + uid(),
      os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'vnofind',
    } as any,
  });
  const f = { deviceId: device.id, tenantId: tenant.id, user };
  fixtures.push(f);
  return { tenant, device, user };
}

afterEach(async () => {
  for (const f of fixtures.splice(0)) {
    await prisma.remediationTask.deleteMany({ where: { deviceId: f.deviceId } }).catch(() => {});
    await prisma.software.deleteMany({ where: { deviceId: f.deviceId } }).catch(() => {});
    await prisma.finding.deleteMany({ where: { deviceId: f.deviceId } }).catch(() => {});
    await prisma.device.deleteMany({ where: { id: f.deviceId } }).catch(() => {});
    if (f.cve) await prisma.vulnerability.deleteMany({ where: { cveId: f.cve } }).catch(() => {});
    await prisma.user.deleteMany({ where: { email: `${f.user}@test.local` } }).catch(() => {});
  }
});

async function mkTask(deviceId: string, tenantId: string, action: string, findingId: string | null, params: any) {
  return prisma.remediationTask.create({
    data: {
      tenantId, deviceId, findingId, action,
      paramsJson: JSON.stringify(params),
      payloadHash: 'ph-' + uid(), signature: 'sig-' + uid(), status: 'success',
      resultJson: JSON.stringify({ exitCode: 0, stdout: 'ok' }),
    } as any,
  });
}

describe('remediation verify with no finding', () => {
  it('refuses a finding-less precheck with 409 NO_FINDING and leaves the task success', async () => {
    const { tenant, device, user } = await fixture();
    const task: any = await mkTask(device.id, tenant.id, 'precheck', null, { pkg: 'openssl' });

    const res = await request(app)
      .post(`/api/v1/remediations/${task.id}/verify`)
      .set('Authorization', testBearer('Operator', tenant.id, user));

    expect(res.status).toBe(409);
    expect(res.body?.code).toBe('NO_FINDING');

    const row: any = await prisma.remediationTask.findUnique({ where: { id: task.id } });
    expect(row.status, 'the refusal mutated the row it refused to verify').toBe('success');
    const verification = (() => { try { return JSON.parse(row.resultJson || '{}').verification; } catch { return null; } })();
    expect(verification, 'a verification verdict was written despite the refusal').toBeFalsy();
  }, 30_000);

  it('POSITIVE CONTROL: a finding-linked task whose installed version is fixed still verifies', async () => {
    const { tenant, device, user } = await fixture();
    const cve = 'CVE-2099-VNOFIND-' + uid().toUpperCase();
    const vuln: any = await prisma.vulnerability.create({ data: { cveId: cve, cvss: 7.5, fixedVersion: '9.9.9' } as any });
    fixtures[fixtures.length - 1].cve = cve;
    const finding: any = await prisma.finding.create({
      data: {
        tenantId: tenant.id, deviceId: device.id, vulnerabilityId: vuln.id, status: 'in_progress', riskScore: 80,
        // The finding's OWN evidence is the target (wave 1, #8): 2.0 is installed.
        evidenceJson: JSON.stringify({ software: { name: 'openssl', version: '1.0' }, fixed: '2.0' }),
      } as any,
    });
    await prisma.software.create({
      data: { deviceId: device.id, name: 'openssl', version: '2.0', vendor: 'debian' } as any,
    });
    const task: any = await mkTask(device.id, tenant.id, 'pkg_update', finding.id, { pkg: 'openssl' });

    const res = await request(app)
      .post(`/api/v1/remediations/${task.id}/verify`)
      .set('Authorization', testBearer('Operator', tenant.id, user));

    expect(res.status).toBe(200);
    expect(res.body?.verified).toBe(true);
    const row: any = await prisma.remediationTask.findUnique({ where: { id: task.id } });
    expect(row.status).toBe('verified');
  }, 30_000);
});
