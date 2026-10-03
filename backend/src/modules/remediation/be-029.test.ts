/**
 * BE-029 - the verify response must report the finding status that was actually
 * COMMITTED.
 *
 * Both verification branches guarded their finding flip correctly
 * (`updateMany` with `status: { notIn: FINDING_OPERATOR_CLOSED }`, count
 * inspected) and set `verifiedFixedSkipped: 'operator-closed'` when the guard
 * declined. The response then threw that away:
 *
 *   `finding: { ...findingRecord, status: verified ? 'verified_fixed' : … }`
 *
 * so a `dismissed` / `false_positive` / `risk_accepted` finding answered the
 * console, the API and every evidence consumer as `verified_fixed` while the
 * database still said `dismissed`. A false success display is how an operator
 * reopens or re-remediates an intentionally closed finding.
 *
 * The database row was never overwritten by this - the defect is the RESPONSE -
 * so a test that only reads the row passes with the fix absent. These tests
 * therefore assert on the response body, and every one of them is paired with a
 * control where the flip really did commit, because "the response does not claim
 * verified_fixed" is also what a broken flip would produce.
 */
import { describe, it, expect } from 'vitest';
import request from 'supertest';
import crypto from 'node:crypto';
import { app } from '../../main.js';
import { prisma } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';
import { ensureTestUser, testToken } from '../../../tests/jwt-test-helper.js';
import { FINDING_OPERATOR_CLOSED } from '../../lib/statuses.js';

const uid = (): string => Math.random().toString(36).slice(2, 10);
let tenantId = '';
let opToken = '';

// FIXTURE BUILDER, called only from test bodies. It used to hand back a `false`
// the callers turned into an early return, so every case in this file — including
// the POSITIVE CONTROL that exists precisely because "the response does not claim
// verified_fixed" is also what a broken flip would produce — reported success
// having asserted nothing. requireDb() throws instead, and a missing seeded tenant
// is a broken provision rather than a reason to pass.
async function setup(): Promise<void> {
  await requireDb('modules/remediation/be-029.test.ts');
  if (!opToken) {
    const t = await prisma.tenant.findFirst({ where: { name: 'default' } });
    if (!t) throw new Error('no tenant named `default` exists: the isolated test DB was not seeded');
    tenantId = t.id;
    const user = 'be029-op-' + uid();
    await ensureTestUser(user, 'Operator', { tenantId });
    opToken = `Bearer ${testToken({ sub: user, role: 'Operator', tenantId })}`;
  }
}

interface Fx { deviceId: string; findingId: string; vulnId: string; pkg: string }

async function seed(status: string, installed: string): Promise<Fx> {
  const n = uid();
  const pkg = `be029pkg${n}`;
  const deviceId = `be029_dev_${n}`;
  await prisma.device.create({
    data: { id: deviceId, tenantId, hostname: `be029-${n}`, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'be029' } as any,
  });
  const vulnId = `be029_vuln_${n}`;
  await prisma.vulnerability.create({
    data: { id: vulnId, cveId: `CVE-2099-BE029${n.toUpperCase()}`, cvss: 7.5, fixedVersion: installed, aliases: pkg } as any,
  });
  const isS = (process.env.DATABASE_URL || '').startsWith('file:');
  const evidence = { software: { name: pkg, version: installed } };
  const finding = await prisma.finding.create({
    data: {
      tenantId, deviceId, vulnerabilityId: vulnId, status,
      riskScore: 70, slaDue: new Date(Date.now() + 86400000),
      evidenceJson: (isS ? JSON.stringify(evidence) : evidence) as any,
    } as any,
  });
  // The host is at the FIXED version, so the version-compare verdict is a real
  // success and the only thing under test is what the response SAYS about it.
  await prisma.software.create({ data: { deviceId, name: pkg, version: installed, vendor: 'test' } as any });
  return { deviceId, findingId: finding.id, vulnId, pkg };
}

async function cleanup(fx: Fx): Promise<void> {
  for (const fn of [
    () => prisma.remediationTask.deleteMany({ where: { deviceId: fx.deviceId } }),
    () => prisma.finding.deleteMany({ where: { id: fx.findingId } }),
    () => prisma.software.deleteMany({ where: { deviceId: fx.deviceId } }),
    () => prisma.vulnerability.deleteMany({ where: { id: fx.vulnId } }),
    () => prisma.device.deleteMany({ where: { id: fx.deviceId } }),
  ]) { try { await fn(); } catch { /* best effort */ } }
}

/** A `success` task linked to the finding, as the host would leave it. */
async function succeededTask(fx: Fx): Promise<string> {
  const isS = (process.env.DATABASE_URL || '').startsWith('file:');
  const params = { pkg: fx.pkg, targetVersion: '3.0.14' };
  const { signCommand } = await import('../../lib/pki.js');
  const payloadHash = 'sha256:' + crypto.createHash('sha256').update(JSON.stringify(params)).digest('hex').slice(0, 16);
  const t = await prisma.remediationTask.create({
    data: {
      tenantId, deviceId: fx.deviceId, findingId: fx.findingId, action: 'pkg_update',
      paramsJson: (isS ? JSON.stringify(params) : params) as any,
      ...(await import('../../lib/finding-index.js')).taskIndexFields(params),
      payloadHash, signature: signCommand(payloadHash), status: 'success', dryRun: false,
      rollbackJson: (isS ? JSON.stringify({ preState: { pkg: fx.pkg, observed: { source: 'device-inventory', observedAt: new Date().toISOString(), pkg: fx.pkg, version: '3.0.2', present: true } } }) : { preState: { pkg: fx.pkg, observed: { source: 'device-inventory', observedAt: new Date().toISOString(), pkg: fx.pkg, version: '3.0.2', present: true } } }) as any,
    } as any,
  });
  return t.id;
}

const findingStatus = async (id: string): Promise<string> => String((await prisma.finding.findUnique({ where: { id } }))?.status || 'missing');

async function verify(id: string) {
  return request(app).post(`/api/v1/remediations/${id}/verify`).set('Authorization', opToken).send({});
}

describe('BE-029: the verify response reports the COMMITTED finding status', () => {
  it('POSITIVE CONTROL: an ordinary open finding still answers verified_fixed', async () => {
    await setup();
    const fx = await seed('open', '3.0.14');
    try {
      const id = await succeededTask(fx);
      const res = await verify(id);
      expect(res.status).toBe(200);
      expect(res.body.verified).toBe(true);
      expect(res.body.finding.status).toBe('verified_fixed');
      // ...and the row agrees, so the control cannot pass on a lying response
      // paired with a broken write.
      expect(await findingStatus(fx.findingId)).toBe('verified_fixed');
    } finally { await cleanup(fx); }
  }, 30000);

  for (const closed of FINDING_OPERATOR_CLOSED) {
    it(`a ${closed} finding is NOT reported as verified_fixed, and says why`, async () => {
      await setup();
      const fx = await seed(closed, '3.0.14');
      try {
        const id = await succeededTask(fx);
        const res = await verify(id);
        expect(res.status).toBe(200);
        // The TASK verdict is a separate question and may legitimately be true:
        // the host really is at the fixed version.
        expect(res.body.verified).toBe(true);
        // The FINDING status is the one under test. The guarded update declined,
        // so the response must carry the operator's decision, not the verdict.
        expect(res.body.finding.status).toBe(closed);
        expect(res.body.finding.status).not.toBe('verified_fixed');
        // And the refusal is NAMED, so a consumer can tell "not fixed" from
        // "fixed but deliberately not transitioned".
        expect(res.body.finding.verifiedFixedSkipped).toBe('operator-closed');
        // The durable row and the response are the same fact.
        expect(await findingStatus(fx.findingId)).toBe(closed);
      } finally { await cleanup(fx); }
    }, 30000);
  }
});
