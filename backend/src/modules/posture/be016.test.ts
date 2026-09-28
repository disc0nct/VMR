/**
 * BE-016 (posture half): the two-person posture approval must not be walkable
 * by two simultaneous presses.
 *
 * The transaction was already there (P1 Task 8 put the approval and its
 * `posture.remediation_approved` event in one `prisma.$transaction`), and a
 * transaction is not a lock. On PostgreSQL's default READ COMMITTED two
 * approvers both read the same `proposed` row, both decide they are the FIRST
 * approver, and both write. The winner's `firstApproval` is overwritten by the
 * loser's, so the recorded first approver is "whichever write landed last" and
 * a vote is gone. The previous write was `update({ where: { id } })` - a
 * predicate of exactly one field, which is not a predicate at all.
 *
 * HOW THE TEST PROVES IT WITHOUT A TIMING RACE. The decision is computed from
 * the row the transaction read, so a STALE READ is the whole defect: the test
 * wraps `prisma.$transaction` and hands the arm a `tx` whose decision read
 * answers with a snapshot taken BEFORE the first approval committed - precisely
 * what a second backend process is holding. The route then believes the
 * first-approval slot is still open and claims it; the compare-and-set must
 * refuse, and the recorded first approver must be the one who actually voted.
 *
 * The positive control is in the SAME test: with no staleness injected, first
 * approve pends and a DIFFERENT actor completes the transition. Without it,
 * "the second approval was refused" would be satisfied by a route that refuses
 * every approval.
 */
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import request from 'supertest';
import { app } from '../../main.js';
import { prisma } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';
import { ensureTestUser, testToken } from '../../../tests/jwt-test-helper.js';

const FIRST = 'be016p-first';
const SECOND = 'be016p-second';
const uid = () => Math.random().toString(36).slice(2, 10);

/** The tenant the current fixture's principals live in (set by `fixture()`). */
let currentTenant = 't_default';

const asUser = (sub: string, role: string) => `Bearer ${testToken({ sub, role, tenantId: currentTenant })}`;

async function fixture(): Promise<{ deviceId: string; remediationId: string }> {
  const name = 'be016p-' + uid();
  const tenant = await prisma.tenant.create({ data: { name } as any });
  // The approver's User row must live in the device's tenant: the propose
  // route's tenant guard compares the CALLER's tenant to the device's, so a
  // default-tenant token is correctly refused for a new tenant's host.
  currentTenant = tenant.id;
  for (const sub of [FIRST, SECOND]) await ensureTestUser(sub, 'Operator', { tenantId: tenant.id });
  const device = await prisma.device.create({
    data: { id: `dev_${name}`, tenantId: tenant.id, hostname: name, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: name } as any,
  });
  await prisma.postureAudit.create({
    data: {
      deviceId: device.id, tool: 'lynis', toolVersion: '3.1.7', score: 60, grade: 'D',
      passedCount: 5, failedCount: 1, warnedCount: 0,
      findings: { create: [{ deviceId: device.id, tool: 'lynis', checkId: 'KRNL-5820', title: 'kernel hardening', severity: 'high', status: 'fail' }] },
    } as any,
  });
  const created = await request(app)
    .post(`/api/v1/posture/devices/${device.id}/remediations`)
    .set('Authorization', asUser(FIRST, 'Operator'))
    .send({ checkId: 'KRNL-5820' });
  expect(created.status, `propose refused: ${JSON.stringify(created.body)}`).toBe(200);
  await prisma.platformSetting.upsert({
    where: { key: 'posture_two_approvals' },
    update: { value: 'true' },
    create: { key: 'posture_two_approvals', value: 'true' } as any,
  });
  return { deviceId: device.id, remediationId: String(created.body.remediation.id) };
}

async function cleanup(f: { deviceId: string } | null): Promise<void> {
  if (!f) return;
  await prisma.postureRemediation.deleteMany({ where: { deviceId: f.deviceId } }).catch(() => {});
  await prisma.postureFinding.deleteMany({ where: { deviceId: f.deviceId } }).catch(() => {});
  await prisma.postureAudit.deleteMany({ where: { deviceId: f.deviceId } }).catch(() => {});
  const dev = await prisma.device.findUnique({ where: { id: f.deviceId } }).catch(() => null);
  if (dev) await prisma.tenant.delete({ where: { id: dev.tenantId } }).catch(() => {});
}

function resultJsonOf(row: any): any {
  try { return typeof row?.resultJson === 'string' ? JSON.parse(row.resultJson) : (row?.resultJson || {}); } catch { return {}; }
}

describe('BE-016 posture: the two-person approval is a compare-and-set', () => {
  let made: { deviceId: string; remediationId: string } | null = null;

  beforeAll(async () => {
    await requireDb('be016 posture');
  }, 60_000);
  afterEach(async () => {
    vi.restoreAllMocks();
    await prisma.platformSetting.deleteMany({ where: { key: 'posture_two_approvals' } }).catch(() => {});
    await cleanup(made);
    made = null;
  });

  it('refuses a first-approval claim computed from a stale read instead of overwriting the real first approver', async () => {
    made = await fixture();
    const id = made.remediationId;

    // The state a second backend process read BEFORE the first approval
    // committed: no firstApproval, resultJson null.
    const staleSnapshot: any = JSON.parse(JSON.stringify(await prisma.postureRemediation.findUnique({ where: { id } })));
    expect(staleSnapshot.resultJson).toBeNull();

    // POSITIVE CONTROL, same test: the real flow works end to end.
    const first = await request(app).post(`/api/v1/posture/remediations/${id}/approve`).set('Authorization', asUser(FIRST, 'Operator')).send({});
    expect(first.status, `first approve refused: ${JSON.stringify(first.body)}`).toBe(200);
    expect(first.body.needSecond).toBe(true);
    expect(first.body.remediation?.status).toBe('proposed');
    expect(resultJsonOf(first.body.remediation).firstApproval?.by).toBe(FIRST);

    // THE STALE READ. The transaction arm is handed a tx whose findUnique
    // answers the DECISION read with that pre-approval snapshot - so a second
    // approver believes the first-approval slot is still open and claims it.
    // Every later read is real, so the read-back of the committed row is not
    // faked.
    const realTx = prisma.$transaction.bind(prisma);
    let staleServed = 0;
    vi.spyOn(prisma, '$transaction').mockImplementation((arg: any, opts: any) => realTx(async (tx: any) => {
      const realFind = tx.postureRemediation.findUnique.bind(tx.postureRemediation);
      tx.postureRemediation.findUnique = async (args: any) => {
        if (staleServed === 0 && args?.where?.id === id) { staleServed++; return { ...staleSnapshot }; }
        return realFind(args);
      };
      return arg(tx);
    }, opts) as any);

    const second = await request(app).post(`/api/v1/posture/remediations/${id}/approve`).set('Authorization', asUser(SECOND, 'Operator')).send({});
    expect(staleServed, 'the stale read never fired, so no stale decision was made').toBeGreaterThan(0);
    expect(second.status, `a stale first-approval claim must be refused, not applied: ${JSON.stringify(second.body)}`).toBe(409);
    expect(second.body).toMatchObject({ code: 'STATE_RACE' });

    // The first approver is still the recorded first approver: the refused
    // transition wrote nothing. Before the compare-and-set this row read
    // `firstApproval.by = be016p-second` and the quorum had silently accepted a
    // vote from somebody who never gave one.
    const after: any = await prisma.postureRemediation.findUnique({ where: { id } });
    expect(resultJsonOf(after).firstApproval?.by).toBe(FIRST);
    expect(resultJsonOf(after).secondApproval).toBeUndefined();
    expect(after.status).toBe('proposed');

    // And the flow still converges once the decision is made from the CURRENT
    // state - a refusal must not wedge the remediation.
    vi.restoreAllMocks();
    const retry = await request(app).post(`/api/v1/posture/remediations/${id}/approve`).set('Authorization', asUser(SECOND, 'Operator')).send({});
    expect(retry.status, `retry refused: ${JSON.stringify(retry.body)}`).toBe(200);
    expect(retry.body.remediation?.status).toBe('approved');
    expect(resultJsonOf(retry.body.remediation).secondApproval?.by).toBe(SECOND);
    expect(resultJsonOf(retry.body.remediation).firstApproval?.by).toBe(FIRST);
  }, 60_000);

  it('still refuses the same actor as the second approver, and accepts the single-approval default', async () => {
    made = await fixture();
    const id = made.remediationId;

    const first = await request(app).post(`/api/v1/posture/remediations/${id}/approve`).set('Authorization', asUser(FIRST, 'Operator')).send({});
    expect(first.status).toBe(200);
    const sameActor = await request(app).post(`/api/v1/posture/remediations/${id}/approve`).set('Authorization', asUser(FIRST, 'Operator')).send({});
    expect(sameActor.status).toBe(409);
    expect(sameActor.body).toMatchObject({ code: 'NEED_SECOND_APPROVER' });

    // With the two-person gate off, one approval is still the whole ceremony.
    // (The gate is turned off AFTER the fixture: `fixture()` turns it on, which
    // is the state the two-person cases need.)
    const other = await fixture();
    await prisma.platformSetting.update({ where: { key: 'posture_two_approvals' }, data: { value: 'false' } });
    const single = await request(app).post(`/api/v1/posture/remediations/${other.remediationId}/approve`).set('Authorization', asUser(SECOND, 'Operator')).send({});
    expect(single.status, `single approve refused: ${JSON.stringify(single.body)}`).toBe(200);
    expect(single.body.remediation?.status).toBe('approved');
    await cleanup(other);
  }, 60_000);
});
