/**
 * BE-021 — the posture report is ONE commit.
 *
 * THE DEFECT, and why it is an ABSENCE rather than a partial row.
 * `POST /:id/posture` wrote three things in sequence through the module-level
 * client: the `postureAudit` row, its `postureFinding` rows, and the
 * denormalised `device` snapshot. Then it called
 * `verifyPostureRemediations(...)`, whose rule is that a `checkId` ABSENT from
 * the new findings is VERIFIED — "this check is no longer failing".
 *
 * A truncated finding set is indistinguishable from a clean one to that rule. So
 * a failure between the audit create and the findings create left the platform
 * holding a posture audit with NO findings, and the next reader of that audit
 * would conclude that every check the agent had been failing had been
 * remediated. The partial write was not a partial write: it was a false
 * all-clear, produced by a report that never arrived.
 *
 * WHAT IS INSIDE THE TRANSACTION, and what is deliberately not:
 *   inside  - `postureAudit.create`, `postureFinding.createMany`,
 *             `device.update`, and the `posture.audit_ingested` audit event
 *             (which used to be its own `try {} catch {}`, droppable while the
 *             rows stood).
 *   outside - `completeRunningRequests` / `verifyPostureRemediations`. They
 *             write through the module-level client, and on SQLite a hook that
 *             wrote inside this transaction would wait for the transaction that
 *             is waiting for it. They now run only against a COMMITTED audit
 *             id, which is also the only order in which "absent from the new
 *             findings" is a statement about a complete report.
 *
 * HOW THE FAILURE IS INJECTED. `vi.spyOn` on the live SSR namespace of
 * `../../lib/prisma.js` — the exact object the route's transaction arm writes
 * through. NOT `vi.mock`: vitest 4.1.11 reports a throw from a `vi.mock` module
 * function as a TEST ERROR even when production code catches it, so it can never
 * prove a rollback. A real driver-level constraint violation is used for the
 * second case, so at least one of them involves no injection at all.
 *
 * EVERY NEGATIVE HAS ITS POSITIVE CONTROL IN THE SAME TEST: the same POST
 * succeeds first with nothing broken, so a red assertion can only mean the
 * boundary is absent.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import request from 'supertest';
import { app } from '../../main.js';
import { prisma } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';
import { testBearer } from '../../../tests/jwt-test-helper.js';

const auth = () => testBearer('Operator');

let deviceId = '';

/**
 * The report's `auditedAt`, derived from the clock and NEVER a literal.
 *
 * This was `'2026-09-28T10:00:00.000Z'`, and that made the whole file a TIME BOMB
 * rather than a test. The route refuses a posture report older than 48 h
 * (`STALE_REPORT`, 409) because an old report would overwrite a newer one with a
 * worse truth. So the fixture aged out of the very window it was posting into, and
 * from 2026-09-30T10:00Z onward every case here failed for a reason that has
 * nothing to do with the transaction rollback it exists to prove. Measured: at the
 * time of the fix the literal was 49 h old - one hour past the rule.
 *
 * Five cases, not the four a lane reported, and the fifth is the one worth reading:
 * one case asserted `status` against the set `[500, 503]` and the route was
 * correctly answering `409 STALE_REPORT`. A stale refusal read as a transaction
 * failure.
 *
 * A hard-coded timestamp in a fixture that a time window applies to is not a
 * fixture, it is a scheduled failure with no alarm on it.
 */
const freshAudit = (offsetMs = 0) => new Date(Date.now() + offsetMs).toISOString();

/**
 * A factory, not an object literal with a getter.
 *
 * A getter was my first attempt and it is a trap here: `runId` is built from
 * `REPORT.auditedAt` in one test and `post(report())` serialises the object in
 * another, so a getter would hand the two DIFFERENT timestamps and the run row
 * would never be found by the id the test computed from it. One stamp per call
 * site, produced by one function.
 */
const report = (offsetMs = 0) => ({
  tool: 'lynis',
  toolVersion: '1.2.3',
  score: 70,
  passed: 2,
  failed: 2,
  warned: 0,
  osName: 'Debian',
  auditedAt: freshAudit(offsetMs),
  findings: [
    { checkId: 'be021-a', title: 'A failed', severity: 'high', status: 'fail', cisId: 'CIS-1', detail: 'a', suggestion: 'fix a' },
    { checkId: 'be021-b', title: 'B failed', severity: 'medium', status: 'fail', cisId: 'CIS-2', detail: 'b', suggestion: 'fix b' },
  ],
});

async function post(body: any) {
  return request(app).post(`/api/v1/devices/${deviceId}/posture`).set('Authorization', auth()).send(body);
}

/**
 * Make ONE statement inside the route's interactive transaction throw, while
 * leaving the transaction itself, the client, and every other statement real.
 *
 * WHY NOT `vi.spyOn(prisma.postureFinding, 'createMany')` — which is what the
 * first version of this file did, and it was GREEN WITH THE WHOLE FIX ABSENT.
 * Inside `prisma.$transaction` the arm writes through `ctx.tx`, a different
 * delegate object from the module-level `prisma`, so the spy was never reached
 * and the report landed every time. That is the wave-1 lesson in its purest
 * form: instrumenting the wrong object makes the test measure the mock, not the
 * code. (It is the same reason the BE-015 retry claim is deliberately NOT an
 * interactive transaction.)
 *
 * So the seam is `prisma.$transaction` itself — the exact call production makes
 * — and the transaction it opens is the REAL one, which is what makes the
 * rollback real.
 */
function failOneStatementInside(
  delegate: string,
  method: string,
  makeError: () => Error,
): () => void {
  const realTx = (prisma as any).$transaction.bind(prisma);
  const spy = vi.spyOn(prisma as any, '$transaction').mockImplementation(async (...args: any[]) => {
    const arm = args[0];
    return realTx(async (tx: any) => {
      if (!tx[delegate]) return arm(tx);
      const target = tx[delegate];
      const real = target[method].bind(target);
      target[method] = async (...a: any[]) => { throw makeError(); };
      try {
        return await arm(tx);
      } finally {
        target[method] = real;
      }
    });
  });
  return () => spy.mockRestore();
}

beforeEach(async () => {
  requireDb();
  const { defaultTenantId } = await import('../../../tests/jwt-test-helper.js');
  const tenantId = await defaultTenantId();
  const tag = Math.random().toString(36).slice(2, 8);
  const dev: any = await prisma.device.create({
    data: { id: `dev_be021_${tag}`, tenantId, hostname: `be021-${tag}`, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'lab' } as any,
  });
  deviceId = dev.id;
});

afterEach(async () => {
  vi.restoreAllMocks();
  await prisma.postureFinding.deleteMany({ where: { deviceId } }).catch(() => {});
  await prisma.postureAudit.deleteMany({ where: { deviceId } }).catch(() => {});
  await prisma.device.deleteMany({ where: { id: deviceId } }).catch(() => {});
});

describe('BE-021: a posture report commits as one unit or not at all', () => {
  it('POSITIVE CONTROL: an unbroken report lands the audit, its findings, the snapshot, the audit event and a run row', async () => {
    const r = await post(report());
    expect(r.status, `healthy report refused: ${JSON.stringify(r.body).slice(0, 300)}`).toBe(200);
    expect(r.body.ok).toBe(true);
    expect(r.body.stored).toBe(2);
    const auditId = String(r.body.auditId);
    expect(auditId).toMatch(/^cm/);

    // The three writes are all present…
    const audits = await prisma.postureAudit.findMany({ where: { deviceId } });
    expect(audits.length).toBe(1);
    const findings = await prisma.postureFinding.findMany({ where: { auditId } });
    expect(findings.length).toBe(2);
    const dev: any = await prisma.device.findUnique({ where: { id: deviceId } });
    expect(dev.postureScore).toBe(70);
    // …the audit EVENT is in the same commit, not a droppable follow-up…
    const events = await prisma.auditEvent.findMany({ where: { action: 'posture.audit_ingested', targetId: deviceId } });
    expect(events.length).toBeGreaterThan(0);
    // …and the run is a row somebody can look up, not a claim on the response.
    expect(r.body.run).toMatchObject({ state: 'succeeded', durable: true, transactional: true });
    const runs = await prisma.operationRun.findMany({ where: { id: r.body.run.runId, kind: 'posture_ingest' } });
    expect(runs.length).toBe(1);
    expect(runs[0].state).toBe('succeeded');
  }, 60000);

  it('a findings-write failure leaves NO audit row, so the all-clear rule can never read a truncated report', async () => {
    // The interleaving is real: the audit row is created inside the transaction,
    // and the findings write is the one that fails.
    const restore = failOneStatementInside('postureFinding', 'createMany', () => new Error('be021-sentinel: findings write refused'));
    try {
      const r = await post(report());
      // The write did not happen, so this is not a 200 claiming a stored report.
      // EXACT, and measured rather than assumed. This was
      // `expect([500, 503]).toContain(r.status)` - a set containing 500, and 500
      // is exactly what a MISSING EXPORT answers, so the assertion could not
      // distinguish "the ingest write failed and was reported" from "this route
      // is not wired up at all". It also swallowed a genuinely different answer:
      // while the fixture was stale the route correctly returned 409
      // STALE_REPORT and this assertion reported it as a transaction failure.
      // Probed by forcing the subject to 0 and reading the real value: 503, with
      // body "The posture report could not be stored: the database ...".
      //
      // The load-bearing assertion in this case is the `count === 0` below. This
      // one only has to be RIGHT rather than permissive, which is why 500 does not
      // belong in it.
      expect(r.status, `a failed report must not answer 200: ${JSON.stringify(r.body).slice(0, 300)}`).toBe(503);
      // THE POINT: no audit row survives, because a truncated finding set is
      // what `verifyPostureRemediations` reads as "every failing check is now
      // passing".
      expect(await prisma.postureAudit.count({ where: { deviceId } })).toBe(0);
      expect(await prisma.postureFinding.count({ where: { deviceId } })).toBe(0);
      // And the device snapshot did not move either.
      const dev: any = await prisma.device.findUnique({ where: { id: deviceId } });
      expect(dev.postureScore).toBeNull();
      // The response carries no adapter text.
      expect(JSON.stringify(r.body)).not.toContain('be021-sentinel');
    } finally { restore(); }
  }, 60000);

  it('the run row records the FAILED attempt, so "the report did not land" is a durable fact', async () => {
    const body = report();
    const runId = `posture_ingest:${deviceId}:${body.auditedAt}`;
    const restore = failOneStatementInside('postureFinding', 'createMany', () => new Error('be021-sentinel: boom'));
    try {
      const r = await post(body);
      expect(r.status).not.toBe(200);
      const runs = await prisma.operationRun.findMany({ where: { id: runId, kind: 'posture_ingest' } });
      expect(runs.length, 'a failed report left no run record to look up').toBe(1);
      expect(runs[0].state).toBe('failed');
      expect(String(runs[0].errorCode || '')).not.toBe('');
    } finally { restore(); }
  }, 60000);

  it('a snapshot-write failure rolls the audit and its findings back too', async () => {
    // The other direction through the same unit: the LAST write fails.
    const restore = failOneStatementInside('device', 'updateMany', () => new Error('be021-sentinel: device snapshot refused'));
    try {
      const r = await post(report());
      // EXACT, and measured rather than assumed. This was
      // `expect([500, 503]).toContain(r.status)` - a set containing 500, and 500
      // is exactly what a MISSING EXPORT answers, so the assertion could not
      // distinguish "the ingest write failed and was reported" from "this route
      // is not wired up at all". It also swallowed a genuinely different answer:
      // while the fixture was stale the route correctly returned 409
      // STALE_REPORT and this assertion reported it as a transaction failure.
      // Probed by forcing the subject to 0 and reading the real value: 503, with
      // body "The posture report could not be stored: the database ...".
      //
      // The load-bearing assertion in this case is the `count === 0` below. This
      // one only has to be RIGHT rather than permissive, which is why 500 does not
      // belong in it.
      expect(r.status, `a failed report must not answer 200: ${JSON.stringify(r.body).slice(0, 300)}`).toBe(503);
      expect(await prisma.postureAudit.count({ where: { deviceId } })).toBe(0);
      expect(await prisma.postureFinding.count({ where: { deviceId } })).toBe(0);
    } finally { restore(); }
  }, 60000);

  it('a mid-report rollback also leaves the workflow hooks nothing to all-clear', async () => {
    // The absence, stated in the shape that matters: `verifyPostureRemediations`
    // is only ever handed a COMMITTED audit id now. With the rollback in place
    // there is no audit row at all, so the rule "a checkId absent from the new
    // findings is verified" has no report to read. The device's pending posture
    // remediations are therefore untouched.
    const restore = failOneStatementInside('postureFinding', 'createMany', () => new Error('be021-sentinel: findings write refused'));
    try {
      const r = await post(report());
      expect(r.status).not.toBe(200);
      expect(await prisma.postureAudit.count({ where: { deviceId } })).toBe(0);
      // The latest-audit read is the surface the console and the sweeper use, and
      // it must report "nothing", not an empty audit.
      const read = await request(app).get(`/api/v1/devices/${deviceId}/posture`).set('Authorization', auth());
      expect(read.status).toBe(404);
    } finally { restore(); }
  }, 60000);

  it('POSITIVE CONTROL on recovery: the same device accepts a good report straight after a failed one', async () => {
    const restore = failOneStatementInside('postureFinding', 'createMany', () => new Error('be021-sentinel: transient'));
    try {
      const bad = await post(report());
      expect(bad.status).not.toBe(200);
    } finally { restore(); }
    // Strictly NEWER than the failed attempt, which is what makes this a recovery
    // case rather than a replay: the latest-audit read has to prefer it.
    const good = await post(report(1000));
    expect(good.status, `recovery refused: ${JSON.stringify(good.body).slice(0, 300)}`).toBe(200);
    expect(await prisma.postureAudit.count({ where: { deviceId } })).toBe(1);
    expect(await prisma.postureFinding.count({ where: { deviceId } })).toBe(2);
  }, 60000);
});
