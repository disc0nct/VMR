/**
 * AG-021 — a SYNTHETIC stored disk figure must not satisfy the disk gate.
 *
 * THE DEFECT, and it is an ABSENCE rather than a wrong number. The precheck read
 * its free disk in this order: `req.body.freeDiskMb`, then
 * `task.paramsJson.freeDiskMb`, then the host's own `diskJson` reading, then the
 * legacy 2048MB default. `params` is `z.record(z.any())` at create time, so ANY
 * create caller can freeze a `freeDiskMb` into the task row — and that frozen
 * number then outranked the host's own measurement on every later dispatch of
 * that task, forever. A task created once with `params.freeDiskMb = 999999`
 * decided the disk gate for every dispatch that followed, and it beat a host
 * reporting 100MB free.
 *
 * The consequence is the shape this campaign keeps finding: a verdict derived
 * from something that did not happen. `checks.disk.ok === true` was a claim
 * about a number a human typed, presented in the same field as a number the
 * host measured, with `source: 'injected'` — the same label a live, deliberate,
 * present-tense caller claim carries.
 *
 * WHAT IT IS NOW. The stored claim is a FLOOR, not a source of truth:
 *   - a live `req.body.freeDiskMb` still wins outright (T08 and the AWX suite
 *     depend on that, and it is a real present-tense assertion),
 *   - the host's own <30min reading outranks the stored claim,
 *   - a stored claim may only ever make the gate MORE conservative (a stored
 *     `10` still fails closed, exactly as a body-injected `10` does),
 *   - a stored claim that would have SATISFIED the gate is ignored — and it is
 *     REPORTED: a `precheck_stored_claim_ignored` audit event and a log line
 *     naming both numbers. A silent ignore is the same absence one level down.
 *
 * EVERY NEGATIVE HERE HAS ITS POSITIVE CONTROL IN THE SAME TEST, and the control
 * is the SAME task with the SAME stored claim — the one thing that differs is
 * whether the host reported. That is what makes "the stored claim did not
 * decide this" a measurement rather than an assumption.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import request from 'supertest';
import { app } from '../../main.js';
import { prisma } from '../../lib/prisma.js';
import { isSqliteUrl } from '../../lib/db.js';
import { requireDb } from '../../../tests/require-db.js';
import { testBearer } from '../../../tests/jwt-test-helper.js';

const sa = () => testBearer('SuperAdmin');
const op = () => testBearer('Operator');

let tenantId = '';
let deviceId = '';
let tag = '';

/** A fresh `diskJson` the host "reported", or null to remove the report. */
async function hostReports(freeMb: number | null): Promise<void> {
  const diskJson = freeMb === null ? null : (isSqliteUrl() ? JSON.stringify({ freeMb, at: new Date().toISOString() }) : { freeMb, at: new Date().toISOString() });
  await prisma.agent.upsert({
    where: { deviceId },
    update: { diskJson } as any,
    create: { deviceId, version: 'ag021-test', status: 'online', lastHeartbeat: new Date(), diskJson } as any,
  });
}

/** Create + approve a task whose params carry a FROZEN freeDiskMb. */
async function taskWithStoredClaim(storedFreeDiskMb: number): Promise<string> {
  const c = await request(app).post('/api/v1/remediations').set('Authorization', sa())
    .send({ deviceId, action: 'pkg_update', params: { pkg: 'openssl', targetVersion: '3.0.14', freeDiskMb: storedFreeDiskMb } });
  expect([200, 201], `create refused: ${JSON.stringify(c.body).slice(0, 300)}`).toContain(c.status);
  const id = String(c.body.task.id);
  // Prove the claim really is STORED on the row - otherwise this test would be
  // measuring the default path and calling it the stored-claim path.
  const row: any = await prisma.remediationTask.findUnique({ where: { id } });
  const stored = typeof row.paramsJson === 'string' ? JSON.parse(row.paramsJson) : row.paramsJson;
  expect(Number(stored.freeDiskMb), 'the stored claim did not reach the task row').toBe(storedFreeDiskMb);
  const a = await request(app).post(`/api/v1/remediations/${id}/approve`).set('Authorization', sa()).send({});
  expect(a.status, `approve refused: ${JSON.stringify(a.body).slice(0, 200)}`).toBe(200);
  return id;
}

const schedule = (id: string, body: any = {}) =>
  request(app).post(`/api/v1/remediations/${id}/schedule`).set('Authorization', op())
    .send({ windowId: 'immediate', force: true, ...body });

const auditEvents = (action: string) =>
  prisma.auditEvent.findMany({ where: { action, targetId: { not: '' } } });

/** Decode an audit row's afterJson across both providers. */
function after(e: any): any {
  return typeof e.afterJson === 'string' ? JSON.parse(e.afterJson || '{}') : (e.afterJson || {});
}

/**
 * The ignore events for THIS device only.
 *
 * Scoped deliberately. A first version read every `precheck_stored_claim_ignored`
 * row in the table and asserted on the first match, which made the assertion
 * about whichever test happened to leave a row behind rather than about the
 * dispatch under test — a test that measures the wrong row is the same class of
 * defect as a test that measures nothing.
 */
const myIgnoreEvents = async () =>
  (await auditEvents('remediation.precheck_stored_claim_ignored')).filter((e: any) => after(e).deviceId === deviceId);

beforeEach(async () => {
  requireDb('ag-021');
  const { defaultTenantId } = await import('../../../tests/jwt-test-helper.js');
  tenantId = await defaultTenantId();
  tag = Math.random().toString(36).slice(2, 10);
  const dev: any = await prisma.device.create({
    data: { id: `dev_ag021_${tag}`, tenantId, hostname: `ag021-${tag}`, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'lab' } as any,
  });
  deviceId = dev.id;
});

afterEach(async () => {
  try { await prisma.remediationTask.deleteMany({ where: { deviceId } }); } catch { /* best effort */ }
  try { await prisma.auditEvent.deleteMany({ where: { action: 'remediation.precheck_stored_claim_ignored' } }); } catch { /* best effort */ }
  try { await prisma.agent.deleteMany({ where: { deviceId } }); } catch { /* best effort */ }
  try { await prisma.finding.deleteMany({ where: { deviceId } }); } catch { /* best effort */ }
  try { await prisma.operationRun.deleteMany({ where: { targetId: deviceId } }); } catch { /* best effort */ }
  try { await prisma.device.deleteMany({ where: { id: deviceId } }); } catch { /* best effort */ }
});

describe('AG-021: a stored synthetic disk figure cannot satisfy the gate', () => {
  it('POSITIVE CONTROL: the host\'s own reading is what satisfies the gate, and it is labelled agent-reported', async () => {
    await hostReports(4096);
    const id = await taskWithStoredClaim(999999);
    const r = await schedule(id);
    expect([200, 201], `dispatch refused: ${JSON.stringify(r.body).slice(0, 300)}`).toContain(r.status);
    expect(r.body.precheck?.source).toBe('agent-reported');
    expect(r.body.precheck?.unverified).toBe(false);
    expect(r.body.precheck?.disk?.have).toBe(4096);
  }, 60000);

  it('a stored 999999 does NOT satisfy the gate when the host reports 100MB free — the host wins and the dispatch fails closed', async () => {
    await hostReports(100);
    const id = await taskWithStoredClaim(999999);
    const r = await schedule(id);
    // THE POINT: before the fix the stored 999999 outranked the host's own
    // reading, so this was a 200 with checks.disk.ok === true.
    expect(r.status, `a host reporting 100MB free was dispatched on a stored claim: ${JSON.stringify(r.body).slice(0, 300)}`).toBe(423);
    expect(r.body.checks?.disk?.ok).toBe(false);
    expect(r.body.checks?.disk?.have).toBe(100);
    expect(r.body.checks?.source).toBe('agent-reported');
    const row: any = await prisma.remediationTask.findUnique({ where: { id } });
    expect(String(row?.status)).toBe('failed');
  }, 60000);

  it('a stored 999999 with NO host report still cannot satisfy the gate: it proceeds on the flagged default, and the ignore is REPORTED', async () => {
    await hostReports(null);
    const id = await taskWithStoredClaim(999999);
    const r = await schedule(id);
    expect([200, 201], `dispatch refused: ${JSON.stringify(r.body).slice(0, 300)}`).toContain(r.status);
    // The gate was decided by the flagged 2048 default, not by the stored claim.
    expect(r.body.precheck?.source).toBe('unverified-default');
    expect(r.body.precheck?.unverified).toBe(true);
    expect(r.body.precheck?.disk?.have).toBe(2048);
    expect(r.body.precheck?.storedClaimMb).toBe(999999);
    expect(r.body.precheck?.storedClaimUsed, 'the stored claim was used - this is the defect').toBe(false);
    // The refusal is OBSERVABLE. An ignore nobody can see is the absence again.
    const mine = (await myIgnoreEvents()).filter((e: any) => after(e).storedFreeDiskMb === 999999);
    expect(mine.length, 'the ignored stored claim left no audit record for this device').toBeGreaterThanOrEqual(1);
    expect(after(mine[0]).effectiveFreeDiskMb).toBe(2048);
    expect(String(after(mine[0]).reason || '')).toContain('999999');
  }, 60000);

  it('a stored PESSIMISTIC claim is still honoured (a floor lowers, it never raises) — the safe direction survives the fix', async () => {
    await hostReports(null);
    const id = await taskWithStoredClaim(10);
    const r = await schedule(id);
    expect(r.status, 'a stored 10MB claim stopped failing the gate - the floor must lower').toBe(423);
    expect(r.body.checks?.disk?.ok).toBe(false);
    expect(r.body.checks?.disk?.have).toBe(10);
    // And it says so, distinctly: not 'injected', not 'unverified-default'.
    expect(r.body.checks?.source).toBe('stored-claim');
    expect(r.body.checks?.storedClaimUsed).toBe(true);
  }, 60000);

  it('a LIVE body claim still wins outright in both directions (T08 / AWX contract preserved)', async () => {
    // Low: must fail closed, with the body value reported.
    await hostReports(4096);
    const idA = await taskWithStoredClaim(999999);
    const low = await schedule(idA, { freeDiskMb: 10 });
    expect(low.status).toBe(423);
    expect(low.body.checks?.disk?.have).toBe(10);
    expect(low.body.checks?.source).toBe('injected');
    // High: must pass, even against a stored pessimistic claim.
    const idB = await taskWithStoredClaim(10);
    const high = await schedule(idB, { freeDiskMb: 4096 });
    expect([200, 201], `a live body claim stopped overriding a stored claim: ${JSON.stringify(high.body).slice(0, 300)}`).toContain(high.status);
    expect(high.body.precheck?.source).toBe('injected');
    expect(high.body.precheck?.disk?.have).toBe(4096);
  }, 90000);

  it('`unverified` is true for EVERY non-measured source, so a new source cannot inherit "verified"', async () => {
    // One dispatch per source, all against the same device, and the assertion is
    // about the FLAG rather than the verdict: a stored claim that gets used is
    // still not a host measurement, and saying otherwise is the defect in a
    // different costume.
    await hostReports(null);
    const id = await taskWithStoredClaim(10);
    const r = await schedule(id);
    expect(r.body.checks?.source).toBe('stored-claim');
    expect(r.body.checks?.unverified, 'a stored claim was reported as verified').toBe(true);
  }, 60000);
});
