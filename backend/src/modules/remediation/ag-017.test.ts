/**
 * AG-017 + AG-018 at the route: what the operator is TOLD, and what the host is
 * actually sent.
 *
 * Two claims are pinned here, and they are different claims:
 *
 *  AG-018  the pre-execution state a rollback inverts to is read from the host's
 *          own software inventory at dispatch, and a task whose baseline is
 *          nothing but the request is REFUSED (422) with the original left
 *          intact - not marked rolled_back and "compensated" with an inverse
 *          that reinstalls the remediation.
 *
 *  AG-017  the inverse is a remediation task, so it rides the SAME gate stack as
 *          a manual schedule. It used to be inserted with `status:'dispatched'`
 *          and its command published by hand, which is how a compensating
 *          action ran while skipping the per-host package mutex, the KB and
 *          manager gates, the disk precheck, the maintenance window, the change
 *          freeze and the blast-radius cap - on a task whose original was already
 *          terminal, so nothing downstream could have caught it.
 *
 * EVERY NEGATIVE CLAIM HERE HAS ITS POSITIVE CONTROL IN THE SAME FILE, and they
 * are interleaved rather than grouped, because "the inverse was refused" and
 * "the inverse derivation is broken for every input" are indistinguishable from
 * one test.
 */
import { describe, it, expect } from 'vitest';
import request from 'supertest';
import crypto from 'node:crypto';
import { app } from '../../main.js';
import { prisma } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';
import { ensureTestUser, testToken } from '../../../tests/jwt-test-helper.js';

const isSqlite = (): boolean => (process.env.DATABASE_URL || '').startsWith('file:');
const uid = (): string => Math.random().toString(36).slice(2, 10);

let opToken = '';
let tenantId = '';
let opUser = '';

// FIXTURE BUILDER, called only from test bodies. It used to hand back a `false`
// the callers turned into an early return, so the AG-018/AG-017 cases below
// reported success having asserted nothing. requireDb() throws instead, and a
// missing seeded tenant is a broken provision rather than a reason to pass.
async function setup(): Promise<void> {
  await requireDb('modules/remediation/ag-017.test.ts');
  if (!opToken) {
    const t = await prisma.tenant.findFirst({ where: { name: 'default' } });
    if (!t) throw new Error('no tenant named `default` exists: the isolated test DB was not seeded');
    tenantId = t.id;
    opUser = 'ag17-op-' + uid();
    // The User row must exist BEFORE the token is minted: since P1 Task 3 a
    // token is honoured only when the row behind it exists, is enabled and
    // agrees on `ver`, so a token minted first answers 401 for a reason that has
    // nothing to do with the code under test.
    await ensureTestUser(opUser, 'Operator', { tenantId });
    opToken = `Bearer ${testToken({ sub: opUser, role: 'Operator', tenantId })}`;
  }
}

async function makeDevice(tag: string): Promise<string> {
  const id = `ag17_dev_${tag}_${uid()}`;
  await prisma.device.create({
    data: { id, tenantId, hostname: `ag17-${tag}-${id.slice(-4)}`, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'ag17' } as any,
  });
  return id;
}

async function dropDevice(id: string): Promise<void> {
  for (const fn of [
    () => prisma.remediationTask.deleteMany({ where: { deviceId: id } }),
    () => prisma.finding.deleteMany({ where: { deviceId: id } }),
    () => prisma.software.deleteMany({ where: { deviceId: id } }),
    () => prisma.vulnerability.deleteMany({ where: { cveId: { startsWith: 'CVE-2099-AG17' } } }),
    () => prisma.device.delete({ where: { id } }),
  ]) { try { await fn(); } catch { /* best effort */ } }
}

/** The reported version on the host BEFORE the task runs. */
async function reportInstalled(deviceId: string, name: string, version: string): Promise<void> {
  await prisma.software.create({ data: { deviceId, name, version, vendor: 'test' } as any });
}

async function createTask(deviceId: string, params: any, action = 'pkg_update'): Promise<string> {
  const isS = isSqlite();
  const { signCommand } = await import('../../lib/pki.js');
  const payloadHash = 'sha256:' + crypto.createHash('sha256').update(JSON.stringify(params)).digest('hex').slice(0, 16);
  const t = await prisma.remediationTask.create({
    data: {
      tenantId, deviceId, action,
      paramsJson: (isS ? JSON.stringify(params) : params) as any,
      payloadHash, signature: signCommand(payloadHash),
      status: 'pending_approval', dryRun: false,
    } as any,
  });
  return t.id;
}

const post = (path: string, token: string) => ({ path, token });
async function approve(id: string) { return request(app).post(`/api/v1/remediations/${id}/approve`).set('Authorization', opToken).send({}); }
async function schedule(id: string, body: any = { windowId: 'immediate', force: true }) { return request(app).post(`/api/v1/remediations/${id}/schedule`).set('Authorization', opToken).send(body); }
async function succeed(id: string) { return request(app).post(`/api/v1/remediations/${id}/result`).set('Authorization', opToken).send({ exitCode: 0, stdout: 'installed', preHash: 'sha256:a', postHash: 'sha256:b' }); }
async function rollback(id: string, body: any = { reason: 'ag17 undo' }) { return request(app).post(`/api/v1/remediations/${id}/rollback`).set('Authorization', opToken).send(body); }

const statusOf = async (id: string) => String((await prisma.remediationTask.findUnique({ where: { id } }))?.status || 'missing');
const paramsOf = async (id: string) => {
  const row: any = await prisma.remediationTask.findUnique({ where: { id } });
  const p = row?.paramsJson;
  return typeof p === 'string' ? JSON.parse(p || '{}') : (p || {});
};

describe('AG-018: the dispatch snapshot is the host\'s OBSERVED state', () => {
  it('records the installed version the host reported, not the requested target', async () => {
    await setup();
    const dev = await makeDevice('obs');
    try {
      await reportInstalled(dev, 'ag17obs', '1.0.0');
      const id = await createTask(dev, { pkg: 'ag17obs', targetVersion: '2.0.0' });
      expect((await approve(id)).status).toBe(200);
      expect((await schedule(id)).status).toBe(200);

      const row: any = await prisma.remediationTask.findUnique({ where: { id } });
      const rj = typeof row.rollbackJson === 'string' ? JSON.parse(row.rollbackJson) : row.rollbackJson;
      // The requested target is still recorded (a snapshot of intent is worth
      // keeping) but it is no longer the ONLY thing there is.
      expect(rj.preState.targetVersion).toBe('2.0.0');
      expect(rj.preState.observed.source).toBe('device-inventory');
      expect(rj.preState.observed.version).toBe('1.0.0');
      expect(rj.preState.observed.pkg).toBe('ag17obs');
    } finally { await dropDevice(dev); }
  }, 30000);

  it('records an ABSENCE honestly when the host never reported the package', async () => {
    await setup();
    const dev = await makeDevice('none');
    try {
      const id = await createTask(dev, { pkg: 'ag17never', targetVersion: '2.0.0' });
      expect((await approve(id)).status).toBe(200);
      expect((await schedule(id)).status).toBe(200);
      const row: any = await prisma.remediationTask.findUnique({ where: { id } });
      const rj = typeof row.rollbackJson === 'string' ? JSON.parse(row.rollbackJson) : row.rollbackJson;
      // The absence is a VALUE, not a default: `none` with `present:false`, so a
      // later reader can tell "we looked and it was not installed" from
      // "we never looked".
      expect(rj.preState.observed.source).toBe('none');
      expect(rj.preState.observed.present).toBe(false);
      expect(rj.preState.observed.version).toBeUndefined();
    } finally { await dropDevice(dev); }
  }, 30000);

  it('REFUSES the rollback when there is no baseline, and leaves the original task intact', async () => {
    await setup();
    const dev = await makeDevice('refuse');
    try {
      const id = await createTask(dev, { pkg: 'ag17refuse', targetVersion: '2.0.0' });
      await approve(id); await schedule(id); await succeed(id);
      expect(await statusOf(id)).toBe('success');

      const rb = await rollback(id);
      expect(rb.status).toBe(422);
      expect(rb.body.code).toBe('ROLLBACK_NO_BASELINE');
      expect(rb.body.baseline.source).toBe('no-baseline');
      // Nothing was "compensated": the original must NOT claim a rollback that
      // was refused, and no inverse task may exist.
      expect(await statusOf(id)).toBe('success');
      const inverses = await prisma.remediationTask.findMany({ where: { deviceId: dev, action: 'pkg_update' } });
      expect(inverses.filter((t: any) => t.id !== id)).toHaveLength(0);
    } finally { await dropDevice(dev); }
  }, 30000);

  it('POSITIVE CONTROL: with an observed baseline the same rollback derives A, not B', async () => {
    await setup();
    const dev = await makeDevice('ok');
    try {
      await reportInstalled(dev, 'ag17ok', '1.0.0');
      const id = await createTask(dev, { pkg: 'ag17ok', targetVersion: '2.0.0' });
      await approve(id); await schedule(id); await succeed(id);

      const rb = await rollback(id);
      expect(rb.status).toBe(200);
      expect(rb.body.inverse.baseline).toEqual({ version: '1.0.0', source: 'device-inventory' });
      // The inverse names the version the host HAD. The old derivation, given
      // the same row, named 2.0.0 - the version it had just installed.
      const inverseParams = await paramsOf(rb.body.rollbackTask.id);
      expect(inverseParams.targetVersion).toBe('1.0.0');
      expect(String(rb.body.inverse.command)).toContain('ag17ok=1.0.0');
      expect(String(rb.body.inverse.command)).not.toContain('2.0.0');
      expect(await statusOf(id)).toBe('rolled_back');
    } finally { await dropDevice(dev); }
  }, 30000);
});

describe('AG-017: the inverse is a remediation task and rides the dispatch gates', () => {
  it('REFUSES the inverse while another package operation is in flight on the host', async () => {
    await setup();
    const dev = await makeDevice('mutex');
    try {
      await reportInstalled(dev, 'ag17mutex', '1.0.0');
      const id = await createTask(dev, { pkg: 'ag17mutex', targetVersion: '2.0.0' });
      await approve(id); await schedule(id); await succeed(id);
      expect(await statusOf(id)).toBe('success');

      // A second package operation is now dispatched on the SAME host. apt/dpkg
      // serialize per host, which is the whole reason the mutex exists; before
      // AG-017 the inverse was inserted `dispatched` and never asked.
      const blocker = await createTask(dev, { pkg: 'ag17other', targetVersion: '9.9.9' });
      await prisma.remediationTask.update({ where: { id: blocker }, data: { status: 'dispatched' } });

      const rb = await rollback(id);
      expect(rb.status).toBe(200);
      expect(rb.body.dispatched).toBe(false);
      expect(rb.body.deferred.code).toBe('PACKAGE_OP_BUSY');
      // The inverse EXISTS (a durable compensation is queued, not lost) but it is
      // not on the wire, and the operator is told which gate said no.
      expect(String(rb.body.rollbackTask.status)).toBe('scheduled');
      expect(rb.body.rollbackTask.id).toBeTruthy();
    } finally { await dropDevice(dev); }
  }, 30000);

  it('POSITIVE CONTROL: with no competing operation the same rollback dispatches', async () => {
    await setup();
    const dev = await makeDevice('gatefree');
    try {
      await reportInstalled(dev, 'ag17gate', '1.0.0');
      const id = await createTask(dev, { pkg: 'ag17gate', targetVersion: '2.0.0' });
      await approve(id); await schedule(id); await succeed(id);

      const rb = await rollback(id);
      expect(rb.status).toBe(200);
      expect(rb.body.dispatched).toBe(true);
      expect(String(rb.body.rollbackTask.status)).toBe('dispatched');
      // A dispatched inverse carries a signed envelope, because dispatchTaskCore
      // is the one producer - not a hand-published command.
      expect(String(rb.body.rollbackTask.signature || '')).not.toBe('');
    } finally { await dropDevice(dev); }
  }, 30000);

  it('the inverse is created BEFORE it is dispatched, so a refusal leaves a queued task', async () => {
    await setup();
    const dev = await makeDevice('durable');
    try {
      await reportInstalled(dev, 'ag17dur', '1.0.0');
      const id = await createTask(dev, { pkg: 'ag17dur', targetVersion: '2.0.0' });
      await approve(id); await schedule(id); await succeed(id);
      const blocker = await createTask(dev, { pkg: 'ag17dur2', targetVersion: '9.9.9' });
      await prisma.remediationTask.update({ where: { id: blocker }, data: { status: 'dispatched' } });

      const rb = await rollback(id);
      const inverseId = rb.body.rollbackTask.id;
      // The row is durably there - a deferred undo is pending work an operator
      // and the auto-dispatch worker can see, not a refusal that vanished.
      const row: any = await prisma.remediationTask.findUnique({ where: { id: inverseId } });
      expect(row).toBeTruthy();
      expect(String(row.status)).toBe('scheduled');
      const rj = typeof row.rollbackJson === 'string' ? JSON.parse(row.rollbackJson) : row.rollbackJson;
      expect(rj.inverseFrom).toBe(id);
      // AG-002: a rollback of a simulated task must simulate too.
      expect(row.dryRun).toBe(false);
    } finally { await dropDevice(dev); }
  }, 30000);
});
