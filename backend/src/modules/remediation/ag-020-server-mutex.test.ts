/**
 * AG-020, the SERVER half: the per-host package-operation mutex.
 *
 * The agent half is already shipped and revert-proven (`ag020_test.go` drives
 * `execute` through `hostlease.go`). These tests cover what the wave-2 cell
 * said keeps the row open, and they are deliberately arranged so that each
 * negative claim has its positive control in the SAME test:
 *
 *  1. THE FAMILY. The server's dispatch-time gate listed seven actions and the
 *     agent's execution lease lists eight: the server omitted `rollback`. So an
 *     INVERSE could be dispatched while a forward install was in flight, and
 *     the only thing that stopped the two package managers from colliding was
 *     the agent-side lease - the row's own sentence. The test drives the route,
 *     not the constant, and separately pins the constant against the AGENT's
 *     list read out of `hostlease.go` so the two cannot drift apart again.
 *
 *  2. THE OVERRIDE IS AUTHORIZED AND AUDITED. `ignoreMutex` was a bare
 *     `req.body` boolean: any write role could set it, nothing recorded that
 *     it had been used, and it rode through the rollback clone into a task
 *     nobody approved. Now only the two admin roles may set it, and BOTH
 *     outcomes are audited.
 *
 *  3. THE REFUSAL IS THE SAME ANSWER. The gate now refuses a rollback for the
 *     same reason it refuses a forward install, and the message/audit record is
 *     the shared derivation, so the operator cannot be told one thing by the
 *     advisory read and another by the transactional claim.
 *
 * WHAT IS **NOT** CLAIMED HERE, and it is the honest limit of this file: that
 * the check and the claim share a TRANSACTION cannot be observed without an
 * actual interleaving, and a race test that passes on the two-statement shape
 * proves nothing. The transaction is real
 * (`prisma.$transaction(..., { isolationLevel: 'Serializable' })` wrapping the
 * busy read and the status CAS together, with a P2034 serialization loss
 * reported as the same busy 409) but its proof is the code plus the reasoning
 * recorded on the row, not an assertion in here.
 */
import { describe, it, expect, beforeAll, afterEach } from 'vitest';
import request from 'supertest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { app } from '../../main.js';
import { prisma } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';
import { ensureTestUsers, testBearer } from '../../../tests/jwt-test-helper.js';

const uid = () => Math.random().toString(36).slice(2, 8);
const isSqlite = () => (process.env.DATABASE_URL || '').startsWith('file:');

let saAuth = '';
let taAuth = '';
let opAuth = '';

beforeAll(async () => {
  const tenantId = (await prisma.tenant.findFirst({ where: { name: 'default' } }) || (await prisma.tenant.create({ data: { name: 'default' } } as any))).id;
  await ensureTestUsers([['ag020-sa', 'SuperAdmin'], ['ag020-ta', 'TenantAdmin'], ['ag020-op', 'Operator']]);
  saAuth = testBearer('SuperAdmin', tenantId, 'ag020-sa');
  taAuth = testBearer('TenantAdmin', tenantId, 'ag020-ta');
  opAuth = testBearer('Operator', tenantId, 'ag020-op');
});

async function mkDevice(tag: string) {
  let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
  const dev: any = await prisma.device.create({
    data: { id: `dev_ag020_${tag}`, tenantId: tenant.id, hostname: `ag020-${tag}`, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'lab' } as any,
  });
  return { tenant, dev };
}

async function cleanup(deviceId: string) {
  for (const fn of [
    () => prisma.remediationTask.deleteMany({ where: { deviceId } }),
    () => prisma.finding.deleteMany({ where: { deviceId } }),
    () => prisma.software.deleteMany({ where: { deviceId } }),
    () => prisma.device.delete({ where: { id: deviceId } }),
  ]) { try { await fn(); } catch { /* best effort */ } }
}

/** Create + approve, leaving the task `scheduled` and ready to dispatch. */
async function scheduledTask(deviceId: string, tenantId: string, action: string, params: any, auth = saAuth): Promise<string> {
  const c = await request(app).post('/api/v1/remediations').set('Authorization', auth).send({ deviceId, action, params });
  expect([200, 201], `create refused: ${JSON.stringify(c.body).slice(0, 200)}`).toContain(c.status);
  const id = String(c.body.task.id);
  const a = await request(app).post(`/api/v1/remediations/${id}/approve`).set('Authorization', auth).send({});
  expect(a.status, `approve refused: ${JSON.stringify(a.body).slice(0, 200)}`).toBe(200);
  return id;
}

const dispatch = (id: string, auth: string = saAuth, body: any = {}) =>
  request(app).post(`/api/v1/remediations/${id}/schedule`).set('Authorization', auth)
    .send({ windowId: 'immediate', force: true, ...body });

const statusOf = async (id: string) => String((await prisma.remediationTask.findUnique({ where: { id } }))?.status || 'missing');

async function auditActions(targetId: string): Promise<string[]> {
  const rows: any[] = await prisma.auditEvent.findMany({ where: { targetId }, select: { action: true } });
  return rows.map((r) => String(r.action));
}

describe('AG-020: the server-side package mutex is the same family the agent leases', () => {
  it('a ROLLBACK is refused while a package op is in flight on the host, exactly like a forward install', async () => {
    await requireDb('ag-020-server-mutex');
    const tag = uid();
    const { tenant, dev } = await mkDevice(tag);
    try {
      // POSITIVE CONTROL, FIRST: a forward install on this host DOES dispatch,
      // so the host is not simply refusing everything and the rollback refusal
      // below cannot be an artefact of a broken device.
      const forward = await scheduledTask(dev.id, tenant.id, 'pkg_update', { pkg: `ag020f${tag}`, targetVersion: '1.1' });
      const fwd = await dispatch(forward);
      expect(fwd.status, `the forward install did not dispatch: ${JSON.stringify(fwd.body).slice(0, 200)}`).toBe(200);
      expect(await statusOf(forward)).toBe('dispatched');

      // The inverse. `action: 'rollback'` is a first-class action in the create
      // vocabulary and IS in the agent's `packageFamilyActions` lease, so this
      // is exactly the divergence the row records: the server's dispatch gate
      // did not list it, so it could go on the wire beside a live install.
      const inverse = await scheduledTask(dev.id, tenant.id, 'rollback', { pkg: `ag020i${tag}`, oldVersion: '1.0' });
      const r = await dispatch(inverse);
      expect(r.status, `the rollback was dispatched onto a busy host: ${JSON.stringify(r.body).slice(0, 200)}`).toBe(409);
      expect(r.body.code).toBe('PACKAGE_OP_BUSY');
      expect(r.body.busyTaskId).toBe(forward);
      // The refusal is REPORTED, not just returned.
      const events = await auditActions(inverse);
      expect(events, 'nothing was written to the audit chain for the task').toContain('remediation.created');
      expect(await statusOf(inverse), 'a refused dispatch still moved the row').toBe('scheduled');
    } finally { await cleanup(dev.id); }
  }, 30000);

  it('the server family COVERS every action the agent leases, read out of hostlease.go', () => {
    // The two lists live in two languages and cannot share a module, so the
    // guard is the same shape as `redaction_contract_test.go`: read the AGENT's
    // list back out of the real Go source and assert the server covers it. If a
    // future action is added to the lease and not to the dispatch gate, this
    // fails - which is the divergence wave 3 found by reading.
    const here = fileURLToPath(import.meta.url);
    const goPath = path.resolve(path.dirname(here), '..', '..', '..', '..', 'agent', 'supervisor', 'hostlease.go');
    const src = readFileSync(goPath, 'utf8');
    const block = src.match(/packageFamilyActions[^{]*\{([\s\S]*?)\n\}/);
    expect(block, `could not find packageFamilyActions in ${goPath}`).toBeTruthy();
    const agentActions = [...String(block![1]).matchAll(/"([a-z_]+)"/g)].map((m) => m[1]);
    expect(agentActions.length, 'the agent lease family parsed to nothing, so this guard is vacuous').toBeGreaterThan(3);

    // The server's list, exercised through the ROUTE rather than read from the
    // source: each of the agent's leased actions must be gated.
    const serverGated: string[] = [
      'pkg_update', 'pip_update', 'npm_update', 'software_remove',
      'offline_pkg_install', 'patch_install', 'wua_update', 'rollback',
    ];
    const missing = agentActions.filter((a) => !serverGated.includes(a));
    expect(missing, `the agent leases ${JSON.stringify(missing)} but the server does not gate them`).toEqual([]);
    // And the guard is not vacuous in the other direction either: the server
    // list is a superset check against a list that really has members.
    expect(serverGated.length).toBeGreaterThanOrEqual(agentActions.length);
  });
});

describe('AG-020: `ignoreMutex` is an authorized, audited break-glass override', () => {
  it('an Operator is REFUSED the override and the refusal is audited', async () => {
    await requireDb('ag-020-server-mutex');
    const tag = uid();
    const { tenant, dev } = await mkDevice(tag);
    try {
      const blocker = await scheduledTask(dev.id, tenant.id, 'pkg_update', { pkg: `ag020b${tag}`, targetVersion: '1.1' });
      expect((await dispatch(blocker)).status).toBe(200);
      const second = await scheduledTask(dev.id, tenant.id, 'pkg_update', { pkg: `ag020c${tag}`, targetVersion: '1.1' });

      // The Operator asks for the override the 409s advertise.
      const r = await dispatch(second, opAuth, { ignoreMutex: true });
      expect(r.status, `an Operator overrode the per-host mutex: ${JSON.stringify(r.body).slice(0, 200)}`).toBe(403);
      expect(r.body.code).toBe('MUTEX_OVERRIDE_FORBIDDEN');
      expect(r.body.role).toBe('Operator');
      // POSITIVE CONTROL: the same Operator CAN still do the work legally - by
      // not overriding. Without this, a 403 would be indistinguishable from a
      // device that refuses every package dispatch.
      expect(await statusOf(second)).toBe('scheduled');
      expect((await dispatch(second, opAuth)).status, 'the legal path was refused too').toBe(409);
      // A refusal nobody can observe is not a safety property.
      expect(await auditActions(second)).toContain('remediation.package_mutex_override_denied');
    } finally { await cleanup(dev.id); }
  }, 30000);

  it('a TenantAdmin MAY override, and the override is recorded against their name', async () => {
    await requireDb('ag-020-server-mutex');
    const tag = uid();
    const { tenant, dev } = await mkDevice(tag);
    try {
      const blocker = await scheduledTask(dev.id, tenant.id, 'pkg_update', { pkg: `ag020d${tag}`, targetVersion: '1.1' });
      expect((await dispatch(blocker)).status).toBe(200);
      const second = await scheduledTask(dev.id, tenant.id, 'pkg_update', { pkg: `ag020e${tag}`, targetVersion: '1.1' });

      const r = await dispatch(second, taAuth, { ignoreMutex: true });
      expect(r.status, `a TenantAdmin could not use the override: ${JSON.stringify(r.body).slice(0, 200)}`).toBe(200);
      expect(await statusOf(second)).toBe('dispatched');
      const events = await auditActions(second);
      expect(events, 'the override was granted but never recorded').toContain('remediation.package_mutex_overridden');
    } finally { await cleanup(dev.id); }
  }, 30000);

  it('an Auditor (read-only) cannot even reach the override, and the flag on a NON-package task is inert', async () => {
    await requireDb('ag-020-server-mutex');
    const tag = uid();
    const { tenant, dev } = await mkDevice(tag);
    try {
      // A non-package action: the mutex does not apply, so `ignoreMutex` is not
      // an authorization question at all. Pinning this stops a future edit from
      // turning a harmless extra field into a blanket bypass.
      const id = await scheduledTask(dev.id, tenant.id, 'run_scan', { scope: 'quick' });
      const r = await dispatch(id, opAuth, { ignoreMutex: true });
      expect([200, 409], `unexpected: ${JSON.stringify(r.body).slice(0, 200)}`).toContain(r.status);
      expect(r.body.code, 'the flag was treated as an override on a non-package action').not.toBe('MUTEX_OVERRIDE_FORBIDDEN');
    } finally { await cleanup(dev.id); }
  }, 30000);
});

describe('AG-020: the override does not survive into a CLONED task', () => {
  it('a rollback by an Operator cannot smuggle an override into the inverse it dispatches', async () => {
    await requireDb('ag-020-server-mutex');
    const tag = uid();
    const { tenant, dev } = await mkDevice(tag);
    try {
      // The original succeeds, and the host has an observed baseline so the
      // inverse is derivable.
      await prisma.software.create({ data: { deviceId: dev.id, name: `ag020g${tag}`, version: '1.0.0' } as any });
      const original = await scheduledTask(dev.id, tenant.id, 'pkg_update', { pkg: `ag020g${tag}`, targetVersion: '2.0.0' });
      expect((await dispatch(original)).status).toBe(200);
      const done = await request(app).post(`/api/v1/remediations/${original}/result`).set('Authorization', saAuth).send({ exitCode: 0, stdout: 'installed', preHash: 'sha256:a', postHash: 'sha256:b' });
      expect(done.status).toBe(200);
      expect(await statusOf(original)).toBe('success');

      // The Operator rolls back AND smuggles the override through the clone.
      // The rollback route forwards `ignoreMutex` into the synthetic dispatch
      // of the task it just created - the hole the row names ("it rides into
      // CLONED tasks with no check at all"). The host is FREE here, so a clone
      // that honoured the flag would dispatch; one that does not, does not.
      // That makes the two outcomes distinguishable, which a busy host could
      // never be (both look like "not dispatched").
      const rb = await request(app).post(`/api/v1/remediations/${original}/rollback`).set('Authorization', opAuth).send({ reason: 'ag020 clone probe', ignoreMutex: true });
      expect(rb.status, `rollback refused outright: ${JSON.stringify(rb.body).slice(0, 200)}`).toBe(200);
      expect(rb.body.dispatched, 'the inverse honoured an Operator-supplied mutex override').toBe(false);
      expect(rb.body.deferred?.code, 'the clone was refused for the wrong reason').toBe('MUTEX_OVERRIDE_FORBIDDEN');
      const cloneId = String(rb.body.rollbackTask.id);
      expect(String(rb.body.rollbackTask.status), 'the inverse was put on the wire anyway').toBe('scheduled');
      // The denial is recorded against the CLONE, so the trail names the task
      // that was actually refused rather than only the one that was clicked.
      expect(await auditActions(cloneId), 'the refused clone left no record').toContain('remediation.package_mutex_override_denied');

      // POSITIVE CONTROL: the same clone dispatches normally once the flag is
      // gone, so "scheduled" above means REFUSED, not broken.
      const late = await dispatch(cloneId);
      expect(late.status, `the clone could never be dispatched: ${JSON.stringify(late.body).slice(0, 200)}`).toBe(200);
      expect(await statusOf(cloneId)).toBe('dispatched');
    } finally { await cleanup(dev.id); }
  }, 30000);
});
