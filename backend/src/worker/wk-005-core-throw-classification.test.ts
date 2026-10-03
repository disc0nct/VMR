/**
 * WK-005 — a throw inside the dispatch core is a SERVER fault, and the row that
 * records it must not look like a task waiting for a maintenance window.
 *
 * THE DEFECT, AS MEASURED. `coreDispatch` catches every throw and returns the
 * synthetic `{status: 500, code: 'WORKER_CORE_THREW'}`. That code matched no
 * `RETRY_CODES` entry and no status branch, so the loop fell through to a bare
 * `out.blocked++`:
 *
 *   - no marker on the row, so nothing recorded that anything had happened;
 *   - no attempt ceiling, so a DETERMINISTIC fault retried every 60s forever;
 *   - no backoff, so a genuine server fault was retried at full tick frequency;
 *   - no audit, so a poison task could consume the 20-row due batch every minute
 *     and stay invisible;
 *   - and `blocked` is the same counter a closed maintenance window increments,
 *     so an operator reading the digest could not tell the two apart.
 *
 * WHY THE SEAM SUBSTITUTES THE CORE AND NOT THE DECISION. `dispatchTaskCore` is
 * a static ESM import, so `vi.spyOn` on it is never consulted — a test that
 * spied on it would watch a real dispatch and report green. The seam replaces
 * the single EXTERNAL CALL, so the thing under test is still the real
 * `autoDispatchScheduled` loop: the real `due` query, the real CAS writes, the
 * real outcome counters, the real audits.
 *
 * THE POSITIVE CONTROL IS IN THE SAME PASS, NOT A SEPARATE TEST. The override
 * is scoped to ONE task id. The same `autoDispatchScheduled` call therefore
 * faults the poison task AND dispatches a healthy sibling in the same due batch
 * — which is the filed row's own regression strategy ("a later valid task still
 * drains"), and it is what makes "the poison task was not retried" a statement
 * about the fault path rather than about a sweep that processed nothing.
 */
import { describe, it, expect, afterEach } from 'vitest';
import jwt from 'jsonwebtoken';
import request from 'supertest';
import { prisma } from '../lib/prisma.js';
import { requireDb } from '../../tests/require-db.js';
import { app } from '../main.js';
import {
  autoDispatchScheduled,
  __setAutoDispatchCoreForTests,
  WORKER_FAULT_CODE,
  MAX_WORKER_FAULT_ATTEMPTS,
  WORKER_FAULT_BACKOFF_BASE_MS,
  workerFaultBackoffMs,
} from './auto-dispatch.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const sa = () => `Bearer ${jwt.sign({ sub: 'test-sa', email: 'sa@test.local', role: 'SuperAdmin', tenantId: 't_default', ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
const uid = () => Math.random().toString(36).slice(2, 8);
const GROUP = 'ft-wk005';

async function fixture(os = 'Linux') {
  let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
  const dev: any = await prisma.device.create({ data: { id: 'dev_wk005_' + uid(), tenantId: tenant.id, hostname: 'wk005-' + uid(), os, osVersion: os === 'Windows' ? '10.0.19045' : '22.04', arch: 'x64', criticality: 3, group: GROUP } as any });
  const diskJson = JSON.stringify({ freeMb: 5000, at: new Date().toISOString() });
  await prisma.agent.upsert({
    where: { deviceId: dev.id },
    update: { diskJson } as any,
    create: { deviceId: dev.id, version: 'test', status: 'online', lastHeartbeat: new Date(), diskJson } as any,
  });
  return dev;
}

async function makeScheduledTask(dev: any, pkg: string) {
  const c = await request(app).post('/api/v1/remediations').set('Authorization', sa()).send({ deviceId: dev.id, action: 'pkg_update', params: { pkg, targetVersion: '2.0' } });
  expect(c.status).toBe(201);
  const id = c.body.task.id;
  const a = await request(app).post(`/api/v1/remediations/${id}/approve`).set('Authorization', sa()).send({});
  expect(a.status).toBe(200);
  expect(String((await prisma.remediationTask.findUnique({ where: { id }, select: { status: true } }))?.status)).toBe('scheduled');
  return id;
}

const row = async (id: string) => (await prisma.remediationTask.findUnique({ where: { id } })) as any;
const statusOf = async (id: string) => (await prisma.remediationTask.findUnique({ where: { id }, select: { status: true } }))?.status;
const resultOf = async (id: string) => {
  const t = await row(id);
  return typeof t?.resultJson === 'string' ? JSON.parse(t.resultJson || '{}') : (t?.resultJson || {});
};
const auditCount = async (action: string, targetId: string) =>
  (await prisma.auditEvent.findMany({ where: { action, targetId } })).length;

async function cleanup(devId: string) {
  await prisma.remediationTask.deleteMany({ where: { deviceId: devId } }).catch(() => {});
  await prisma.agent.deleteMany({ where: { deviceId: devId } }).catch(() => {});
  await prisma.device.delete({ where: { id: devId } }).catch(() => {});
}

/** A core that throws for exactly one task and behaves normally otherwise. */
function scopedCore(poisonId: string, message: string) {
  return async (taskId: string) => {
    if (taskId === poisonId) return { status: 500, body: { error: message, code: WORKER_FAULT_CODE } };
    // Anything else goes through the REAL production core, gate stack and all.
    return realCore(taskId);
  };
}

/**
 * The REAL dispatch core, invoked directly. The healthy sibling in each test
 * above is dispatched by production code rather than by a stand-in, which is
 * what makes it a control: if the fault path had broken the loop, this call
 * would not happen and that row would stay `scheduled`.
 *
 * The synthetic req/res pair is the one `coreDispatch` builds, so this is the
 * same call the worker makes — deliberately not a re-implementation of it.
 */
async function realCore(taskId: string): Promise<{ status: number; body: any }> {
  const { dispatchTaskCore } = await import('../modules/remediation/routes.js');
  const req: any = { params: { id: taskId }, body: {}, headers: {}, user: undefined, get: () => undefined };
  const res: any = { statusCode: 200, body: null as any, status(n: number) { this.statusCode = n; return this; }, json(b: any) { this.body = b; return this; }, send(b: any) { this.body = b; return this; } };
  await dispatchTaskCore(req, res);
  return { status: res.statusCode, body: res.body };
}

describe('WK-005 — a core throw is a classified worker fault, not a silent blocked', () => {
  afterEach(() => { __setAutoDispatchCoreForTests(null); });

  it('marks the row, backs it off, audits once, and still drains a healthy sibling in the same batch', async () => {
    await requireDb('wk-005/fault-classified');
    const dev = await fixture();
    try {
      const poison = await makeScheduledTask(dev, 'wk005poison');
      const healthy = await makeScheduledTask(dev, 'wk005ok');
      const start = Date.now();
      __setAutoDispatchCoreForTests(scopedCore(poison, 'PrismaClientKnownRequestError: connection pool exhausted'));

      const out = await autoDispatchScheduled(start + 120000);

      // ── POSITIVE CONTROL, same pass, same batch. The override covers ONE id,
      // so a sweep that processed nothing — or one where the fault path had
      // swallowed the whole loop — cannot produce this.
      expect(out.dispatched).toBeGreaterThanOrEqual(1);
      expect(await statusOf(healthy)).toBe('dispatched');

      // ── THE FAULT IS COUNTED AS A FAULT. `workerFault` is a counter the
      // pre-fix code does not have at all, so this is the line that fails first
      // with the fix reverted.
      expect(out.workerFault).toBe(1);
      expect(out.workerFaultExhausted).toBe(0);

      // ── THE ROW CARRIES A DURABLE MARKER with a persisted attempt count.
      expect(await statusOf(poison)).toBe('scheduled');
      const marker = await resultOf(poison);
      expect(marker.autoDispatchFault).toBeTruthy();
      expect(marker.autoDispatchFault.code).toBe(WORKER_FAULT_CODE);
      expect(marker.autoDispatchFault.attempts).toBe(1);
      expect(marker.autoDispatchFault.exhausted).toBe(false);
      expect(String(marker.autoDispatchFault.lastError)).toContain('connection pool exhausted');
      // …and it is NOT recorded as a task waiting for a window. This is the
      // "indistinguishable from a maintenance-window wait" claim, asserted on
      // the row itself rather than on a batch-wide counter, so a leftover
      // `scheduled` fixture from another suite cannot make it vacuous.
      expect(marker.autoDispatchWait).toBeFalsy();
      expect(marker.autoDispatchBlocked).toBeFalsy();

      // ── THE BACKOFF IS REAL, not a comment: `updatedAt` is pushed to the
      // next-eligible instant, and the `due` query reads it, so an immediate
      // second tick does NOT pick the row up again.
      const t = await row(poison);
      expect(new Date(t.updatedAt).getTime()).toBeGreaterThanOrEqual(start + WORKER_FAULT_BACKOFF_BASE_MS - 5000);

      // ── THE OBSERVABLE. One audit on the first occurrence.
      expect(await auditCount('remediation.auto_dispatch_worker_fault', poison)).toBe(1);
      // …and no false terminal: nothing failed a task that did not fail.
      expect(await auditCount('remediation.needs_attention', poison)).toBe(0);

      // The backoff is enforced by the query, not by a marker: a second tick a
      // second later sees nothing.
      const immediate = await autoDispatchScheduled(start + 121000);
      expect(immediate.scanned).toBe(0);
      expect((await resultOf(poison)).autoDispatchFault.attempts).toBe(1);
    } finally {
      __setAutoDispatchCoreForTests(null);
      await cleanup(dev.id);
    }
  }, 40000);

  it('fails the task for an operator at the ceiling, and reports reaching it', async () => {
    await requireDb('wk-005/fault-ceiling');
    const dev = await fixture();
    try {
      const poison = await makeScheduledTask(dev, 'wk005ceil');
      // Seed the persisted attempt count the way a prior server fault would
      // have left it, so the ceiling is reached on the FIRST tick of this pass.
      // The count is in the row, so this is a real prior state, not a mock.
      const seeded = { autoDispatchFault: { code: WORKER_FAULT_CODE, attempts: MAX_WORKER_FAULT_ATTEMPTS - 1, firstAt: new Date(Date.now() - 3600_000).toISOString(), lastAt: new Date(Date.now() - 3600_000).toISOString(), lastError: 'prior fault', exhausted: false } };
      await prisma.remediationTask.update({ where: { id: poison }, data: { resultJson: JSON.stringify(seeded) } as any });
      const healthy = await makeScheduledTask(dev, 'wk005ceilok');
      __setAutoDispatchCoreForTests(scopedCore(poison, 'the same fault again'));

      const out = await autoDispatchScheduled(Date.now() + 120000);

      // POSITIVE CONTROL: the healthy sibling in the same batch still drained.
      expect(await statusOf(healthy)).toBe('dispatched');

      // THE BOUND IS REACHED, AND REACHING IT IS REPORTED.
      expect(out.workerFaultExhausted).toBe(1);
      expect(out.failedTerminal).toBeGreaterThanOrEqual(1);
      expect(await statusOf(poison)).toBe('failed');
      const marker = await resultOf(poison);
      expect(marker.autoDispatchFault.attempts).toBe(MAX_WORKER_FAULT_ATTEMPTS);
      expect(marker.autoDispatchFault.exhausted).toBe(true);
      expect(marker.errorCode).toBe(WORKER_FAULT_CODE);
      expect(marker.reason).toBe('auto_dispatch_worker_fault_exhausted');

      // An operator is told, in the hash-chained audit trail, with the ceiling.
      const rows = await prisma.auditEvent.findMany({ where: { action: 'remediation.needs_attention', targetId: poison } });
      expect(rows.length).toBe(1);
      const after = typeof rows[0].afterJson === 'string' ? JSON.parse(rows[0].afterJson) : rows[0].afterJson;
      expect(after.reason).toBe(WORKER_FAULT_CODE);
      expect(after.attempts).toBe(MAX_WORKER_FAULT_ATTEMPTS);
      expect(after.ceiling).toBe(MAX_WORKER_FAULT_ATTEMPTS);

      // And the terminal row is not picked up again: the ceiling is not a
      // slower loop, it is a stop.
      const after2 = await autoDispatchScheduled(Date.now() + 121000);
      expect(after2.workerFault).toBe(0);
      expect(await statusOf(poison)).toBe('failed');
    } finally {
      __setAutoDispatchCoreForTests(null);
      await cleanup(dev.id);
    }
  }, 40000);

  it('the backoff ladder is exponential and capped', () => {
    // A bound that grows without limit is a denial of service wearing a
    // backoff; the cap is part of the contract, not an implementation detail.
    expect(workerFaultBackoffMs(1)).toBe(WORKER_FAULT_BACKOFF_BASE_MS);
    expect(workerFaultBackoffMs(2)).toBe(WORKER_FAULT_BACKOFF_BASE_MS * 2);
    expect(workerFaultBackoffMs(3)).toBe(WORKER_FAULT_BACKOFF_BASE_MS * 4);
    expect(workerFaultBackoffMs(50)).toBe(15 * 60 * 1000);
  });
});
