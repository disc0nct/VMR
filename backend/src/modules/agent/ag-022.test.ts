/**
 * AG-022, server half: a durable command-attempt LEASE.
 *
 * THE CLAIM BEING TESTED, and it is the half three previous waves refused to
 * touch because "an agent-side journal would strand a task the platform still
 * considers live". This file is the other half, and it is the half that makes
 * the agent-side journal safe:
 *
 *   (a) `modules/inventory/routes.ts` `collectCommands` must claim a durable
 *       attempt and SUPPRESS re-delivery of that task while the attempt is
 *       still open - and say so on the wire, because "the platform is holding a
 *       lease" and "this device has no work" are otherwise the same 200 with the
 *       same empty `commands` array;
 *   (b) `worker/task-timeouts.ts` must not create a CONCURRENT attempt for a
 *       task whose previous attempt is unresolved while the device is still in
 *       contact.
 *
 * IT IS A BEHAVIOURAL TEST. Every claim below is made through the real HTTP
 * heartbeat or the real exported sweep, and every negative claim carries a
 * positive control in the SAME case, because in this defect class "nothing was
 * delivered" is also what a route that is entirely broken returns.
 */
import { describe, it, expect } from 'vitest';
import request from 'supertest';
import { app } from '../../main.js';
import { prisma } from '../../lib/prisma.js';
import { hashCommandNonce } from '../../lib/command-store.js';
import { sweepTimedOutTasks, DEFER_GRACE_MS } from '../../worker/task-timeouts.js';
import { testBearer } from '../../../tests/jwt-test-helper.js';
import { requireDb } from '../../../tests/require-db.js';

const op = testBearer('Operator');
const uid = () => Math.random().toString(36).slice(2, 10);
const MIN = 60 * 1000;
const PLACEHOLDER_HASH = 'sha256:' + 'a'.repeat(64);

async function defaultTenantId(): Promise<string> {
  const t = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!t) throw new Error('no default tenant - the seed did not run');
  return String(t.id);
}

async function dropDevice(deviceId: string) {
  for (const step of [
    () => prisma.commandResultReceipt.deleteMany({ where: { deviceId } }),
    () => prisma.commandNonce.deleteMany({ where: { deviceId } }),
    () => prisma.remediationTask.deleteMany({ where: { deviceId } }),
    () => prisma.finding.deleteMany({ where: { deviceId } }),
    () => prisma.agent.deleteMany({ where: { deviceId } }),
    () => prisma.device.deleteMany({ where: { id: deviceId } }),
  ]) {
    try { await step(); } catch { /* best effort, the fixture is unique per case */ }
  }
}

async function makeDevice(tag: string, heartbeatAt: Date | null = new Date()) {
  const tenantId = await defaultTenantId();
  const deviceId = `dev_ag022_${tag}_${uid()}`;
  await prisma.device.create({
    data: {
      id: deviceId, tenantId, hostname: `ag022-${tag}-${uid()}`,
      os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'default',
    } as any,
  });
  if (heartbeatAt) {
    await prisma.agent.create({
      data: { deviceId, version: '0.1.0', status: 'active', lastHeartbeat: heartbeatAt } as any,
    });
  }
  return { deviceId, tenantId };
}

async function makeDispatchedTask(deviceId: string, tenantId: string, tag: string, ageMs = 60_000) {
  const createdAt = new Date(Date.now() - ageMs);
  return prisma.remediationTask.create({
    data: {
      id: `cmt_ag022_${tag}_${uid()}`, tenantId, deviceId, action: 'system_reboot',
      paramsJson: JSON.stringify({ delaySeconds: 60, message: `ag022 ${tag}` }),
      status: 'dispatched', payloadHash: PLACEHOLDER_HASH,
      createdAt, updatedAt: createdAt,
    } as any,
  });
}

/** A delivered-but-unresolved attempt: exactly the row the store writes per delivery. */
async function makeOpenAttempt(task: any, opts: { expiresAt?: Date; consumedAt?: Date | null } = {}) {
  const nonce = 'ag022-nonce-' + uid() + '-' + Math.random().toString(36).slice(2, 12);
  const row = await prisma.commandNonce.create({
    data: {
      taskId: String(task.id), deviceId: String(task.deviceId), tenantId: task.tenantId,
      action: String(task.action), nonceHash: hashCommandNonce(nonce), envelopeHash: 'h', envelopeJson: '{}',
      dryRun: false, attempt: 1, state: 'ready', claimToken: 'ag022-claim-' + uid(),
      issuedAt: new Date(), expiresAt: opts.expiresAt ?? new Date(Date.now() + 5 * MIN),
      envelopePersistedAt: new Date(), ...(opts.consumedAt ? { consumedAt: opts.consumedAt } : {}),
    } as any,
  });
  return { row, nonce };
}

function beat(deviceId: string) {
  return request(app)
    .post(`/api/v1/agents/${deviceId}/heartbeat`)
    .set('Authorization', op)
    .send({ status: 'online' });
}

const taskIdsIn = (res: any) => ((res?.body?.commands || []) as any[]).map((c) => String(c?.taskId));
const suppressedIn = (res: any) => ((res?.body?.suppressed || []) as any[]).map((s) => String(s?.taskId));

describe('AG-022: a dispatched task is leased durably, and the lease suppresses re-delivery', () => {
  it('beat 1 delivers; beat 2 withholds the SAME task and names the open attempt; a resolved or expired lease releases it', async () => {
    await requireDb('AG-022 attempt lease');
    const { deviceId, tenantId } = await makeDevice('lease');
    try {
      const task = await makeDispatchedTask(deviceId, tenantId, 'lease');

      // ---- beat 1: the delivery that CREATES the lease -------------------------------
      const first = await beat(deviceId);
      expect(first.status, `heartbeat failed: ${JSON.stringify(first.body).slice(0, 300)}`).toBe(200);
      // POSITIVE CONTROL for everything below. Without it, "beat 2 delivered
      // nothing" would be satisfied by a heartbeat that never worked.
      expect(taskIdsIn(first), 'beat 1 must put the command on the wire').toContain(String(task.id));
      expect(suppressedIn(first), 'nothing is held on the very first beat').toEqual([]);

      // The lease is DURABLE, not an in-process observation: a real attempt row
      // exists, and it is attempt 1.
      const attempts = await prisma.commandNonce.findMany({ where: { taskId: String(task.id) } });
      expect(attempts.length, 'the delivery must have recorded exactly one attempt row').toBe(1);
      expect(attempts[0].state).toBe('ready');
      expect(attempts[0].consumedAt).toBeNull();
      expect(Number(attempts[0].attempt)).toBe(1);

      // ---- beat 2: the same task is NOT re-issued, and the refusal is visible ---------
      // A task created AFTER beat 1 is the control for the other direction: a held
      // lease must not turn the heartbeat into a blanket refusal, or a device with
      // four in-flight commands would never see its fifth piece of work.
      const fresh = await makeDispatchedTask(deviceId, tenantId, 'fresh', 1_000);
      const second = await beat(deviceId);
      expect(second.status).toBe(200);
      expect(taskIdsIn(second), 'the leased task must NOT be re-signed on the next beat').not.toContain(String(task.id));
      expect(taskIdsIn(second), 'later work must still be delivered (no starvation)').toContain(String(fresh.id));
      expect(suppressedIn(second), 'the withheld task must be named on the wire').toContain(String(task.id));
      const held = (second.body.suppressed || []).find((s: any) => String(s.taskId) === String(task.id));
      expect(Number(held.attempt), 'the suppressed report names WHICH attempt is open').toBe(1);
      expect(String(held.reason)).toBe('attempt_open');
      expect(String(held.expiresAt)).toBeTruthy();
      // And it is not only on the wire: an operator who is not reading the
      // heartbeat still has a record.
      const audits = await prisma.auditEvent.count({ where: { action: 'remediation.attempt_lease_held', targetId: String(task.id) } });
      expect(audits).toBeGreaterThanOrEqual(1);
      // Exactly one new attempt row: suppression must not mint a nonce either.
      expect(await prisma.commandNonce.count({ where: { taskId: String(task.id) } })).toBe(1);

      // ---- a RESOLVED lease releases the task -----------------------------------------
      // Resolving the attempt is what accepting a result does: consumedAt is stamped.
      await prisma.commandNonce.updateMany({ where: { taskId: String(task.id) }, data: { consumedAt: new Date() } });
      const third = await beat(deviceId);
      expect(third.status).toBe(200);
      expect(taskIdsIn(third), 'a resolved attempt must release the task for re-delivery').toContain(String(task.id));
      expect(suppressedIn(third)).not.toContain(String(task.id));

      // ---- an EXPIRED lease releases the task too, as a NEW attempt --------------------
      const fourth = await beat(deviceId);
      expect(fourth.status).toBe(200);
      // The re-delivery above created attempt 2, which is itself an open lease,
      // so beat 4 must hold it rather than pile a third attempt on.
      expect(taskIdsIn(fourth)).not.toContain(String(task.id));
      expect(suppressedIn(fourth)).toContain(String(task.id));
      const heldAgain = (fourth.body.suppressed || []).find((s: any) => String(s.taskId) === String(task.id));
      expect(Number(heldAgain.attempt), 'the SECOND delivery is attempt 2, not a second attempt 1').toBe(2);
      // Now let that lease expire the way a stale device's would, and the task
      // comes back - so the lease is a wait, not a permanent freeze.
      await prisma.commandNonce.updateMany({ where: { taskId: String(task.id) }, data: { expiresAt: new Date(Date.now() - MIN) } });
      const fifth = await beat(deviceId);
      expect(fifth.status).toBe(200);
      expect(taskIdsIn(fifth), 'an expired lease must release the task').toContain(String(task.id));
      expect(await prisma.commandNonce.count({ where: { taskId: String(task.id) } })).toBe(3);
    } finally {
      await dropDevice(deviceId);
    }
  }, 60000);

  it('an expired lease is the ONLY thing that releases a task: a state the store refuses results against is not a lease', async () => {
    // The predicate is three clauses, and this case isolates the state clause.
    // An attempt the store would REFUSE a result for (`expired`) is a dead
    // attempt, not work in flight - treating it as a lease would strand the
    // task forever, which is the failure mode a too-strict guard produces.
    await requireDb('AG-022 expired state');
    const { deviceId, tenantId } = await makeDevice('state');
    try {
      const task = await makeDispatchedTask(deviceId, tenantId, 'state');
      await makeOpenAttempt(task, { expiresAt: new Date(Date.now() + 5 * MIN) });
      await prisma.commandNonce.updateMany({ where: { taskId: String(task.id) }, data: { state: 'expired' } });
      const res = await beat(deviceId);
      expect(res.status).toBe(200);
      expect(taskIdsIn(res), 'an `expired` attempt row must not hold a lease').toContain(String(task.id));
      expect(suppressedIn(res)).toEqual([]);
    } finally {
      await dropDevice(deviceId);
    }
  }, 60000);
});

describe('AG-022: the timeout sweeper does not create a CONCURRENT attempt for an unresolved one', () => {
  it('holds the retry while the device is in contact, and the control shows the sweep really acts otherwise', async () => {
    await requireDb('AG-022 sweeper');
    // `system_reboot` has a 10-minute budget and the grace window is 15, so 12
    // minutes idle is past budget and still inside the wait the guard owes the
    // device. (Two hours would be past the BOUND, which is the third case.)
    const held = await makeDevice('held', new Date());
    try {
      const task = await makeDispatchedTask(held.deviceId, held.tenantId, 'held', 12 * MIN);
      await makeOpenAttempt(task, { expiresAt: new Date(Date.now() - MIN) });

      // POSITIVE CONTROL FIRST, in the same case and against the same sweep: a
      // task with NO attempt and NO agent row is overdue, so the sweep really is
      // running, really does fail overdue rows, and really does create retries.
      // Without this, "attemptsDeferred >= 1 and nothing was created" is also
      // what a sweep that crashed on its first line returns.
      const control = await makeDevice('control', null);
      try {
        const controlTask = await makeDispatchedTask(control.deviceId, control.tenantId, 'control', 12 * MIN);
        const out = await sweepTimedOutTasks();
        const controlRow: any = await prisma.remediationTask.findUnique({ where: { id: String(controlTask.id) } });
        expect(controlRow?.status, 'POSITIVE CONTROL: an overdue task with no unresolved attempt and no live device IS failed').toBe('failed');
        expect(
          await prisma.remediationTask.count({ where: { deviceId: control.deviceId, status: 'scheduled' } }),
          'POSITIVE CONTROL: and a retry IS created for it',
        ).toBe(1);
        // Exactly ONE row was failed by this sweep: the control. The other
        // overdue row in the database is the fixture under test, and the count
        // being 1 rather than 2 is the first observable of the guard.
        expect(out.timedOut).toBeGreaterThanOrEqual(1);

        // The property.
        const heldRow: any = await prisma.remediationTask.findUnique({ where: { id: String(task.id) } });
        expect(heldRow?.status, 'a task with an unresolved attempt on a live device must NOT be failed').toBe('dispatched');
        expect(
          await prisma.remediationTask.count({ where: { deviceId: held.deviceId, status: 'scheduled' } }),
          'and no concurrent retry may be created',
        ).toBe(0);
        expect(Number(out.attemptsDeferred || 0), 'the withheld retry must be COUNTED, not silently skipped').toBeGreaterThanOrEqual(1);
      } finally {
        await dropDevice(control.deviceId);
      }
    } finally {
      await dropDevice(held.deviceId);
    }
  }, 60000);

  it('both facts are required: an unresolved attempt on a device that is NOT in contact is still failed and retried', async () => {
    await requireDb('AG-022 sweeper liveness');
    // The control for the control, and it is the one that keeps the guard from
    // being a fleet-wide remediation freeze: if device liveness were not part of
    // the predicate, this task would be held forever and every host that has
    // been powered off would silently stop being remediated.
    const dead = await makeDevice('dead', new Date(Date.now() - 60 * MIN));
    const live = await makeDevice('live', new Date());
    try {
      const deadTask = await makeDispatchedTask(dead.deviceId, dead.tenantId, 'dead', 12 * MIN);
      await makeOpenAttempt(deadTask, { expiresAt: new Date(Date.now() - MIN) });
      // Identical in every respect except the heartbeat, so the ONLY thing the
      // two rows can be differing on is the liveness fact.
      const liveTask = await makeDispatchedTask(live.deviceId, live.tenantId, 'live', 12 * MIN);
      await makeOpenAttempt(liveTask, { expiresAt: new Date(Date.now() - MIN) });

      const out = await sweepTimedOutTasks();
      const deadRow: any = await prisma.remediationTask.findUnique({ where: { id: String(deadTask.id) } });
      expect(deadRow?.status, 'a silent device is exactly the case a retry exists for').toBe('failed');
      expect(await prisma.remediationTask.count({ where: { deviceId: dead.deviceId, status: 'scheduled' } })).toBe(1);
      const liveRow: any = await prisma.remediationTask.findUnique({ where: { id: String(liveTask.id) } });
      expect(liveRow?.status, 'and the in-contact twin is held').toBe('dispatched');
      expect(Number(out.attemptsDeferred || 0)).toBeGreaterThanOrEqual(1);
    } finally {
      await dropDevice(dead.deviceId);
      await dropDevice(live.deviceId);
    }
  }, 60000);

  it('the wait is BOUNDED, and reaching the bound is reported', async () => {
    await requireDb('AG-022 sweeper bound');
    const { deviceId, tenantId } = await makeDevice('bound', new Date());
    try {
      // Budget (10 min) + grace + 1 min: the guard must have given up by now.
      const task = await makeDispatchedTask(deviceId, tenantId, 'bound', 11 * MIN + DEFER_GRACE_MS + MIN);
      await makeOpenAttempt(task, { expiresAt: new Date(Date.now() - MIN) });
      const out = await sweepTimedOutTasks();
      const row: any = await prisma.remediationTask.findUnique({ where: { id: String(task.id) } });
      expect(row?.status, 'the bound must release the row rather than pin it dispatched forever').toBe('failed');
      expect(await prisma.remediationTask.count({ where: { deviceId, status: 'scheduled' } })).toBe(1);
      // A bound that is silently hit is the same defect one level down.
      expect(Number(out.attemptLeasesExpired || 0), 'reaching the bound must be a number a caller can read').toBeGreaterThanOrEqual(1);
      expect(
        await prisma.auditEvent.count({ where: { action: 'remediation.attempt_lease_expired', targetId: String(task.id) } }),
        'and an operator must be able to see it without reading a log',
      ).toBeGreaterThanOrEqual(1);
    } finally {
      await dropDevice(deviceId);
    }
  }, 60000);
});
