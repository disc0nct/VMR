import { describe, it, expect, afterEach } from 'vitest';
import { prisma } from '../lib/prisma.js';
import { sweepTimedOutTasks, taskTimeoutsShuttingDown, __setTaskTimeoutsShutdownForTests } from './task-timeouts.js';
import { MAX_AUTO_RETRIES } from '../modules/remediation/timeouts.js';
import { requireDb } from '../../tests/require-db.js';
import { withTaskResultLock } from '../lib/task-result-lock.js';

// fix15 behavioral pin: the retry/park decision counts terminal tasks in a
// 24h window ONLY (updatedAt >= since). Ancient history must neither park
// retries prematurely nor grant extra retries.
const uid = () => Math.random().toString(36).slice(2, 8);
const H = 60 * 60 * 1000;

async function setup() {
  let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
  const tag = uid();
  const dev: any = await prisma.device.create({ data: { id: 'dev_tto_' + tag, tenantId: tenant.id, hostname: 'tto-' + tag, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'default' } as any });
  const vuln: any = await prisma.vulnerability.create({ data: { cveId: `CVE-2099-TTO-${tag}`, cvss: 7.5, kev: false, description: 'timeout window probe' } as any });
  const finding: any = await prisma.finding.create({
    data: { tenantId: tenant.id, deviceId: dev.id, vulnerabilityId: vuln.id, status: 'open', riskScore: 50, slaDue: new Date(Date.now() + H), evidenceJson: JSON.stringify({ probe: true }) } as any,
  });
  return { dev, finding, vuln, tag };
}

async function mkTask(dev: any, finding: any, status: string, updatedAgoMs: number, params: any = { pkg: 'openssl' }) {
  const t: any = await prisma.remediationTask.create({
    data: { tenantId: dev.tenantId, deviceId: dev.id, findingId: finding.id, action: 'pkg_update', paramsJson: JSON.stringify(params), payloadHash: 'ph-' + uid(), signature: 'sig-' + uid(), status } as any,
  });
  await prisma.remediationTask.update({ where: { id: t.id }, data: { updatedAt: new Date(Date.now() - updatedAgoMs) } as any });
  return t;
}

async function cleanup(dev: any, finding: any, vuln: any) {
  await prisma.commandResultReceipt.deleteMany({ where: { deviceId: dev.id } }).catch(() => {});
  await prisma.remediationTask.deleteMany({ where: { deviceId: dev.id } }).catch(() => {});
  await prisma.finding.deleteMany({ where: { id: finding.id } }).catch(() => {});
  await prisma.device.deleteMany({ where: { id: dev.id } }).catch(() => {});
  await prisma.vulnerability.deleteMany({ where: { id: vuln.id } }).catch(() => {});
}

describe('task-timeouts 24h retry window (fix15)', () => {
  it('ancient terminal history does NOT park retries (windowed count)', async () => {
    // requireDb() THROWS rather than returning a boolean, so there is no value
    // here a caller could skip on, and it is the first statement of the callback
    // so it is on the unconditional path.
    await requireDb('task-timeouts/ancient-window');
    expect(MAX_AUTO_RETRIES).toBeGreaterThanOrEqual(2);
    const { dev, finding, vuln } = await setup();
    try {
      // 3 ANCIENT failures (48h) — outside the window. Pre-fix code counted
      // them and parked (3 >= MAX); windowed code must retry.
      for (let i = 0; i < 3; i++) await mkTask(dev, finding, 'failed', 48 * H);
      const active = await mkTask(dev, finding, 'dispatched', 2 * H);
      const out = await sweepTimedOutTasks();
      expect(out.timedOut).toBeGreaterThanOrEqual(1);
      const failed = await prisma.remediationTask.findUnique({ where: { id: active.id } });
      expect(failed?.status).toBe('failed');
      const retry = await prisma.remediationTask.findMany({ where: { deviceId: dev.id, status: 'scheduled' } });
      expect(retry.length).toBeGreaterThanOrEqual(1);
      expect(out.retried).toBeGreaterThanOrEqual(1);
    } finally {
      await cleanup(dev, finding, vuln);
    }
  }, 30000);

  it('recent terminal history DOES park at the cap (no extra retries)', async () => {
    await requireDb('task-timeouts/recent-park');
    const { dev, finding, vuln } = await setup();
    try {
      // MAX_AUTO_RETRIES recent failures + the soon-to-fail active one =
      // retriesAlready (incl. just-failed) >= cap → parked, no retry row.
      for (let i = 0; i < MAX_AUTO_RETRIES; i++) await mkTask(dev, finding, 'failed', H);
      const before = await prisma.remediationTask.count({ where: { deviceId: dev.id, status: 'scheduled' } });
      const active = await mkTask(dev, finding, 'dispatched', 2 * H);
      await sweepTimedOutTasks();
      const after = await prisma.remediationTask.count({ where: { deviceId: dev.id, status: 'scheduled' } });
      expect(after).toBe(before);
      const failed = await prisma.remediationTask.findUnique({ where: { id: active.id } });
      expect(failed?.status).toBe('failed');
    } finally {
      await cleanup(dev, finding, vuln);
    }
  }, 30000);

  it('does not time out a task whose durable result receipt is waiting to be replayed', async () => {
    await requireDb('task-timeouts/receipt-replay-veto');
    const { dev, finding, vuln } = await setup();
    try {
      // Positive control: this sweeper really does fail an overdue task with
      // no receipt. Without it, the zero count below could mean no work ran.
      const control = await mkTask(dev, finding, 'dispatched', 2 * H);
      const controlOut = await sweepTimedOutTasks();
      expect(controlOut.timedOut).toBeGreaterThanOrEqual(1);
      expect((await prisma.remediationTask.findUnique({ where: { id: control.id } }))?.status).toBe('failed');
      await prisma.remediationTask.deleteMany({ where: { deviceId: dev.id } });

      const awaitingReplay = await mkTask(dev, finding, 'dispatched', 2 * H);
      await prisma.commandResultReceipt.create({
        data: {
          nonceHash: 'timeout-receipt-' + uid(), taskId: awaitingReplay.id, deviceId: dev.id,
          tenantId: dev.tenantId, action: 'pkg_update', resultKind: 'execution', simulated: false,
          exitCode: 0, attestation: 'device', signature: 'ed25519:test', completedAt: new Date(),
        } as any,
      });

      const out = await sweepTimedOutTasks();
      expect(out.timedOut).toBe(0);
      expect((await prisma.remediationTask.findUnique({ where: { id: awaitingReplay.id } }))?.status).toBe('dispatched');
      expect(await prisma.remediationTask.count({ where: { deviceId: dev.id, status: 'scheduled' } })).toBe(0);
      expect(await prisma.commandResultReceipt.count({ where: { taskId: awaitingReplay.id } })).toBe(1);
    } finally {
      await cleanup(dev, finding, vuln);
    }
  }, 30000);
});

/**
 * P2 Task 24: a sweep that starts after shutdown has begun must do NOTHING and
 * report nothing.
 *
 * The property is that `timedOut`/`retried`/`parked` are counts of COMMITTED
 * work. A sweep that fails, retries or parks a task after the client is gone
 * writes none of it while still incrementing the counter — and a timed-out task
 * is a FAILED task with a retry row, i.e. a claim about work that did not happen.
 *
 * THE VACUITY TRAP, AND HOW IT IS CLOSED. "The sweep returned zeros" is also
 * what a sweep that found nothing returns. So the same test first proves the
 * sweep DOES time out an overdue task (a real control with real durable state
 * behind it), and only then sets the latch and requires the second sweep to
 * leave a freshly-created overdue task completely untouched. If the latch were
 * absent, the second sweep would time that task out and every assertion below
 * would fail.
 */
describe('task-timeouts refuses to act once shutdown has begun', () => {
  afterEach(() => { __setTaskTimeoutsShutdownForTests(false); });

  it('returns the zero triple and mutates nothing for a task that is overdue', async () => {
    await requireDb('task-timeouts/shutdown-latch');
    const { dev, finding, vuln } = await setup();
    try {
      // POSITIVE CONTROL. The fixture is genuinely overdue, and the sweep
      // genuinely times it out. Without this, the "returned zeros" assertion
      // below is satisfied by a sweep that never looked at anything.
      const control = await mkTask(dev, finding, 'dispatched', 2 * H);
      const healthy = await sweepTimedOutTasks();
      expect(healthy.timedOut).toBeGreaterThanOrEqual(1);
      const controlled = await prisma.remediationTask.findUnique({ where: { id: control.id } });
      expect(controlled?.status).toBe('failed');
      await prisma.remediationTask.deleteMany({ where: { deviceId: dev.id } });

      // The property.
      __setTaskTimeoutsShutdownForTests(true);
      expect(taskTimeoutsShuttingDown()).toBe(true);
      const stranded = await mkTask(dev, finding, 'dispatched', 2 * H);
      const scheduledBefore = await prisma.remediationTask.count({ where: { deviceId: dev.id, status: 'scheduled' } });

      const out = await sweepTimedOutTasks();

      // The report says nothing happened...
      // `demotionSkipped` is included because it is part of the outcome shape
      // (WK-007): asserting a three-key triple against a four-key object would
      // pass for the wrong reason on a shape change, so the whole shape is
      // pinned instead.
      expect(out).toEqual({ timedOut: 0, retried: 0, parked: 0, demotionSkipped: 0 });
      // ...and the database agrees, which is the half a count cannot prove.
      const stillThere = await prisma.remediationTask.findUnique({ where: { id: stranded.id } });
      expect(stillThere?.status).toBe('dispatched');
      const scheduledAfter = await prisma.remediationTask.count({ where: { deviceId: dev.id, status: 'scheduled' } });
      expect(scheduledAfter).toBe(scheduledBefore);
    } finally {
      __setTaskTimeoutsShutdownForTests(false);
      await cleanup(dev, finding, vuln);
    }
  }, 30000);

  it('waits for an in-flight receipt writer before claiming the task', async () => {
    await requireDb('task-timeouts/receipt-writer-race');
    const { dev, finding, vuln } = await setup();
    try {
      const active = await mkTask(dev, finding, 'dispatched', 2 * H);
      let release!: () => void;
      let started!: () => void;
      const gate = new Promise<void>((resolve) => { release = resolve; });
      const entered = new Promise<void>((resolve) => { started = resolve; });
      const receiptWriter = withTaskResultLock(active.id, async () => {
        started();
        await gate;
        await prisma.commandResultReceipt.create({
          data: {
            nonceHash: 'timeout-race-' + uid(), taskId: active.id, deviceId: dev.id,
            tenantId: dev.tenantId, action: 'pkg_update', resultKind: 'execution', simulated: false,
            exitCode: 0, attestation: 'device', signature: 'ed25519:test', completedAt: new Date(),
          } as any,
        });
      });
      await entered;
      const sweep = sweepTimedOutTasks();
      await new Promise<void>((resolve) => setImmediate(resolve));
      expect((await prisma.remediationTask.findUnique({ where: { id: active.id } }))?.status).toBe('dispatched');
      release();
      await Promise.all([receiptWriter, sweep]);
      expect((await prisma.remediationTask.findUnique({ where: { id: active.id } }))?.status).toBe('dispatched');
      expect(await prisma.commandResultReceipt.count({ where: { taskId: active.id } })).toBe(1);
      expect(await prisma.remediationTask.count({ where: { deviceId: dev.id, status: 'scheduled' } })).toBe(0);
    } finally {
      await cleanup(dev, finding, vuln);
    }
  }, 30000);

  it('stops mid-sweep: rows after the latch are never touched, and no count is reported for them', async () => {
    // The per-ROW half. A sweep that snapshotted 200 rows before shutdown began
    // must stop at the row boundary, not finish the batch against a client that
    // has already been disconnected. The pre-fix code had no check inside the
    // loop at all, so it would fail and retry every remaining row.
    await requireDb('task-timeouts/shutdown-mid-sweep');
    const { dev, finding, vuln } = await setup();
    try {
      const a = await mkTask(dev, finding, 'dispatched', 2 * H);
      const b = await mkTask(dev, finding, 'dispatched', 2 * H);
      expect(a.id).not.toBe(b.id);

      // The claim hook is the seam the existing race test already uses; it runs
      // per row after the snapshot and before the claim, so setting the latch
      // from inside it puts shutdown exactly between two rows.
      const { __setTaskTimeoutClaimHookForTests } = await import('./task-timeouts.js');
      __setTaskTimeoutClaimHookForTests((taskId) => {
        if (taskId === a.id) __setTaskTimeoutsShutdownForTests(true);
      });
      let out: any;
      try {
        out = await sweepTimedOutTasks();
      } finally {
        __setTaskTimeoutClaimHookForTests(null);
        __setTaskTimeoutsShutdownForTests(false);
      }

      // At most one row was handled, and the count never exceeds what was
      // actually committed. The sweep order is updatedAt-asc and both rows share
      // an age, so the assertion is on the UPPER BOUND, not on which row won.
      expect(out.timedOut).toBeLessThanOrEqual(1);
      const statuses = (await prisma.remediationTask.findMany({ where: { id: { in: [a.id, b.id] } }, select: { id: true, status: true } }));
      const failedCount = statuses.filter((s: any) => s.status === 'failed').length;
      // THE invariant: nothing is reported that was not committed.
      expect(out.timedOut).toBe(failedCount);
      // And the sweep really did stop rather than processing both.
      expect(statuses.length).toBe(2);
      expect(failedCount).toBeLessThan(2);
    } finally {
      __setTaskTimeoutsShutdownForTests(false);
      await cleanup(dev, finding, vuln);
    }
  }, 30000);
});
