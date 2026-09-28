/**
 * WK-014 — a posture sweep that failed reported the same object as a posture
 * sweep that had nothing to do.
 *
 * WHAT THE PRE-FIX CODE DID (measured here, not taken from the ledger):
 *
 *   export async function sweepPostureRetention() {
 *     const out = { auditsDeleted: 0 };
 *     try { if (!(await isDbAvailable())) return out; } catch { return out; }
 *     try { /* …the whole walk… *\/ } catch {}      // <- throw becomes a clean 0
 *     return out;
 *   }
 *   export async function sweepPostureDaily() {
 *     try { const s = await sweepPostureStuck(now); … } catch {}
 *     try { const r = await sweepPostureRetention(now); … } catch {}
 *     return out;                                   // four zeros, four meanings
 *   }
 *
 * `sweepPostureRetention` also had TWO inner `catch {}` arms whose silence was
 * not neutral. Without the referenced-audit set, the per-row guard reads "not
 * referenced" as "safe to delete", so a failure there would delete verification
 * evidence. Without the per-device maxima, every row reads as "unknown max" and
 * the guard KEEPS it, so the pass would delete nothing while reporting a clean
 * zero. Same returned object, opposite consequences, nothing to tell them apart.
 *
 * THE SEAM. `prisma.postureAudit.findMany` is the object method the retention
 * walk calls, so `vi.spyOn` on it reaches production code — this is NOT a
 * `vi.mock` of a module, and it is not an `it.skip`.
 *
 * POSITIVE CONTROL, in the same test, before the injected failure: a healthy
 * pass over a real >90d audit row deletes it and reports `ok: true` with an
 * empty `failed`. Without it, `ok: false` after an injected throw would be
 * satisfiable by a sweeper that reports failure unconditionally.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { prisma } from '../lib/prisma.js';
import { requireDb } from '../../tests/require-db.js';
import { sweepPostureDaily, sweepPostureRetention, postureDailyRunning } from './posture-sweep.js';

const uid = () => Math.random().toString(36).slice(2, 8);
const DAY = 24 * 60 * 60 * 1000;

/** A >90d audit for a device that ALSO has a newer one, so retention may delete it. */
async function mkDeletableAudit(deviceId: string) {
  const old: any = await prisma.postureAudit.create({
    data: { deviceId, tool: 'lynis', toolVersion: '3.1.7', score: 40, grade: 'D' } as any,
  });
  await prisma.postureAudit.update({ where: { id: old.id }, data: { createdAt: new Date(Date.now() - 120 * DAY) } as any });
  await prisma.postureAudit.create({
    data: { deviceId, tool: 'lynis', toolVersion: '3.1.7', score: 70, grade: 'C' } as any,
  });
  return old.id as string;
}

describe('WK-014 a failed posture sweep is reported as a failure, not as zero', () => {
  let tenant: any;
  let dev: any;

  beforeEach(async () => {
    await requireDb('wk-014: retention failure must be visible');
    const tag = uid();
    tenant = await prisma.tenant.create({ data: { name: 'wk014-' + tag } as any });
    dev = await prisma.device.create({
      data: { id: 'dev_wk014_' + tag, tenantId: tenant.id, hostname: 'wk014-' + tag, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2 } as any,
    });
  });

  afterEach(async () => {
    vi.restoreAllMocks();
    await prisma.postureFinding.deleteMany({ where: { deviceId: dev.id } }).catch(() => {});
    await prisma.postureAudit.deleteMany({ where: { deviceId: dev.id } }).catch(() => {});
    await prisma.device.delete({ where: { id: dev.id } }).catch(() => {});
    await prisma.tenant.delete({ where: { id: tenant.id } }).catch(() => {});
  });

  it('retention: a healthy pass deletes and reports ok; an injected throw reports the STAGE, not a clean zero', async () => {
    const deletable = await mkDeletableAudit(dev.id);

    // ---- POSITIVE CONTROL. Establish the thing exists and that a working pass
    // reports success, so the failing case below is decidable.
    const healthy = await sweepPostureRetention();
    expect(healthy.auditsDeleted, 'the healthy control pass deleted nothing').toBeGreaterThanOrEqual(1);
    expect(healthy.ok, 'the healthy control pass reported itself as failed').toBe(true);
    expect(healthy.failed, 'the healthy control pass named a failed stage').toEqual([]);
    expect(await prisma.postureAudit.findUnique({ where: { id: deletable } })).toBeNull();

    // ---- THE CLAIM. Same pass, retention walk throws on its first query.
    const other = await mkDeletableAudit(dev.id);
    const spy = vi.spyOn(prisma.postureAudit, 'findMany').mockImplementation((() => {
      throw new Error('injected retention walk failure');
    }) as any);
    try {
      const broken = await sweepPostureRetention();
      expect(spy, 'the injection seam was never reached').toBeTruthy();
      expect(broken.auditsDeleted, 'a pass that threw still claims to have deleted rows').toBe(0);
      expect(broken.ok, 'a pass whose walk threw reported ok:true').toBe(false);
      expect(
        broken.failed,
        'a pass that threw did not NAME the stage that failed. This is the absence: the ' +
        'caller received the same zeros a fleet with nothing stale would produce, and ' +
        'could not tell a broken sweeper from a clean one.',
      ).toContain('retention.walk');
      expect(broken.error).toMatch(/injected retention walk failure/);
      // Nothing was deleted while the walk was unable to prove anything.
      expect(await prisma.postureAudit.findUnique({ where: { id: other } })).toBeTruthy();
    } finally {
      spy.mockRestore();
    }
  }, 60000);

  it('daily: a throw in a stage is named in `failed`, and the pass reports ok:false', async () => {
    const spy = vi.spyOn(prisma.postureAudit, 'findMany').mockImplementation((() => {
      throw new Error('injected daily retention failure');
    }) as any);
    try {
      const out = await sweepPostureDaily();
      expect(spy, 'the injection seam was never reached').toBeTruthy();
      expect(out.ok, 'the daily pass reported ok:true over a thrown stage').toBe(false);
      expect(out.failed.join(',')).toMatch(/retention\./);
      expect(out.declined).toBeNull();
    } finally {
      spy.mockRestore();
    }
  }, 60000);

  it('daily: an overlapping pass DECLINES, and the decline is reported rather than silently dropped', async () => {
    // Hold the first pass open inside the retention walk, then start a second
    // one. `findMany` on the audit table is reached only by the retention stage,
    // so the gate is observed at a real point in the pass rather than asserted.
    const box: { release: (() => void) | null } = { release: null };
    const held = new Promise<void>((resolve) => { box.release = resolve; });
    let reached = 0;
    const real = prisma.postureAudit.findMany.bind(prisma.postureAudit);
    const spy = vi.spyOn(prisma.postureAudit, 'findMany').mockImplementation((async (args: any) => {
      reached += 1;
      if (reached === 1) await held;   // the FIRST pass parks here, mid-pass
      return (real as any)(args);
    }) as any);

    try {
      const first = sweepPostureDaily();
      // Wait until the first pass is provably inside its body. Polling a COUNT
      // of a real event is the honest signal; a fixed sleep would be a guess
      // that a loaded machine can lose.
      for (let i = 0; i < 200 && reached === 0; i++) await new Promise((r) => setTimeout(r, 10));
      expect(reached, 'the first pass never reached the retention stage').toBeGreaterThan(0);
      expect(postureDailyRunning(), 'the first pass is not marked as in flight').toBe(true);

      const second = await sweepPostureDaily();
      expect(
        second.declined,
        'a second daily pass started while the first was in flight. There was no ' +
        'in-flight guard, so stuck-dispatch recovery and retention could run twice ' +
        'concurrently and race each other\'s writes.',
      ).toBe('already-running');
      expect(second.ok, 'the declined pass reported ok:true').toBe(false);
      expect(second.failed).toContain('daily.overlap');

      box.release?.();
      const firstOut = await first;
      expect(postureDailyRunning(), 'the latch was not released after the first pass finished').toBe(false);
      expect(firstOut.declined, 'the pass that actually ran reported itself as declined').toBeNull();
    } finally {
      box.release?.();
      spy.mockRestore();
    }
  }, 60000);
});
