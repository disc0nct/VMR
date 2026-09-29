/**
 * BE-059 wave-10 sweep: the four things the BE-059 author DELIBERATELY LEFT OPEN
 * and recorded in prose, plus one of them that was not actually fixed at all.
 *
 * WHAT IS HERE, and why each case is shaped the way it is.
 *
 *  1. THE DRAIN. `abandoned-runs-sweep.ts` registered `stop` but not `drain`, so
 *     `shutdownWorkers()` never waited for an in-flight pass and `main.ts`'s
 *     step-4 `prisma.$disconnect()` could cut a committed reclaim in half. The
 *     author's note that this is "the same as scan-watchdog / task-timeouts" is
 *     true and IS the defect. These cases drive `drainAbandonedRunsSweep`
 *     against a pass that is genuinely mid-flight, with the positive control
 *     being a pass that completes rather than one that is merely absent.
 *
 *  2. THE AUDIT BUDGET. A pass could issue up to `ABANDONED_RUN_AUDIT_SAMPLE`
 *     serialized `prisma.$transaction` appends with no bound on its DURATION.
 *     MEASURED (this lane, provisioned per-run SQLite): 40 serialized
 *     `appendAudit` calls are min 3 ms / median 4 ms / p95 6 ms / max 28 ms, so
 *     the 200-row cap is ~800 ms at the median and ~1,200 ms at p95 on a QUIET
 *     file. The exposure is contention - `appendDb` retries 3x with 500/1500 ms
 *     backoff, so a contended append can spend ~2 s alone, and every one of them
 *     is an acquisition of SQLite's single write lock that ingest and remediation
 *     writers are also queuing for.
 *
 *  3. POSTGRES COVERAGE OF `leaseMissing`. `leaseMissing` exists SOLELY to
 *     surface `{ state: 'running', leaseExpiresAt: null }` - the one row shape
 *     the reclaim predicate cannot see. It is exercised on SQLite only, in a repo
 *     that ships a Postgres twin, and `IS NULL` plus the range bounds are exactly
 *     the constructs the two providers can compile differently. That is a
 *     COVERAGE gap and not a behavioural one, and the second file says so with
 *     the measurement that supports it.
 *
 * WHAT IS DELIBERATELY NOT HERE. No route for `OperationRun`. Whether the
 * per-run audit row is the intended operator surface is a PRODUCT decision, and a
 * test cannot make it; `abandonedRuns` is left test-only on the record, with its
 * reasoning, rather than given an endpoint for its own sake.
 *
 * ONE SEAM, USED BY EVERY CASE: `parkOnConfirmationReRead`. A pass parks itself
 * between its reclaim and its first audit append, which is the only window in
 * which "an in-flight pass" and "a committed reclaim with no record" are both
 * true - the window a drain exists to protect. Every parked pass is released in
 * `afterEach` and the latch is awaited closed, so no case can leak a pass into
 * the next one. That is not tidiness: a leaked pass holds the module-level
 * overlap latch and every later pass reports `skipped-overlap`, which is exactly
 * what happened the first time this file was run.
 */
import { describe, it, expect, vi, afterEach } from 'vitest';
import { prisma } from '../lib/prisma.js';
import { getRun } from '../lib/operation-run.js';
import { requireDb } from '../../tests/require-db.js';
import {
  ABANDONED_RUN_AUDIT_BUDGET_MS,
  ABANDONED_RUN_AUDIT_SAMPLE,
  ABANDONED_RUN_DRAIN_WAIT_MS,
  __setAbandonedRunsSweepShutdownForTests,
  abandonedRunsOutcomeLine,
  abandonedRunsSweepInFlight,
  drainAbandonedRunsSweep,
  sweepAbandonedRuns,
} from './abandoned-runs-sweep.js';

const uid = () => Math.random().toString(36).slice(2, 10);

/** Every parked pass this file created, released whatever the test did. */
const parked: Array<() => Promise<void>> = [];

afterEach(async () => {
  vi.restoreAllMocks();
  __setAbandonedRunsSweepShutdownForTests(false);
  for (const release of parked.splice(0)) await release().catch(() => undefined);
  // The latch is released by the pass's own `finally`, which is a microtask
  // AFTER the gate resolves - so waiting on the condition, not on a duration, is
  // what makes the next case start from a clean module.
  for (let i = 0; i < 400 && abandonedRunsSweepInFlight(); i += 1) {
    await new Promise((r) => setTimeout(r, 5));
  }
});

async function plantCrashedRun(tag: string, at: number, leaseAgeMs: number | null = 2 * 60 * 60_000): Promise<string> {
  const runId = `w10_${tag}:${uid()}`;
  await prisma.operationRun.create({
    data: {
      id: runId,
      kind: 'inventory_ingest',
      targetId: `w10_dev_${tag}`,
      tenantId: null,
      state: 'running',
      attempt: 1,
      owner: 'w10-dead-process',
      leaseExpiresAt: leaseAgeMs == null ? null : new Date(at - leaseAgeMs),
      startedAt: new Date(at - (leaseAgeMs ?? 0) - 60_000),
    } as any,
  });
  return runId;
}

async function dropRuns(ids: string[]): Promise<void> {
  for (const id of ids) {
    await prisma.operationRun.deleteMany({ where: { id } }).catch(() => {});
  }
}

/**
 * Park the next pass on its CONFIRMATION RE-READ, which is the second
 * `prisma.operationRun.findMany` a pass makes: the first is the sample read, the
 * second is `{ id: { in: ids }, state: 'abandoned' }` and it runs AFTER
 * `abandonExpiredRuns` has committed and BEFORE any audit append.
 *
 * So a pass parked here has: reclaimed rows, written no audit record, and not
 * finished. That is the only state a drain has anything to do about, and waiting
 * for `abandonedRunsSweepInFlight()` alone cannot produce it - that latch is set
 * at the very TOP of a pass, before the reclaim, so "in flight" would be observed
 * on a pass that has not done anything yet.
 *
 * `vi.spyOn` at the call production actually makes, never `vi.mock`: a
 * `vi.mock` module function that throws is reported as a TEST ERROR by
 * vitest 4.1.11 even when production code catches it, so it can never be used to
 * stage a controlled pause.
 */
function parkOnConfirmationReRead(): { reached: () => boolean; release: () => Promise<void> } {
  let calls = 0;
  let opened = false;
  // Definite assignment rather than `| null`: the executor runs synchronously,
  // but control-flow analysis cannot see that through the Promise constructor.
  let open!: () => void;
  const gate = new Promise<void>((r) => { open = r; });
  const realFindMany = (prisma.operationRun as any).findMany.bind(prisma.operationRun);
  vi.spyOn(prisma.operationRun as any, 'findMany').mockImplementation(async (...args: any[]) => {
    calls += 1;
    if (calls === 2) {
      opened = true;
      await gate;
    }
    return realFindMany(...args);
  });
  const release = async () => {
    open();
    return gate;
  };
  parked.push(release);
  return { reached: () => opened, release };
}

/**
 * Wait for a CONDITION, never for a duration - the rule this repo has been bitten
 * by (`remediate-kb-modal.test.ts` documents it). A fixed sleep here would either
 * be too short to observe the pass or long enough to hide a broken one, and the
 * difference between those two is the whole test.
 */
async function waitFor(predicate: () => boolean | Promise<boolean>, message: string, attempts = 400): Promise<void> {
  for (let i = 0; i < attempts; i += 1) {
    if (await predicate()) return;
    await new Promise((r) => setTimeout(r, 5));
  }
  throw new Error(`waitFor: ${message} after ${attempts} attempts`);
}

/** One macrotask turn. Every pending microtask - including an already-resolved
 *  drain promise - has run by the time this returns. */
function nextTurn(): Promise<void> {
  return new Promise((r) => setTimeout(r, 0));
}

describe('BE-059 w10: the drain lets an in-flight pass finish, and a quiet platform still has a pass to drain', () => {
  it('waits for the pass that was in flight, reports its real outcome, and waits for nothing when nothing runs', async () => {
    await requireDb('w10/drain-waits');

    const at = Date.now();
    const first = await plantCrashedRun('drain-control', at);
    const second = await plantCrashedRun('drain-target', at);
    const ids = [first, second];

    try {
      // 1. NO PASS IN FLIGHT. The drain is honest about having had no work
      //    rather than reporting a pass it never waited for - the property that
      //    makes "the drain returned" mean something at all.
      const idle = await drainAbandonedRunsSweep(1_000);
      expect(idle.drained, 'the drain failed with no pass in flight').toBe(true);
      expect(idle.awaitedPass, 'the drain claimed it waited for a pass when none was running').toBe(false);
      expect(idle.outcome, 'the drain reported an outcome for a pass that never existed').toBeNull();

      // 2. A REAL pass, parked between its reclaim and its first audit append.
      const park = parkOnConfirmationReRead();
      const pass = sweepAbandonedRuns(at);

      // 3. THE POSITIVE CONTROL, and it is the reason the park exists: a pass
      //    that is merely "in flight" is not evidence of anything, because the
      //    latch is set before the pass has done any work. This establishes that
      //    the reclaim COMMITTED and that no record of it exists yet - which is
      //    exactly the state `prisma.$disconnect()` used to destroy.
      await waitFor(() => park.reached(), 'the pass never reached its confirmation re-read');
      expect((await getRun(second)).state, 'the pass had not reached its reclaim when the drain started').toBe('abandoned');
      const beforeDrain = await prisma.auditEvent.count({ where: { action: 'operation_run.abandoned', targetId: { in: ids } } });
      expect(beforeDrain, 'the pass had already written every audit record, so there was nothing for a drain to protect').toBe(0);
      expect(abandonedRunsSweepInFlight(), 'the overlap latch was not held while the pass was parked').toBe(true);

      // 4. THE DRAIN, against that pass. It must not resolve before the pass
      //    does. Observed, not asserted from a comment: a drain that returned
      //    immediately - because there was nothing in flight, or because it
      //    polls a boolean instead of awaiting - settles within one macrotask.
      let drainSettled = false;
      const drainPromise = drainAbandonedRunsSweep(5_000).then((r) => { drainSettled = true; return r; });
      await nextTurn();
      expect(drainSettled, 'the drain returned before the pass it was waiting for, so it waited for nothing').toBe(false);

      // 5. Release the pass. The drain now has to finish on its own, and it must
      //    report the PASS's numbers rather than zeros.
      await park.release();
      const drained = await drainPromise;
      const out = await pass;
      expect(out.status, 'the drained pass did not complete').toBe('ran');
      expect(drained.drained, 'the drain gave up on a pass that finished inside its budget').toBe(true);
      // `awaitedPass` is the fact the old `inFlight: !drained` could not express:
      // a drain that successfully waited reports `drained: true` AND
      // `awaitedPass: true`, which is a different thing from a drain that had
      // nothing to do, and the one an operator needs.
      expect(drained.awaitedPass, 'the drain reported that it waited for nothing while a pass demonstrably ran').toBe(true);
      expect(drained.outcome, 'the drain reported no outcome for the pass it waited on').toBeTruthy();
      expect(drained.outcome!.status, 'the drain reported a different status than the pass it waited on').toBe(out.status);
      expect(drained.outcome!.abandoned, 'the drain reported a different reclaim count than the pass did').toBe(out.abandoned);
      expect(drained.outcome!.abandoned, 'the pass reclaimed nothing, so the drain proved nothing').toBeGreaterThanOrEqual(1);
      // And the pass really finished, which is the whole claim.
      expect(abandonedRunsSweepInFlight(), 'the overlap latch was still held after the drain').toBe(false);

      // 6. A SECOND drain after the pass has ended: it must not re-report the
      //    finished pass. A drain that kept the handle would claim to have
      //    protected work that had already finished, which is the fabrication
      //    this whole row is about one level up.
      const after = await drainAbandonedRunsSweep(1_000);
      expect(after.awaitedPass, 'a drain after the pass ended still claimed a pass in flight').toBe(false);
      expect(after.outcome, 'a drain with nothing in flight reported an outcome').toBeNull();
    } finally {
      await dropRuns(ids);
    }
  // MEASUREMENT 2026-09-29 on this machine: 173 ms for the whole case, of which
  // ~120 ms is the four drains and the planted rows. 30 s is a >100x margin; the
  // bound exists so a hang fails as a test timeout rather than as a suite-level
  // stall, and it is deliberately NOT the bare 5 s default - the drain budgets
  // alone sum past it.
  }, 30_000);

  it('reports undrained when a pass will not settle, and releases the pass it gave up on', async () => {
    await requireDb('w10/drain-timeout');

    // The bound is real, and this is the case that proves it: a drain written as
    // a bare `await inFlightPass` HANGS here instead of failing, and the
    // registry's own race in `worker-registry.ts` would then report a pass as
    // still running for reasons nobody could act on. The pass stays parked; the
    // drain must give up on it and say that it did.
    const at = Date.now();
    const dead = await plantCrashedRun('drain-timeout', at);
    const park = parkOnConfirmationReRead();
    const pass = sweepAbandonedRuns(at);
    try {
      await waitFor(() => park.reached(), 'the pass never parked, so the timeout below measured nothing');
      expect(abandonedRunsSweepInFlight()).toBe(true);

      // A zero budget is the drive: the race resolves on the timer immediately,
      // with no real waiting and therefore no flake.
      const given = await drainAbandonedRunsSweep(0);
      expect(given.drained, 'a drain that gave up on an in-flight pass reported itself drained').toBe(false);
      expect(given.awaitedPass, 'a drain that timed out did not report that it was waiting on a pass').toBe(true);
      // It reports no outcome, because there was not one yet - and reporting
      // zeros there would be the same "nothing happened" fabrication the outcome
      // line was written to end.
      expect(given.outcome, 'a drain that gave up reported an outcome for a pass that had not finished').toBeNull();
      // The pass is still running, and the drain did not pretend otherwise.
      expect(abandonedRunsSweepInFlight(), 'the drain taking its timeout stopped the pass it gave up on').toBe(true);

      // And once the pass does finish, the reclaim it had already committed is
      // real - the documented recovery path is the NEXT boot's own sweep, and
      // this is the state that sweep starts from.
      await park.release();
      const out = await pass;
      expect(out.status).toBe('ran');
      expect((await getRun(dead)).state, 'the pass that the drain gave up on did not reclaim its row').toBe('abandoned');
    } finally {
      await dropRuns([dead]);
    }
  // MEASUREMENT 2026-09-29: 121 ms. 30 s margin, same reasoning as above.
  }, 30_000);

  it('ships a budget composition that lets the audit bound fire before the drain gives up', () => {
    // THE COMPOSITION, asserted rather than described. These are three numbers
    // whose ORDER is the difference between items 1 and 2 working together and
    // not: a pass that overruns its audit budget must do so BEFORE the drain's
    // wait expires, and the drain's wait must expire before the registry's own
    // budget, so the pass ends itself with a real outcome rather than being cut
    // in half by `prisma.$disconnect()`.
    //
    // `DEFAULT_DRAIN_TIMEOUT_MS` is 8000. It is restated as a literal here
    // rather than imported, because a test that reads both sides of a comparison
    // from the same source cannot fail when the source moves - and the failure
    // mode being guarded is precisely a worker whose budget exceeds the drain
    // that is supposed to be enforcing it.
    expect(
      ABANDONED_RUN_AUDIT_BUDGET_MS,
      'the audit budget is at least the drain wait, so the drain gives up on a pass that was still narrating',
    ).toBeLessThan(ABANDONED_RUN_DRAIN_WAIT_MS);
    expect(
      ABANDONED_RUN_DRAIN_WAIT_MS,
      'the drain wait is at or above the registry default, so shutdownWorkers truncates this drain instead of reporting it',
    ).toBeLessThan(8_000);
    // And the shipped cap is worth what the budget claims: a pass that could
    // write 200 records is a pass the budget has to be able to interrupt.
    expect(ABANDONED_RUN_AUDIT_SAMPLE).toBeGreaterThan(1);
  });
});

describe('BE-059 w10: the audit loop is bounded in TIME, and hitting that bound is reported', () => {
  it('stops naming rows at the wall-clock budget, reports the bound, and counts the rest as unaudited', async () => {
    await requireDb('w10/audit-budget');

    const at = Date.now();
    // THREE rows, so "it named one" is distinguishable from "it named them all"
    // and from "it named none".
    const ids: string[] = [];
    for (let i = 0; i < 3; i += 1) ids.push(await plantCrashedRun(`budget${i}`, at));

    try {
      // POSITIVE CONTROL: the same fixture shape under a budget that cannot
      // bite, so "audited: 0" below is a fact about the budget and not about a
      // pass that named nothing whatever.
      const unbounded = await sweepAbandonedRuns(at, { auditBudgetMs: 60_000, clock: () => 0 });
      expect(unbounded.status).toBe('ran');
      expect(unbounded.abandoned, 'the control pass reclaimed nothing, so it is no control for anything').toBeGreaterThanOrEqual(3);
      expect(unbounded.audited, 'the control pass named every row, so "audited: 0" below proves nothing').toBe(unbounded.abandoned);
      expect(unbounded.auditBudgetExhausted, 'a pass with a 60s budget reported the budget as exhausted').toBe(false);
      expect(unbounded.unaudited).toBe(0);
      // The control's line does NOT claim the bound bit, because it did not.
      expect(abandonedRunsOutcomeLine(unbounded)).not.toContain('auditBudgetExhausted');

      // Fresh rows for the bounded pass: the control already abandoned the ones
      // above, and a test that ignored that would be measuring the control's
      // leftovers.
      const boundedIds: string[] = [];
      for (let i = 0; i < 3; i += 1) boundedIds.push(await plantCrashedRun(`bounded${i}`, at));
      try {
        // `auditBudgetMs: 0` is the drive. It is honoured on the FIRST iteration
        // (`clock() >= deadline` is `0 >= 0`), so the bound is reached without a
        // single millisecond of real waiting - a budget that can only be observed
        // by sleeping is a budget whose effect is untested.
        const out = await sweepAbandonedRuns(at, { auditBudgetMs: 0, clock: () => 0 });
        expect(out.status, 'a pass that gave up on time reported a non-ran status').toBe('ran');
        // The RECLAIM is not what the budget bounds, and that distinction is the
        // reason the two bounds are separate at all.
        expect(out.abandoned, 'the audit budget leaked into the reclaim').toBeGreaterThanOrEqual(3);
        for (const id of boundedIds) {
          expect((await getRun(id)).state, `row ${id} was not reclaimed`).toBe('abandoned');
        }
        expect(out.audited, 'a pass with a zero audit budget still named a row').toBe(0);
        expect(out.abandonedIds, 'a pass with a zero audit budget named a row').toEqual([]);
        // REPORTED, not absorbed. A bound reached silently is the same defect one
        // level down, and `unaudited` alone cannot say WHICH bound bit.
        expect(out.auditBudgetExhausted, 'the wall-clock bound was hit and nothing said so').toBe(true);
        expect(out.unaudited, 'the rows the time bound stopped short of were not counted').toBe(out.abandoned);
        const line = abandonedRunsOutcomeLine(out);
        expect(line, 'a pass that hit its audit budget printed nothing').toBeTruthy();
        expect(line).toContain('auditBudgetExhausted=yes');
        expect(line).toContain(`unaudited=${out.unaudited}`);
        // And no audit record was written by a pass that named nothing.
        const written = await prisma.auditEvent.count({
          where: { action: 'operation_run.abandoned', targetId: { in: boundedIds } },
        });
        expect(written, 'a pass that named no rows still wrote audit records').toBe(0);
      } finally {
        await dropRuns(boundedIds);
      }
    } finally {
      await dropRuns(ids);
    }
  // MEASUREMENT 2026-09-29: 118 ms. Six passes plus six read-backs against the
  // provisioned per-run SQLite file. 30 s is a >100x margin; declared because the
  // bare 5 s default is a fortieth of this and a loaded lane flake on it would be
  // indistinguishable from a real failure.
  }, 30_000);

  it('reads the budget as an ELAPSED duration, so a clock that never advances cannot trip it', async () => {
    await requireDb('w10/audit-clock');

    // The frozen clock is the positive control for the SHAPE of the comparison.
    // A budget implemented as `clock() >= someAbsoluteInstant` fires immediately
    // on a frozen clock, which would mean "the loop is timed against a wall
    // clock position" - and that is the confusion this row's header names: the
    // cutoff instant and the audit duration are different questions and must not
    // share a clock.
    //
    // The budget is 60 s against a clock frozen at 12345, so the two readings
    // differ by construction: elapsed = 0, and 0 >= 60000 is false.
    const at = Date.now();
    const ids: string[] = [];
    for (let i = 0; i < 2; i += 1) ids.push(await plantCrashedRun(`frozen${i}`, at));
    try {
      const out = await sweepAbandonedRuns(at, { auditBudgetMs: 60_000, clock: () => 12_345 });
      expect(out.status).toBe('ran');
      expect(out.audited, 'a frozen clock was read as an elapsed duration and ended the loop early').toBeGreaterThanOrEqual(1);
      expect(out.audited, 'the frozen clock also stopped the pass naming anything at all').toBe(out.abandoned);
      expect(out.auditBudgetExhausted, 'a frozen clock exhausted a 60s budget').toBe(false);
    } finally {
      await dropRuns(ids);
    }
  // MEASUREMENT 2026-09-29: 44 ms. 30 s margin, same reasoning as above.
  }, 30_000);
});

describe('BE-059 w10: the audit bound bounds the RECORD, never the reclaim', () => {
  it('a pass that ran out of audit budget is `ran`, reclaimed everything, and owes the drain a settled pass', async () => {
    await requireDb('w10/budget-vs-reclaim');

    // The composition of items 1 and 2 as a BEHAVIOUR rather than as prose. A
    // pass that runs out of audit budget is NOT a failed pass and is NOT a
    // skipped one: it reclaimed rows so it says so, it could not name them so it
    // says that too, and it reports `ran` - which is what tells the drain it
    // settled, and tells the operator a later pass will pick the rest up.
    const at = Date.now();
    const ids: string[] = [];
    for (let i = 0; i < 4; i += 1) ids.push(await plantCrashedRun(`composed${i}`, at));
    try {
      const out = await sweepAbandonedRuns(at, { auditBudgetMs: 0, clock: () => 0 });
      expect(out.status, 'a pass that hit its audit budget reported something other than `ran`').toBe('ran');
      expect(out.abandoned, 'a pass that hit its budget reported no reclaim').toBeGreaterThanOrEqual(4);
      expect(out.auditBudgetExhausted).toBe(true);
      // Every row is `abandoned`: the budget bounds the RECORD, never the
      // reclaim. This is the assertion that keeps a future "optimisation" from
      // folding the two bounds together - and folding them together is what
      // would make a slow database silently stop reclaiming dead runs.
      for (const id of ids) {
        expect((await getRun(id)).state, 'the audit budget changed a row outcome').toBe('abandoned');
      }
      // The drain is owed a settled pass, and is owed it truthfully: nothing in
      // flight, because this pass finished.
      const drained = await drainAbandonedRunsSweep(1_000);
      expect(drained.awaitedPass, 'the pass was still in flight after it returned').toBe(false);
    } finally {
      await dropRuns(ids);
    }
  // MEASUREMENT 2026-09-29: 79 ms. 30 s margin, same reasoning.
  }, 30_000);
});
