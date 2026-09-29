/**
 * BE-059: the abandoned-operation-run sweeper.
 *
 * THE ROW. `abandonExpiredRuns` (lib/operation-run.ts) had no production caller,
 * so a process killed mid-claim left its `OperationRun` row `running` for ever:
 * every reader of "what is this platform doing" saw work in progress that had
 * stopped, and one such row accumulated per killed scheduler. This file is the
 * sweeper's behavioural coverage.
 *
 * WHAT IS DELIBERATELY NOT CLAIMED HERE. Nothing in this suite proves the
 * platform was wedged - it never was. `claimRun`'s busy rule is `running` AND a
 * LIVE lease (lib/operation-run.ts:707), so a retry after a crash took the row
 * over whether or not this sweeper exists; the five tests that guard that are in
 * `lib/operation-run.test.ts` and are untouched. A1's last step re-proves the
 * take-over so the commit message's "not a lock-out" is evidence and not a
 * claim.
 *
 * THE FOUR THINGS THAT ARE ACTUALLY PINNED, one per test shape:
 *
 *  1. THE UNIT UNDER TEST IS THE CALLER, never the predicate. Every reclaim
 *     case drives `sweepAbandonedRuns` and then reads the row back out of the
 *     database. Testing `abandonExpiredRuns` directly is what the pre-fix tree
 *     already had (lib/operation-run.test.ts:417) and it is green with the
 *     worker deleted.
 *  2. THE CLOCK IS INJECTED. Every case calls the sweep with an explicit `now`,
 *     and A2 goes further: it plants a lease that expires in ONE millisecond and
 *     sweeps it with a clock fifteen minutes in the FUTURE. Nothing in this file
 *     waits for a lease to expire, so none of it is a slow test and none of it
 *     can flake on machine load.
 *  3. EVERY NEGATIVE CLAIM HAS ITS POSITIVE CONTROL IN THE SAME TEST. A1
 *     plants a dead run AND a live one AND an in-grace one, so "the live lease
 *     was left alone" is a statement about a sweep that demonstrably reclaimed
 *     something. A3 replays `slaChecker`'s proven shape: the healthy sweep must
 *     first SEE the fixture, then the client is broken, then the sweep must
 *     refuse to report - and the row must still be `running` afterwards, which
 *     is what stops "the refusal" from being satisfied by a clean database.
 *  4. A PASS THAT DID NOT RUN IS NEVER SILENT. See A5, which pins every
 *     non-`ran` status to a non-null log line and a clean pass to a null one.
 *     A sweep that reports the same value whether it ran, was skipped or found
 *     nothing is a sweep that is not wired up.
 */
import { describe, it, expect, vi, afterEach } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { prisma } from '../lib/prisma.js';
import { getRun, runIsComplete, runRecorded } from '../lib/operation-run.js';
import { requireDb } from '../../tests/require-db.js';
import {
  ABANDONED_RUN_AUDIT_SAMPLE,
  ABANDONED_RUN_GRACE_MS,
  __setAbandonedRunsSweepShutdownForTests,
  abandonedRunsOutcomeLine,
  abandonedRunsSweepInFlight,
  abandonedRunsSweepShuttingDown,
  sweepAbandonedRuns,
  type SweepAbandonedRunsOutcome,
} from './abandoned-runs-sweep.js';

// From import.meta.url, never process.cwd(): the root and per-workspace vitest
// configs both collect this file, and a cwd-derived path has two answers for one
// file (AGENTS.md, "Test isolation").
const here = path.dirname(fileURLToPath(import.meta.url));
const backendDir = path.resolve(here, '..', '..');

const uid = () => Math.random().toString(36).slice(2, 10);

afterEach(() => {
  vi.restoreAllMocks();
});

/**
 * Plant the exact row a killed process leaves behind: `running`, a lease in the
 * past, an owner that will never report again. `leaseAgeMs` is how long ago the
 * lease expired, measured from the caller's `now` - which is the ONLY clock in
 * the file.
 */
async function plantCrashedRun(
  tag: string,
  opts: { leaseAgeMs: number | null; kind?: string } = { leaseAgeMs: 2 * 60 * 60_000 },
  now: number = Date.now(),
): Promise<string> {
  const runId = `be059_${tag}:${uid()}`;
  await prisma.operationRun.create({
    data: {
      id: runId,
      kind: opts.kind ?? 'inventory_ingest',
      targetId: `be059_dev_${tag}`,
      tenantId: null,
      state: 'running',
      attempt: 2,
      owner: 'be059-dead-process',
      leaseExpiresAt: opts.leaseAgeMs == null ? null : new Date(now - opts.leaseAgeMs),
      startedAt: new Date(now - (opts.leaseAgeMs ?? 0) - 60_000),
    } as any,
  });
  return runId;
}

/**
 * Teardown. The `OperationRun` rows go; the AUDIT rows do not, and the code says
 * so rather than pretending otherwise.
 *
 * `lib/audit-chain-append-only.ts` REFUSES `AuditEvent.delete`/`deleteMany`
 * under VITEST, by design: a delete from the middle of a hash chain is the
 * tamper `GET /audit/verify` exists to detect, and BE-055 was filed as a P0 flake
 * caused by exactly that. So an attempted delete here would ALWAYS throw, and
 * the first version of this helper swallowed the throw with `.catch(() => {})` -
 * a line that looks like cleanup, can never clean anything, and hides a genuine
 * teardown failure if one ever appears. There is no delete call, and no
 * swallowed refusal, in its place. Each run id is unique per test, so a retained
 * audit row cannot be mistaken for another test's.
 */
async function dropRuns(ids: string[]): Promise<void> {
  for (const id of ids) {
    await prisma.operationRun.deleteMany({ where: { id } }).catch(() => {});
  }
}

describe('BE-059: the abandoned-run sweeper reclaims a run whose owner is provably gone', () => {
  it('flips a dead run to `abandoned`, leaves a live lease and an in-grace lease alone, and records each one', async () => {
    await requireDb('be059/reclaim');

    // THREE ROWS, ONE TEST. The two negative cases and the positive case are in
    // the same test on purpose: "the live lease was left alone" is only a fact
    // if the same sweep demonstrably acted on something.
    const at = Date.now();
    const dead = await plantCrashedRun('dead', { leaseAgeMs: 2 * 60 * 60_000 }, at);
    // Expired, but only one minute ago: inside the 15-minute grace.
    const inGrace = await plantCrashedRun('ingrace', { leaseAgeMs: 60_000 }, at);
    // Live lease, 10 minutes out. This is a run that is genuinely executing.
    const live = await plantCrashedRun('live', { leaseAgeMs: -10 * 60_000 }, at);
    const ids = [dead, inGrace, live];

    try {
      // POSITIVE CONTROL. The fixtures exist and are visible, and all three read
      // as work in progress. Without this, "the dead run was abandoned" is also
      // satisfied by a sweep over an empty table, and "the live run survived" is
      // satisfied by a sweep that never ran.
      for (const id of ids) {
        const before: any = await getRun(id);
        expect(before, `fixture ${id} was never written`).toBeTruthy();
        expect(before.state, `fixture ${id} was not in the crashed state`).toBe('running');
      }

      const out = await sweepAbandonedRuns(at);
      expect(out.status, `the sweep did not run: ${out.error ?? ''}`).toBe('ran');

      // The reclaim, counted by the primitive itself.
      expect(out.abandoned).toBeGreaterThanOrEqual(1);
      expect(out.audited, 'a reclaimed run produced no operator-readable record').toBeGreaterThanOrEqual(1);
      expect(out.abandonedIds, 'the sweep reclaimed a row it could not name').toContain(dead);
      expect(out.abandonedIds).not.toContain(live);
      expect(out.unaudited).toBe(0);

      const after: any = await getRun(dead);
      expect(after.state).toBe('abandoned');
      // And `abandoned` is still NOT a success. This sweep exists so an
      // interrupted operation stops reading as in-flight work; it must not turn
      // an unfinished operation into a finished one.
      expect(runIsComplete(after.state), 'an abandoned run was read as complete').toBe(false);

      // THE TWO HOLDS. A run inside the grace and a run with a live lease are
      // both left exactly as they were: abandoning either would abandon work
      // that belongs to somebody.
      const graceRow: any = await getRun(inGrace);
      expect(graceRow.state, 'a run inside the abandonment grace was reclaimed').toBe('running');
      const liveRow: any = await getRun(live);
      expect(liveRow.state, 'a run with a LIVE lease was abandoned out from under its owner').toBe('running');
      // The hold is REPORTED, not silent: a non-zero `deferredInGrace` is the
      // statement "an owner is past its own declared lease", which is the thing
      // that becomes a reclamation on a later pass.
      expect(out.deferredInGrace, 'an in-grace run was reclaimed with no count and no report').toBeGreaterThanOrEqual(1);

      // SOMETHING AN OPERATOR CAN READ. `getRun`/`listRuns` are exported but
      // unwired in this tree, so the audit trail is the surface that actually
      // exists, and this asserts the row landed in it.
      const audit: any = await prisma.auditEvent.findFirst({
        where: { action: 'operation_run.abandoned', targetId: dead },
        orderBy: { createdAt: 'desc' },
      });
      expect(audit, 'no audit record was written for the abandoned run').toBeTruthy();
      const payload = typeof audit.afterJson === 'string' ? JSON.parse(audit.afterJson) : audit.afterJson;
      expect(payload.owner).toBe('be059-dead-process');
      expect(payload.kind).toBe('inventory_ingest');
      expect(payload.graceMs).toBe(ABANDONED_RUN_GRACE_MS);
      // The log line an operator would read, from the same outcome.
      const line = abandonedRunsOutcomeLine(out);
      expect(line, 'a sweep that reclaimed a run printed nothing').toBeTruthy();
      expect(line).toContain(`abandoned=${out.abandoned}`);
      expect(line).toContain(dead);

      // AND THE ROW IS NOT A LOCK-OUT - re-proved here so the commit message's
      // wording is evidence. The lease is dead, so the next caller takes the row
      // over and finishes it; `abandoned` is a reporting state, not a barrier.
      const resumed: any = await runRecorded({ runId: dead, kind: 'inventory_ingest', targetId: 'be059_dev_dead' }, async () => 'ok', { owner: 'be059-test' });
      expect(resumed.state).toBe('succeeded');
      expect(resumed.attempt, 'the reclaimed run was not taken over, so this row would have been a lock-out').toBe(3);
    } finally {
      await dropRuns(ids);
    }
  });

  it('a run the sweeper reclaimed while its owner was still executing ends in the owner\'s real terminal state', async () => {
    await requireDb('be059/live-owner-wins');

    // THE MisfIRE, MADE REACHABLE. The grace is a bound, not a closure (see the
    // sweeper's header), so the sweep CAN act on a run whose owner is alive. This
    // drives that case through the real caller rather than a planted row: the
    // work function blocks, the sweep reclaims the run under it, and the work
    // then completes.
    //
    // NO WAITING. The lease is one millisecond long and the sweep is handed a
    // clock 15 minutes + 1 minute in the FUTURE, so the lease is demonstrably
    // past the grace in the clock the sweep is given - without a single
    // setTimeout in this test.
    const runId = `be059_liveowner:${uid()}`;
    // Definite-assignment rather than `| null`: the Promise executor runs
    // synchronously, but control-flow analysis cannot see that, so a nullable
    // binding narrows to `never` and `release!()` is a compile error.
    let release!: () => void;
    const gate = new Promise<void>((r) => { release = r; });
    let reached = false;

    try {
      const inFlight = runRecorded(
        { runId, kind: 'inventory_ingest', targetId: 'be059_liveowner', leaseMs: 1 },
        async () => { reached = true; await gate; return 'ok'; },
        { owner: 'be059-live-owner' },
      );

      // The claim commits before the work starts, so the row exists and is
      // `running` before the sweep is allowed near it. Waiting on this is a
      // state change, not a duration: no sleep, no timeout.
      for (let i = 0; i < 200 && !(await prisma.operationRun.findUnique({ where: { id: runId }, select: { state: true } })); i += 1) {
        await new Promise((r) => setTimeout(r, 10));
      }
      const claimed: any = await getRun(runId);
      expect(claimed.state, 'the owner never claimed the run, so the sweep had nothing to race').toBe('running');
      expect(reached, 'the work function was never reached').toBe(true);

      const swept = await sweepAbandonedRuns(Date.now() + ABANDONED_RUN_GRACE_MS + 60_000);
      expect(swept.status).toBe('ran');
      expect(swept.abandonedIds, 'the sweep did not reclaim the live owner\'s run, so the misfire was not exercised').toContain(runId);
      const midFlight: any = await getRun(runId);
      expect(midFlight.state, 'the run was not flipped while its owner was still executing').toBe('abandoned');

      // Now the owner finishes, which is the ordering the sweeper cannot control.
      release();
      const finished = await inFlight;
      expect(finished.state).toBe('succeeded');

      const final: any = await getRun(runId);
      expect(final.state, 'a misfire corrupted the run outcome - the owner\'s terminal write did not win').toBe('succeeded');
      expect(runIsComplete(final.state)).toBe(true);
      expect(final.finishedAt).toBeTruthy();
    } finally {
      try { release(); } catch {}
      await dropRuns([runId]);
    }
  });

  it('reports `unavailable` rather than a clean zero when the configured database cannot be reached, and touches nothing', async () => {
    await requireDb('be059/unavailable');

    const at = Date.now();
    const first = await plantCrashedRun('unavail-a', { leaseAgeMs: 2 * 60 * 60_000 }, at);
    let second = '';
    const ids = [first];

    try {
      // POSITIVE CONTROL FIRST, in the same test. The healthy sweep must SEE
      // this fixture and act on it, or "the sweep refused when the database was
      // deaf" is a claim about a database that was already clean.
      const healthy = await sweepAbandonedRuns(at);
      expect(healthy.status).toBe('ran');
      expect(healthy.abandoned, 'the healthy sweep reclaimed nothing, so the refusal below proves nothing').toBeGreaterThanOrEqual(1);
      expect(healthy.abandonedIds).toContain(first);
      expect((await getRun(first)).state).toBe('abandoned');

      // Planted AFTER the healthy pass, so the deaf pass is the only thing that
      // could have reclaimed it. Planting it before would let the healthy pass
      // take it and the counterweight below would be measuring that instead.
      second = await plantCrashedRun('unavail-b', { leaseAgeMs: 2 * 60 * 60_000 }, at);
      ids.push(second);

      // The client stops answering `SELECT 1` - a torn engine, a locked file, a
      // client that has just been disconnected. Injected with `vi.spyOn` at the
      // call `isDbAvailable()` actually makes, never `vi.mock`: vitest 4.1.11
      // reports an error thrown by a `vi.mock` module function as a TEST ERROR
      // even when production code catches it.
      const spy = vi.spyOn(prisma as any, '$queryRaw').mockRejectedValue(new Error('be059 engine unavailable'));
      let deaf: SweepAbandonedRunsOutcome;
      try {
        deaf = await sweepAbandonedRuns(at);
      } finally {
        spy.mockRestore();
      }

      // The refusal. A clean "nothing to abandon" is indistinguishable from a
      // platform with no dead runs, and that is the fabrication this whole row
      // is about one level up.
      expect(deaf.status).toBe('unavailable');
      expect(deaf.abandoned).toBe(0);
      const line = abandonedRunsOutcomeLine(deaf);
      expect(line, 'a sweep that never reached the database printed nothing').toBeTruthy();
      expect(line).toContain('UNAVAILABLE');

      // THE COUNTERWEIGHT: the refusal did not act. The row planted before the
      // break is still `running`, so the dead client is why nothing happened
      // rather than something that happened to be already clean.
      const untouched: any = await getRun(second);
      expect(untouched.state, 'a deaf sweep still reclaimed a run').toBe('running');
    } finally {
      await dropRuns(ids);
    }
  });

  it('collapses two concurrent passes onto one, and says which one it dropped', async () => {
    await requireDb('be059/overlap');
    const at = Date.now();
    const dead = await plantCrashedRun('overlap', { leaseAgeMs: 2 * 60 * 60_000 }, at);
    try {
      // Two passes in the same tick. `sweepRunning` is set BEFORE the first
      // `await`, so which caller is dropped is deterministic rather than a race
      // — and that is what makes this a test rather than a coin flip. The
      // assertion that matters is that exactly one of them reports
      // `skipped-overlap`: a guard that did not exist would report `ran` twice,
      // which means two passes reclaiming and two passes auditing.
      const [a, b] = await Promise.all([sweepAbandonedRuns(at), sweepAbandonedRuns(at)]);
      const statuses = [a.status, b.status].sort();
      expect(statuses, 'the overlap guard did not collapse two concurrent passes').toEqual(['ran', 'skipped-overlap']);
      const winner = a.status === 'ran' ? a : b;
      const dropped = a.status === 'ran' ? b : a;
      expect(winner.abandoned).toBeGreaterThanOrEqual(1);
      // The latch is released when the pass ends, or the NEXT pass on the
      // 5-minute timer would be reported as `skipped-overlap` for ever - which
      // is the shape of a leak that reports itself as working.
      expect(abandonedRunsSweepInFlight(), 'the overlap latch was never released').toBe(false);
      // The dropped pass reports NOTHING, and says so - it is not handed the
      // winner's outcome, because "another pass is doing it" and "there was
      // nothing to do" are different facts.
      expect(dropped.abandoned).toBe(0);
      expect(dropped.abandonedIds).toEqual([]);
      const line = abandonedRunsOutcomeLine(dropped);
      expect(line).toContain('SKIPPED-OVERLAP');
      expect((await getRun(dead)).state).toBe('abandoned');
    } finally {
      await dropRuns([dead]);
    }
  });

  it('a pass that begins after shutdown reports nothing and says it refused', async () => {
    // No database needed, and none is wanted: the latch is checked BEFORE any
    // client call, which is the property being pinned - a sweep that started
    // after `prisma.$disconnect()` would otherwise report the zero counters,
    // the same fabrication the P2 Task 24 latches exist to prevent.
    __setAbandonedRunsSweepShutdownForTests(true);
    try {
      const out = await sweepAbandonedRuns(Date.now());
      expect(out.status).toBe('skipped-shutdown');
      expect(out.abandoned).toBe(0);
      expect(out.abandonedIds).toEqual([]);
      const line = abandonedRunsOutcomeLine(out);
      expect(line, 'a sweep that refused to start printed nothing').toBeTruthy();
      expect(line).toContain('SKIPPED-SHUTDOWN');
      // POSITIVE CONTROL: the latch is what produced that answer. With it
      // cleared, the same call is refused by the DATABASE instead - a different
      // status, which is the difference between "shutdown said no" and "the
      // platform looked and found nothing".
      __setAbandonedRunsSweepShutdownForTests(false);
      expect(abandonedRunsSweepShuttingDown()).toBe(false);
      const unlatched = await sweepAbandonedRuns(Date.now());
      expect(unlatched.status, 'the latch was still set, so the refusal above proves nothing about the latch').not.toBe('skipped-shutdown');
    } finally {
      __setAbandonedRunsSweepShutdownForTests(false);
    }
  });

  it('a pass cut short AFTER the reclaim still reports the rows it changed', async () => {
    await requireDb('be059/cut-short');

    // FINDING FROM THE REVIEW OF THE FIRST VERSION, AND IT WAS REAL. That
    // version returned `blankOut(...)` from its post-reclaim latch check, so a
    // shutdown arriving mid-audit reported `abandoned=0` and logged "no run was
    // reclaimed" for a pass that had already flipped rows into `abandoned` - the
    // exact fabrication this sweeper exists to end, on the line an operator
    // trusts most. The reclaim is now counted outside the `try`, so every later
    // exit reports it.
    //
    // The shutdown is staged at the FIRST audit append's transaction, which is
    // between the flip and the second append: the deterministic version of "the
    // drain signal arrived while the pass was auditing". Injected with
    // `vi.spyOn` at the call `appendAudit` actually makes.
    const at = Date.now();
    const a = await plantCrashedRun('cutshort-a', { leaseAgeMs: 2 * 60 * 60_000 }, at);
    const b = await plantCrashedRun('cutshort-b', { leaseAgeMs: 2 * 60 * 60_000 }, at);

    const realTx = (prisma as any).$transaction.bind(prisma);
    const spy = vi.spyOn(prisma as any, '$transaction').mockImplementation(async (...args: any[]) => {
      const res = await realTx(...args);
      __setAbandonedRunsSweepShutdownForTests(true);
      return res;
    });

    let out: SweepAbandonedRunsOutcome;
    try {
      out = await sweepAbandonedRuns(at);
    } finally {
      spy.mockRestore();
      __setAbandonedRunsSweepShutdownForTests(false);
    }

    // The rows really were reclaimed, so a report of zero would be false.
    expect((await getRun(a)).state).toBe('abandoned');
    expect((await getRun(b)).state).toBe('abandoned');
    // The pass is `ran`, not `skipped-shutdown`: it did reclaim, and a status
    // that says "skipped" is as untrue as a count of zero.
    expect(out.status).toBe('ran');
    expect(out.abandoned, 'a pass that flipped rows reported that it reclaimed none').toBeGreaterThanOrEqual(2);
    // Exactly one audit made it in before the latch, and the other is REPORTED
    // as a missing record rather than as a success.
    expect(out.audited).toBe(1);
    expect(out.unaudited, 'a reclaimed run with no audit record was not reported as one').toBe(out.abandoned - 1);
    const line = abandonedRunsOutcomeLine(out);
    expect(line).toContain(`unaudited=${out.unaudited}`);
    expect(line).not.toContain('no run was reclaimed');
  });

  it('a pass that THROWS after the reclaim reports the reclaim, not a clean zero', async () => {
    await requireDb('be059/failed-after-flip');

    // The same defect class by a different route. The first version's outer
    // `catch` returned `blankOut('failed')`, discarding `abandoned`, so a
    // `SQLITE_BUSY` on either post-flip count - routine on a busy file, which is
    // the state `tests/require-db.ts` documents - turned a committed reclaim
    // into "pass FAILED ... abandoned=0, no run was reclaimed".
    const at = Date.now();
    const dead = await plantCrashedRun('throwafter', { leaseAgeMs: 2 * 60 * 60_000 }, at);
    // `count` is used ONLY by the two post-flip counters here, and
    // `isDbAvailable()` probes with `$queryRaw`, so breaking it cannot affect
    // the reclaim or the availability check.
    const spy = vi.spyOn(prisma.operationRun as any, 'count').mockRejectedValue(new Error('be059 count unavailable'));
    let out: SweepAbandonedRunsOutcome;
    try {
      out = await sweepAbandonedRuns(at);
    } finally {
      spy.mockRestore();
    }

    expect(out.status).toBe('failed');
    expect(out.error).toContain('be059 count unavailable');
    // The claim this file's whole design rests on: the flip is not undoable by
    // a later read failing, so the report says it happened.
    expect((await getRun(dead)).state, 'the reclaim did not happen, so this test proves nothing').toBe('abandoned');
    expect(out.abandoned, 'a pass that flipped rows and then threw reported zero').toBeGreaterThanOrEqual(1);
    expect(out.unaudited).toBe(out.abandoned);
    const line = abandonedRunsOutcomeLine(out);
    expect(line).toContain('FAILED');
    expect(line).toContain(`reclaimed=${out.abandoned}`);
    expect(line).toContain('WERE reclaimed');
    expect(line).not.toContain('no run was reclaimed');
  });

  it('a pass that THROWS after the reclaim reports the reclaim, not a clean zero (sibling: the audit chain refuses)', async () => {
    await requireDb('be059/audit-refused');

    // `auditFailed` had NO coverage in the first version, even though the ledger
    // names it as operator-visible. The injection is at `prisma.$transaction`,
    // which is what `appendDbOnce` calls, and a non-lock error is NOT retried by
    // `appendDb` - so the test is fast rather than paying the 500/1500 ms
    // backoff a lock-shaped error would.
    //
    // This is the counter's own case: the row is reclaimed AND the record of it
    // is refused. Reporting `abandoned` with `auditFailed: 0` would be a lie in
    // the other direction - it would look like a fully-recorded pass.
    const at = Date.now();
    const dead = await plantCrashedRun('auditreject', { leaseAgeMs: 2 * 60 * 60_000 }, at);
    const spy = vi.spyOn(prisma as any, '$transaction').mockRejectedValue(new Error('be059 audit chain unavailable'));
    let out: SweepAbandonedRunsOutcome;
    try {
      out = await sweepAbandonedRuns(at);
    } finally {
      spy.mockRestore();
    }

    expect(out.status).toBe('ran');
    expect(out.abandoned, 'the reclaim did not happen, so the counter proves nothing').toBeGreaterThanOrEqual(1);
    expect(out.auditFailed, 'a refused audit append was counted as a success').toBeGreaterThanOrEqual(1);
    expect(out.audited, 'a refused audit append was counted as recorded').toBe(0);
    expect(out.abandonedIds).toEqual([]);
    // And the derived counter absorbs it: a refused record is not "unaudited
    // backlog", it is a refusal that was reported.
    expect(out.unaudited).toBe(out.abandoned - out.auditFailed);
    const line = abandonedRunsOutcomeLine(out);
    expect(line).toContain(`auditFailed=${out.auditFailed}`);
    const auditRow = await prisma.auditEvent.count({ where: { action: 'operation_run.abandoned', targetId: dead } });
    expect(auditRow, 'an audit record was written by a chain that refused every transaction').toBe(0);
  });

  it('reports a `running` run that has no lease at all, and never claims it', async () => {
    await requireDb('be059/no-lease');

    const at = Date.now();
    // The positive control, in the same test: a sweep that finds nothing must
    // not be able to satisfy `leaseMissing >= 1`.
    const dead = await plantCrashedRun('nolease-dead', { leaseAgeMs: 2 * 60 * 60_000 }, at);
    // A state no writer in this tree produces: `claimRun` sets `leaseExpiresAt`
    // on both the create and the take-over. It is planted here because it is the
    // one class of stuck run the sweeper's predicate CANNOT see, and an
    // invisible class is exactly what has to be counted.
    const noLease = await plantCrashedRun('nolease-null', { leaseAgeMs: null }, at);
    const ids = [dead, noLease];

    try {
      const out = await sweepAbandonedRuns(at);
      expect(out.status).toBe('ran');
      expect(out.abandoned, 'the sweep reclaimed nothing, so the leaseMissing count below means nothing').toBeGreaterThanOrEqual(1);
      expect(out.abandonedIds).toContain(dead);
      expect(out.leaseMissing, 'a running run with no lease was invisible to the sweep').toBeGreaterThanOrEqual(1);
      expect((await getRun(dead)).state).toBe('abandoned');
      // It is REPORTED, not touched. Nothing here may flip it: the sweeper has
      // no evidence its owner is gone, and inventing one is the same defect the
      // row is about.
      expect((await getRun(noLease)).state, 'a run with no lease was reclaimed on no evidence').toBe('running');
      const line = abandonedRunsOutcomeLine(out);
      expect(line).toContain('leaseMissing=');
    } finally {
      await dropRuns(ids);
    }
  });
});

describe('BE-059: a sweep that did not run is never silent', () => {
  const ran = (patch: Partial<SweepAbandonedRunsOutcome> = {}): SweepAbandonedRunsOutcome => ({
    status: 'ran',
    abandoned: 0,
    audited: 0,
    auditFailed: 0,
    unaudited: 0,
    auditBudgetExhausted: false,
    deferredInGrace: 0,
    leaseMissing: 0,
    abandonedIds: [],
    ...patch,
  });

  it('prints a line for every status that is not a completed pass, and none for a clean one', () => {
    // THE POSITIVE CONTROL, first: a pass that DID act prints a line with its
    // count in it. Without this, "always non-null" would satisfy every
    // assertion below and the whole test would be vacuous.
    const acted = abandonedRunsOutcomeLine(ran({ abandoned: 3, audited: 3, abandonedIds: ['a', 'b', 'c'] }));
    expect(acted, 'a pass that abandoned three runs printed nothing').toBeTruthy();
    expect(acted).toContain('abandoned=3');

    for (const status of ['unavailable', 'skipped-shutdown', 'skipped-overlap', 'failed'] as const) {
      const outcome = ran({ status, ...(status === 'failed' ? { error: 'boom' } : {}) });
      const line = abandonedRunsOutcomeLine(outcome);
      expect(line, `a pass that ended "${status}" printed nothing, so it is indistinguishable from a wired sweep that found nothing`).toBeTruthy();
      expect(line).toContain(status.toUpperCase());
      // A non-`ran` pass reports its numbers and names the counters it never
      // asked, rather than printing zeros that read as measurements.
      expect(line).toContain('deferredInGrace=notRead');
      expect(line).toContain('leaseMissing=notRead');
      // These four stopped BEFORE the flip, so claiming nothing was reclaimed is
      // the truth for them.
      expect(line).toContain('no run was reclaimed');
    }

    // THE COUNTERWEIGHT THE FIRST VERSION OF THIS TEST GOT WRONG. It asserted
    // "no run was reclaimed" for EVERY non-`ran` status, which is only true of a
    // pass that stopped BEFORE the flip - so it also asserted the falsehood for
    // a pass cut short after it, which is the case an operator most needs to
    // read. The wording follows the number now.
    const stoppedLate = abandonedRunsOutcomeLine(ran({ status: 'skipped-shutdown', abandoned: 3, audited: 1, unaudited: 2 }));
    expect(stoppedLate).toContain('WERE reclaimed before the pass stopped');
    expect(stoppedLate, 'a pass that reclaimed rows said it reclaimed none').not.toContain('no run was reclaimed');

    // The healthy, boring pass is quiet - and ONLY it. This is the case that
    // makes the lines above worth reading: one line per non-`ran` status is
    // unreadable if a clean pass also prints.
    expect(abandonedRunsOutcomeLine(ran()), 'a clean pass printed a line, which trains an operator to ignore the real ones').toBeNull();

    // The two facts that are not a success but are not a failure either: a HOLD
    // (an owner past its lease) and an invisible row. Both print.
    expect(abandonedRunsOutcomeLine(ran({ deferredInGrace: 1 }))).toContain('deferredInGrace=1');
    expect(abandonedRunsOutcomeLine(ran({ leaseMissing: 1 }))).toContain('leaseMissing=1');
    // An audit backlog prints too, rather than being folded into the count that
    // was successfully recorded.
    expect(abandonedRunsOutcomeLine(ran({ abandoned: 5, audited: 2, unaudited: 3 }))).toContain('unaudited=3');
    expect(abandonedRunsOutcomeLine(ran({ abandoned: 1, audited: 0, auditFailed: 1 }))).toContain('auditFailed=1');
  });

  it('the per-pass audit cap bounds the NARRATION, and the difference is reported as a backlog', async () => {
    await requireDb('be059/audit-cap');

    // THE FIRST VERSION OF THIS TEST WAS `expect(ABANDONED_RUN_AUDIT_SAMPLE)
    // .toBeGreaterThan(0)`, with a comment describing a cap-of-1 case it never
    // performed. It could not fail: delete the `take:`, raise the constant, or
    // remove the cap entirely and it stayed green. That is the unfailable-test
    // class this row exists to end, shipped inside the fix for it. This version
    // drives the cap.
    const at = Date.now();
    // Pass 1: the DEFAULT cap, which must name all three. This is the positive
    // control for the injection - without it, "audited: 1" below is satisfied by
    // a sweep that names one row whatever the cap says, which is the shape the
    // first version of this test had.
    const all: string[] = [];
    for (let i = 0; i < 3; i += 1) all.push(await plantCrashedRun(`capall${i}`, { leaseAgeMs: 2 * 60 * 60_000 }, at));
    let unInjected: SweepAbandonedRunsOutcome;
    try {
      unInjected = await sweepAbandonedRuns(at);
      expect(unInjected.status).toBe('ran');
      expect(unInjected.abandoned, 'the default pass reclaimed nothing, so it is no control for anything').toBeGreaterThanOrEqual(3);
      expect(unInjected.audited, 'the default cap did not name every row it reclaimed, so the injected "1" below proves nothing').toBe(unInjected.abandoned);
      expect(unInjected.unaudited).toBe(0);
      // Read off the constant, so a retune cannot make this silently false.
      expect(ABANDONED_RUN_AUDIT_SAMPLE, 'the shipped cap cannot express the case this test drives').toBeGreaterThanOrEqual(3);
    } finally {
      await dropRuns(all);
    }

    // Pass 2: the same shape under an injected cap of 1, on FRESH rows - planted
    // after pass 1 committed, because a row that pass already abandoned is not a
    // candidate for this one and a test that ignored that would be measuring the
    // first sweep's leftovers.
    const ids: string[] = [];
    for (let i = 0; i < 3; i += 1) ids.push(await plantCrashedRun(`cap${i}`, { leaseAgeMs: 2 * 60 * 60_000 }, at));
    try {
      const out = await sweepAbandonedRuns(at, { auditSample: 1 });
      expect(out.status).toBe('ran');
      // The RECLAIM is not capped: all three rows are flipped. Only the naming
      // is. That distinction is the whole reason the cap exists and the reason
      // `unaudited` is a separate counter from `abandoned`.
      expect(out.abandoned, 'the cap leaked into the reclaim, which is one indexed statement and must not be capped').toBeGreaterThanOrEqual(3);
      for (const id of ids) expect((await getRun(id)).state, `row ${id} was not reclaimed`).toBe('abandoned');
      // And the two rows the cap left unnamed are REPORTED, not quietly
      // dropped: a sweep that names one of three and prints a tidy line is the
      // absence this row is about, one level down.
      expect(out.audited, 'the cap did not bound the audit loop').toBe(1);
      expect(out.unaudited, 'two reclaimed runs were left unnamed and not reported').toBeGreaterThanOrEqual(2);
      expect(out.unaudited).toBe(out.abandoned - (out.audited + out.auditFailed));
      const line = abandonedRunsOutcomeLine(out);
      expect(line).toContain(`unaudited=${out.unaudited}`);
      // And exactly one audit row exists, for the one run that was named.
      const rows = await prisma.auditEvent.count({ where: { action: 'operation_run.abandoned', targetId: { in: ids } } });
      expect(rows, 'the cap bounded the loop but not the audit records it wrote').toBe(1);
      // The structural property the budget exists for. It is what keeps a
      // two-backend postgres deployment from printing an impossible set.
      expect(out.audited).toBeLessThanOrEqual(out.abandoned);
    } finally {
      await dropRuns([...all, ...ids]);
    }
  });

  it('never reports audited > abandoned, even when the confirmation re-read sees rows this pass did not flip', async () => {
    await requireDb('be059/audit-budget');

    // THE TWO-BACKEND INTERLEAVING, staged. The confirmation re-read proves a
    // row is `abandoned`; it does NOT prove this pass flipped it. Here the pass
    // reclaims nothing itself while the re-read finds rows a rival already
    // abandoned - which is exactly what happens when two backends straddle the
    // sample read and the `updateMany`. Budgeting the loop by the reclaim is what
    // makes `audited <= abandoned` structural rather than a hope about topology.
    const at = Date.now();
    const dead = await plantCrashedRun('budget', { leaseAgeMs: 2 * 60 * 60_000 }, at);
    // Flip the fixture out from under the pass, between the sample read and the
    // confirmation re-read, by spying at the call production makes.
    const realUpdateMany = (prisma.operationRun as any).updateMany.bind(prisma.operationRun);
    const spy = vi.spyOn(prisma.operationRun as any, 'updateMany').mockImplementation(async (...args: any[]) => {
      const res = await realUpdateMany(...args);
      // The rival acts: our fixture becomes `abandoned` without us doing it.
      await realUpdateMany({ where: { id: dead }, data: { state: 'abandoned' } });
      return { count: 0 };
    });
    let out: SweepAbandonedRunsOutcome;
    try {
      out = await sweepAbandonedRuns(at);
    } finally {
      spy.mockRestore();
    }

    expect(out.status).toBe('ran');
    // POSITIVE CONTROL: the rival really did abandon it, so the re-read below
    // has something to find and this is not a sweep that simply saw nothing.
    expect((await getRun(dead)).state).toBe('abandoned');
    expect(out.abandoned, 'the pass under test flipped a row, so the rival interleaving was not staged').toBe(0);
    expect(out.audited, 'a pass that flipped nothing credited itself with an abandonment').toBe(0);
    expect(out.abandonedIds).toEqual([]);
    expect(out.unaudited).toBe(0);
  });

  // THE SIBLING OF THE CASE ABOVE, AND THE ONE THAT ACTUALLY PINS THE BUDGET.
  //
  // MEASURED 2026-09-29: the case above is GREEN with `let budget = reclaimed`
  // replaced by `Number.POSITIVE_INFINITY`. It cannot fail, and the reason is
  // structural rather than a missing assertion - when `reclaimed` is 0 the
  // dynamic import is guarded by `if (reclaimed > 0 && confirmedIds.size > 0)`,
  // so `appendAuditFn` is null and the loop takes the `!appendAuditFn` branch.
  // `audited` is then 0 because NOBODY COULD WRITE A RECORD, not because the
  // budget stopped the loop. It measures the import guard, and its comment
  // claimed it measured the budget.
  //
  // So the budget needs a case the import guard cannot mask: a pass that reclaims
  // rows AND whose confirmation re-read finds MORE rows than it reclaimed. That
  // is reachable, and it is what the two-backend interleaving looks like when the
  // rival is not a total winner - A's `updateMany` matches 1 of the 2 rows B
  // flipped, so A reports `abandoned: 1` and its re-read finds 2.
  it('stops naming rows at the reclaim count when the confirmation re-read finds rows a rival flipped', async () => {
    await requireDb('be059/audit-budget-partial');

    const at = Date.now();
    const mine = await plantCrashedRun('partial-mine', { leaseAgeMs: 2 * 60 * 60_000 }, at);
    const rivals = await plantCrashedRun('partial-rival', { leaseAgeMs: 2 * 60 * 60_000 }, at);

    // The rival lands BEFORE this pass's `updateMany`, on exactly ONE row - so
    // `reclaimed` is 1 (non-zero, the import guard is satisfied and
    // `appendAuditFn` is real) while the confirmation re-read finds 2. ORDER
    // MATTERS and the first version of this got it backwards: letting the pass's
    // own `updateMany` run first flipped BOTH rows, so `reclaimed` was 2, there
    // was no interleaving at all, and the case failed on its own control.
    // Injected with `vi.spyOn` at the call production makes, and every update is
    // a REAL one: no count is faked, so `reclaimed` is a genuine statement about
    // a statement that really ran.
    const realUpdateMany = (prisma.operationRun as any).updateMany.bind(prisma.operationRun);
    const spy = vi.spyOn(prisma.operationRun as any, 'updateMany').mockImplementation(async (...args: any[]) => {
      await realUpdateMany({ where: { id: rivals }, data: { state: 'abandoned' } });
      return realUpdateMany(...args);
    });
    let out: SweepAbandonedRunsOutcome;
    try {
      out = await sweepAbandonedRuns(at);
    } finally {
      spy.mockRestore();
    }

    expect(out.status).toBe('ran');
    // BOTH fixtures really are `abandoned`, so the re-read below has two rows to
    // find and "the loop stopped early" cannot be satisfied by a re-read that
    // only ever saw one. This is the positive control the sibling lacks: here
    // the pass under test DID reclaim a row, so the import was not skipped.
    expect((await getRun(mine)).state, 'the pass under test did not reclaim its own row').toBe('abandoned');
    expect((await getRun(rivals)).state, 'the rival did not flip its row, so nothing was staged').toBe('abandoned');
    expect(out.abandoned, 'the pass reported no reclaim, so the budget below is not exercised').toBeGreaterThanOrEqual(1);

    // THE GUARD. A pass may name at most as many rows as it reclaimed. With the
    // budget removed the loop names BOTH confirmed rows - the rival's included -
    // and credits itself with an abandonment it did not perform, into a permanent
    // hash chain.
    //
    // Stated as a RELATIONSHIP rather than as `abandoned === 1` on purpose: a
    // sibling suite's leftover `running` row is legitimately reclaimed here, and
    // an exact count would make this case fail for a reason that has nothing to
    // do with the guard. The rival's exclusion is what is specific to the
    // interleaving, so that is what is asserted.
    expect(out.audited, 'the pass named more rows than it reclaimed').toBe(out.abandoned);
    expect(out.abandonedIds, 'the rival row was named by a pass that did not flip it').not.toContain(rivals);
    expect(out.abandonedIds).toContain(mine);
    // The structural property, restated as the arithmetic that makes it visible.
    expect(out.audited).toBeLessThanOrEqual(out.abandoned);
  });
});

describe('BE-059: the sweeper is wired into the shipped boot and arms through the registry', () => {
  // These two cases exist because the pre-fix defect was a MISSING WIRING, and a
  // test of the sweep function cannot see a module nobody imports. Each one
  // boots a real child process, because the wiring only exists at import time
  // under `NODE_ENV !== 'test'`.
  const CHILD_MAIN = String.raw`
  import path from 'node:path';
  import { pathToFileURL } from 'node:url';
  const backendDir = process.env.VMR_BE059_BACKEND;
  const mainUrl = pathToFileURL(path.join(backendDir, 'src', 'main.ts')).href;
  const registryUrl = pathToFileURL(path.join(backendDir, 'src', 'worker', 'worker-registry.ts')).href;
  try {
    await import(mainUrl);
    const { registeredWorkers } = await import(registryUrl);
    process.stdout.write('###BE059###' + JSON.stringify({ registered: registeredWorkers() }) + '\n');
  } catch (e) {
    process.stdout.write('###BE059###' + JSON.stringify({ error: String(e && e.message || e).slice(0, 300) }) + '\n');
  }
  process.exit(0);
  `;

  const CHILD_WORKER = String.raw`
  import path from 'node:path';
  import { pathToFileURL } from 'node:url';
  const workerDir = process.env.VMR_BE059_WORKER;
  // Count every timer handle armed while the module is being imported, so the
  // positive control ("this module armed something at all") does not depend on
  // the registry exposing a handle count it deliberately does not expose.
  const armed = [];
  const rST = globalThis.setTimeout, rSI = globalThis.setInterval;
  const rCT = globalThis.clearTimeout, rCI = globalThis.clearInterval;
  globalThis.setTimeout = (fn, ms, ...r) => { const h = rST(fn, ms, ...r); armed.push(h); return h; };
  globalThis.setInterval = (fn, ms, ...r) => { const h = rSI(fn, ms, ...r); armed.push(h); return h; };
  globalThis.clearTimeout = (h) => { const i = armed.indexOf(h); if (i >= 0) armed.splice(i, 1); return rCT(h); };
  globalThis.clearInterval = (h) => { const i = armed.indexOf(h); if (i >= 0) armed.splice(i, 1); return rCI(h); };
  const sleep = (ms) => new Promise((r) => rST(r, ms));
  try {
    await import(pathToFileURL(path.join(workerDir, 'abandoned-runs-sweep.ts')).href);
    const regUrl = pathToFileURL(path.join(workerDir, 'worker-registry.ts')).href;
    const { registeredWorkers, shutdownWorkers } = await import(regUrl);
    const armedBefore = armed.length;
    const registered = registeredWorkers();
    const report = await shutdownWorkers({ timeoutMs: 1000 });
    // A window for a surviving timer to fire, which is the property the drain
    // exists to guarantee.
    await sleep(200);
    process.stdout.write('###BE059###' + JSON.stringify({ registered, armedBefore, armedAfter: armed.length, report }) + '\n');
  } catch (e) {
    process.stdout.write('###BE059###' + JSON.stringify({ error: String(e && e.message || e).slice(0, 300) }) + '\n');
  }
  process.exit(0);
  `;

  function runChild(script: string, env: Record<string, string>): any {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-be059-'));
    const file = path.join(dir, 'child.mjs');
    fs.writeFileSync(file, script, 'utf8');
    let cwd = backendDir;
    for (let up = backendDir; ; up = path.dirname(up)) {
      if (fs.existsSync(path.join(up, 'node_modules', 'tsx'))) { cwd = up; break; }
      if (path.dirname(up) === up) break;
    }
    try {
      const res = spawnSync(process.execPath, ['--import', 'tsx', file], {
        cwd,
        encoding: 'utf8',
        timeout: 90_000,
        env: {
          ...process.env,
          // NOT 'test': every worker self-schedules only outside a test env, and
          // the registration under test is the one a real boot arms.
          NODE_ENV: 'development',
          LOG_LEVEL: 'silent',
          // Port 0 = an ephemeral bind, so this cannot collide with the
          // documented 3000/3001 or with another lane's live server.
          PORT: '0',
          // Configured but unreachable, so the boot performs no egress and no
          // writes. Every sweeper bails at its own `isDbAvailable()` guard.
          DATABASE_URL: 'file:./be059-nonexistent/absent.db',
          MSRC_DISABLED: '1',
          EPSS_REFRESH: 'off',
          NATS_URL: '',
          ...env,
        },
      });
      const marker = (res.stdout || '').split('###BE059###');
      if (marker.length < 2) {
        throw new Error(`child produced no report (exit ${res.status})\nSTDOUT:\n${res.stdout || ''}\nSTDERR:\n${res.stderr || ''}`);
      }
      return JSON.parse(marker[1].trim());
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }

  it('the shipped entrypoint registers the sweeper', () => {
    // THE BOOT IS THE POSITIVE CONTROL for this file's whole premise. If
    // `main.ts` did not import the module, nothing below would be running in a
    // deployment - which is the pre-fix state, in which every other test in this
    // file is still green.
    const r = runChild(CHILD_MAIN, { VMR_BE059_BACKEND: backendDir });
    expect(r.error, `the entrypoint failed to import: ${r.error ?? ''}`).toBeFalsy();
    expect(Array.isArray(r.registered), 'the registry was not readable from the booted entrypoint').toBe(true);
    // More than just this worker: a registry holding exactly one entry would
    // satisfy the next line and mean the boot was not a real boot.
    expect(r.registered.length).toBeGreaterThan(1);
    expect(r.registered).toContain('abandoned-runs-sweep');
  // MEASUREMENT: 1,467 ms on this machine for the entrypoint boot and 410 ms for the
  // single-module drain (both are real child processes through tsx). 30s is a
  // ~20x margin over the measurement and deliberately BELOW runChild spawnSync 90s
  // ceiling, so a hang fails as a test timeout rather than as a silent kill.
  }, 30_000);

  it('the module arms its timers THROUGH the registry, and the drain clears every one of them', () => {
    const r = runChild(CHILD_WORKER, { VMR_BE059_WORKER: here });
    expect(r.error, `the worker failed to import: ${r.error ?? ''}`).toBeFalsy();
    // POSITIVE CONTROL, before the survival claim: the import armed something.
    // "No timer survived the drain" is satisfied by a module that armed none.
    expect(r.armedBefore, 'the module armed no timer at all, so the drain proves nothing').toBeGreaterThan(0);
    expect(r.registered).toContain('abandoned-runs-sweep');
    // Attribution BY NAME, which is the part that cannot be satisfied by some
    // other module's registration.
    expect(r.report.clearedTimers, 'the registry did not report clearing this worker\'s timers').toContain('abandoned-runs-sweep');
    expect(r.report.errors ?? []).toEqual([]);
    expect(r.armedAfter, 'a timer handle survived the drain').toBe(0);
  // MEASUREMENT: 1,467 ms on this machine for the entrypoint boot and 410 ms for the
  // single-module drain (both are real child processes through tsx). 30s is a
  // ~20x margin over the measurement and deliberately BELOW runChild spawnSync 90s
  // ceiling, so a hang fails as a test timeout rather than as a silent kill.
  }, 30_000);

  // THE DRAIN IS REGISTERED, not merely implemented. `drainAbandonedRunsSweep`
  // existing and being correct is worth nothing if the registration does not
  // carry it, and the sibling case above is green with `drain:` deleted from the
  // `registerWorker` call - which is exactly the shape the review described: a
  // worker that is not a participant in the shutdown sequence, indistinguishable
  // in the report from one that drained instantly.
  //
  // THIS IS THE ONLY OBSERVATION THAT CAN DISTINGUISH THE TWO. A worker with no
  // `drain` is simply filtered out of the drain phase, so it appears in NEITHER
  // `drained` nor `undrained`; a worker whose drain settles appears in `drained`.
  // `main-shutdown-contract.test.ts` cannot catch the difference: its floor is
  // `drained >= 9` (a COUNT, and "0 is a legitimate answer"), so removing a
  // participant can only ever make that number go down, and 9 is met by the
  // workers that remain. Reading that report is not reading this one.
  it('the registration carries a drain, so the registry reports this worker as drained rather than omitting it', () => {
    const r = runChild(CHILD_WORKER, { VMR_BE059_WORKER: here });
    expect(r.error, `the worker failed to import: ${r.error ?? ''}`).toBeFalsy();
    // POSITIVE CONTROL, before the claim. The module registered at all, and the
    // registry really ran a shutdown that produced a report - so an empty
    // `drained` below is this worker's doing rather than a harness that never
    // drained anything.
    expect(r.registered).toContain('abandoned-runs-sweep');
    expect(r.report, 'the registry produced no shutdown report at all').toBeTruthy();
    expect(r.report.clearedTimers ?? [], 'the registry cleared nothing, so this harness proves nothing').toContain('abandoned-runs-sweep');

    // The claim. In this child the module is the ONLY registration and no pass is
    // in flight, so a registered drain settles immediately and must be NAMED.
    expect(r.report.drained ?? [], 'the worker registered no drain, so shutdownWorkers never waits for a pass in flight and main.ts can cut a committed reclaim in half').toContain('abandoned-runs-sweep');
    // And it drained rather than timed out: with nothing in flight the drain
    // resolves at once, so `undrained` here would mean the drain itself is broken.
    expect(r.report.undrained ?? []).not.toContain('abandoned-runs-sweep');
    expect(r.report.errors ?? []).toEqual([]);
  // MEASUREMENT: 506 ms on this machine for the single-module child boot through
  // tsx. 30s is a ~60x margin, deliberately BELOW runChild's 90s spawnSync ceiling
  // so a hang fails as a test timeout rather than as a silent kill.
  }, 30_000);
});
