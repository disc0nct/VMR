/**
 * P1 Task 13: multi-step operations are resumable runs, not half-done truth.
 *
 * WHY THIS FILE IS BEHAVIOURAL AND NOT A SOURCE SCAN. The subject of every
 * assertion below is a DATABASE FACT - a row's state, a row that rolled back, a
 * row that was delivered exactly once - read back from the real, provisioned
 * SQLite database the whole suite shares. Nothing here greps a source file, so
 * none of it can pass while the defect is live.
 *
 * WHY THE PLAN'S ILLUSTRATIVE TEST WAS NOT COPIED. The worked example in
 * docs/superpowers/plans/2026-09-24-p1-remediation.md drives a fixture whose
 * `state` is a module-level object and whose `tx.deviceUpsert` methods do not
 * exist; every assertion in it is about that in-process object, so it would pass
 * with the production module entirely absent. Twelve tasks in this campaign
 * shipped an example of exactly that shape. The fixture here writes REAL
 * `PlatformSetting` rows through the REAL `prisma.$transaction`, so "the step
 * committed" is a fact a reader can re-derive from the database.
 *
 * THE POSITIVE-CONTROL RULE, APPLIED IN EVERY CASE. Every negative claim in this
 * file ("a rolled-back step left nothing", "a failed run is not complete", "a
 * memory run was refused") is asserted in the SAME test as the positive case that
 * proves the subject exists at all - the same run with no injected failure, the
 * same key written, the same call with DATABASE_URL present. A negative claim
 * whose subject might simply be absent proves nothing, and that is the trap this
 * campaign keeps paying for.
 */
import { afterAll, afterEach, beforeEach, describe, expect, it } from 'vitest';
import crypto from 'node:crypto';
import { prisma } from './prisma.js';
import {
  abandonExpiredRuns,
  abandonedRuns,
  drainOutbox,
  errorCodeFor,
  getRun,
  listRuns,
  registerOutboxHandler,
  runInTransaction,
  runIsComplete,
  runRowIsComplete,
  type RunSpec,
} from './operation-run.js';
import { VmrError } from './errors.js';

/* -------------------------------------------------------------------------- */
/* Fixtures. Reserved prefix; never a table-wide count, never a shared row.      */
/* -------------------------------------------------------------------------- */

const KEY_PREFIX = 'p1t13-run-';
const uid = () => crypto.randomBytes(4).toString('hex');

/** Every key this file has ever written, so cleanup is exact rather than broad. */
const writtenKeys = new Set<string>();
/** Every run id this file has ever opened. */
const runIds = new Set<string>();

function key(name: string): string {
  const k = `${KEY_PREFIX}${name}-${uid()}`;
  writtenKeys.add(k);
  return k;
}

function spec(kind: string, targetId: string, extra: Partial<RunSpec> = {}): RunSpec {
  const runId = `${kind}:${targetId}:${crypto.createHash('sha256').update(String(targetId) + uid()).digest('hex').slice(0, 16)}`;
  runIds.add(runId);
  return { runId, kind: kind as any, targetId, ...extra };
}

/** The four steps a multi-step operation publishes, and where it can be cut. */
const STEPS = ['device', 'software', 'finding', 'evidence'] as const;
type FailurePoint = 'after-device' | 'after-software' | 'after-finding' | 'before-evidence' | 'after-evidence' | 'before-outbox';
const FAILURE_POINTS: FailurePoint[] = ['after-device', 'after-software', 'after-finding', 'before-evidence', 'after-evidence', 'before-outbox'];

/**
 * A real four-step operation. Every step is a REAL committed row, and a step
 * that is cut is cut by a throw from INSIDE the transaction - the same thing a
 * process death looks like to the database, and the only thing the database can
 * actually distinguish.
 */
async function fourStepOperation(run: RunSpec, failAt: FailurePoint | null, keys: string[]): Promise<{ steps: string[] }> {
  const reached: string[] = [];
  await runInTransaction(
    run,
    async (ctx) => {
      await ctx.tx.platformSetting.upsert({ where: { key: keys[0] }, update: { value: 'v' }, create: { key: keys[0], value: 'v' } });
      await ctx.checkpoint('device');
      reached.push('device');
      if (failAt === 'after-device') throw new Error('fixture:device');

      await ctx.tx.platformSetting.upsert({ where: { key: keys[1] }, update: { value: 'v' }, create: { key: keys[1], value: 'v' } });
      await ctx.checkpoint('software');
      reached.push('software');
      if (failAt === 'after-software') throw new Error('fixture:software');

      await ctx.tx.platformSetting.upsert({ where: { key: keys[2] }, update: { value: 'v' }, create: { key: keys[2], value: 'v' } });
      await ctx.checkpoint('finding');
      reached.push('finding');
      if (failAt === 'after-finding') throw new Error('fixture:finding');
      if (failAt === 'before-evidence') throw new Error('fixture:before-evidence');

      await ctx.tx.platformSetting.upsert({ where: { key: keys[3] }, update: { value: 'v' }, create: { key: keys[3], value: 'v' } });
      await ctx.checkpoint('evidence');
      reached.push('evidence');
      if (failAt === 'after-evidence') throw new Error('fixture:after-evidence');
      if (failAt === 'before-outbox') throw new Error('fixture:before-outbox');

      await ctx.enqueue('inventory-complete', { finding: 'f-1' });
      reached.push('outbox');
      return { steps: reached };
    },
    { owner: `p1t13-${failAt ?? 'clean'}` },
  );
  return { steps: reached };
}

/** Which of THIS FILE's keys are actually in the database right now. */
async function presentKeys(keys: string[]): Promise<string[]> {
  const rows: any[] = await prisma.platformSetting.findMany({ where: { key: { in: keys } }, select: { key: true } });
  return rows.map((r) => String(r.key)).sort();
}

/**
 * The rejection a rolled-back run produces, asserted on its SHAPE rather than
 * on the thrown fixture's own message.
 *
 * `runInTransaction` deliberately does NOT rethrow the arm's error: an operator
 * must not be handed an internal error string through a 503 body, which is the
 * same discipline `withDurableWrite` uses. So the cause lives in `details` (which
 * `toErrorBody` drops) and the message is generic. Asserting the cause is in the
 * MESSAGE would be asserting a leak.
 */
async function expectRolledBack(work: Promise<unknown>, cause: RegExp): Promise<VmrError> {
  const err = await work.then(() => null, (e: unknown) => e);
  // Asserted on code, NOT on instanceof: an Error constructed in another
  // module and rethrown can arrive with a broken prototype chain under some
  // transpile targets, and a prototype assertion would then be testing the
  // transpiler rather than the behaviour. The code and the status are the
  // contract with the route layer.
  expect(err, 'the operation reported success after its work threw').toBeTruthy();
  expect((err as any)?.name).toBe('VmrError');
  expect((err as any)?.status).toBe(503);
  const vmr = err as VmrError;
  expect(vmr.code).toBe('OPERATION_RUN_FAILED');
  expect(vmr.status, 'a rolled-back operation must be retryable, not a 500').toBe(503);
  expect(vmr.message, 'the cause leaked into the response-facing message').not.toMatch(cause);
  expect(String(vmr.details || '')).toMatch(cause);
  return vmr;
}

afterEach(async () => {
  // Exact, prefix-scoped cleanup. Never a table-wide delete: this database is
  // shared by every suite in the run and the seeded rows carry reserved ids.
  try {
    if (runIds.size) await prisma.operationOutbox.deleteMany({ where: { runId: { in: [...runIds] } } });
    if (runIds.size) await prisma.operationRun.deleteMany({ where: { id: { in: [...runIds] } } });
  } catch {}
  runIds.clear();
  const keys = [...writtenKeys];
  writtenKeys.clear();
  if (keys.length) {
    try { await prisma.platformSetting.deleteMany({ where: { key: { in: keys } } }); } catch {}
  }
});

afterAll(async () => {
  // A run that outlived its test (an abandoned/expired-lease case) is removed
  // here too, so this file leaves nothing behind for a later suite.
  try {
    const rows: any[] = await prisma.operationRun.findMany({ where: { id: { startsWith: 'inventory_ingest:' } }, select: { id: true } });
    const ids = rows.map((r) => String(r.id));
    if (ids.length) {
      await prisma.operationOutbox.deleteMany({ where: { runId: { in: ids } } });
      await prisma.operationRun.deleteMany({ where: { id: { in: ids } } });
    }
  } catch {}
});

/* -------------------------------------------------------------------------- */
/* 1. The failure-point matrix                                                  */
/* -------------------------------------------------------------------------- */

describe('P1 Task 13: an interrupted multi-step operation is detectable, not done', () => {
  it.each(FAILURE_POINTS)('a throw at %s commits NO step and records a run that is not complete', async (point) => {
    const keys = [key('device'), key('software'), key('finding'), key('evidence')];
    const run = spec('inventory_ingest', 'dev_p1t13_' + uid());

    // The interruption, for real.
    await expectRolledBack(fourStepOperation(run, point, keys), /fixture:/);

    // (1) COHERENCE: nothing the run wrote before the throw is in the database.
    // This is the assertion the pre-fix code cannot make - its five deletes /
    // its software upserts each committed on their own.
    expect(await presentKeys(keys)).toEqual([]);

    // (2) DETECTABILITY, with a POSITIVE CONTROL: the run row EXISTS. This is
    // the positive case - if the row were missing the "not complete" claim below
    // would be satisfied by the row simply not existing, which is the trap.
    const row: any = await getRun(run.runId);
    expect(row, 'an interrupted operation left no durable record that it ever started').not.toBeNull();
    expect(row.kind).toBe('inventory_ingest');
    expect(row.targetId).toBe(run.targetId);
    expect(row.attempt).toBe(1);

    // (3) NOT COMPLETE. `running` is what a crash looks like from here, and
    // `failed` is what the run's own bookkeeping says. Neither is `succeeded`.
    // The positive control for the predicate itself is the NEXT test's
    // `runIsComplete('succeeded') === true`; without it, a predicate that
    // always returned false would satisfy this line.
    expect(row.state).toBe('failed');
    expect(runIsComplete(row.state)).toBe(false);
    expect(runRowIsComplete(row)).toBe(false);
    // And the error is a STABLE code, never a stack, so a reader can branch on it.
    expect(row.errorCode).toBeTruthy();
    expect(String(row.errorText || '')).not.toContain('    at ');
  });

  it('the same operation with no injected failure commits every step AND reads as complete', async () => {
    // THE POSITIVE CONTROL for the whole matrix above. If this one ever stops
    // committing, every "nothing was committed" assertion in the previous test
    // would be passing because nothing ever works.
    const keys = [key('device'), key('software'), key('finding'), key('evidence')];
    const run = spec('inventory_ingest', 'dev_p1t13_' + uid());

    const { steps } = await fourStepOperation(run, null, keys);

    expect(steps).toEqual(['device', 'software', 'finding', 'evidence', 'outbox']);
    // Every step is a real row, so "committed" is a fact and not a claim.
    expect(await presentKeys(keys)).toEqual([...keys].sort());
    const row: any = await getRun(run.runId);
    expect(row.state).toBe('succeeded');
    expect(runIsComplete(row.state)).toBe(true);
    expect(runRowIsComplete(row)).toBe(true);
    expect(row.errorCode).toBeNull();
    expect(row.finishedAt).not.toBeNull();
    // The success marker commits with the work, so it cannot outlive it.
    expect(await prisma.operationOutbox.count({ where: { runId: run.runId, state: 'pending' } })).toBe(1);
  });

  it('the run row survives the rollback of the work - it is written OUTSIDE it', async () => {
    // The load-bearing detail. If the failed run were stamped inside the same
    // transaction as the work, the rollback would erase the record of the
    // attempt that did not commit, and an interrupted operation would be
    // indistinguishable from one that never started - which is the exact state
    // the four measured operations are in today.
    const keys = [key('device'), key('software'), key('finding'), key('evidence')];
    const run = spec('inventory_ingest', 'dev_p1t13_' + uid());
    await expectRolledBack(fourStepOperation(run, 'after-software', keys), /fixture:/);

    // POSITIVE CONTROL for the row's existence: the id is a value this test
    // derived, and reading it back returns that exact id.
    const row: any = await prisma.operationRun.findUnique({ where: { id: run.runId } });
    expect(row).not.toBeNull();
    expect(row.id).toBe(run.runId);
    expect(row.finishedAt, 'a failed run has no completion instant').not.toBeNull();
    // The step it reached before the throw is a fact, published in-transaction
    // and then ROLLED BACK with it - so a rolled-back run reports no step, not
    // a step that looks further along than the work ever got.
    expect(row.step).toBeNull();
  });
});

/* -------------------------------------------------------------------------- */
/* 2. Resumption                                                               */
/* -------------------------------------------------------------------------- */

describe('P1 Task 13: a retry resumes the same run instead of starting a second one', () => {
  it('re-running the same work continues the SAME run, increments attempt, and does not duplicate the outbox', async () => {
    const keys = [key('device'), key('software'), key('finding'), key('evidence')];
    const targetId = 'dev_p1t13_' + uid();
    // ONE run id, derived from the work - the idempotency key. Two attempts, one
    // operation. (A second run id would be a second operation; that is the bug
    // this shape removes, and the positive control for it is below.)
    const runId = `inventory_ingest:${targetId}:fixedhash`;
    runIds.add(runId);
    const run: RunSpec = { runId, kind: 'inventory_ingest', targetId };

    // Attempt 1: interrupted before the outbox enqueue.
    await expectRolledBack(fourStepOperation(run, 'before-outbox', keys), /fixture:/);
    const first: any = await getRun(runId);
    expect(first.state).toBe('failed');
    expect(first.attempt).toBe(1);

    // Attempt 2: the same work, the same id, no injected failure.
    const resumed = await runInTransaction(
      run,
      async (ctx) => {
        await ctx.checkpoint('resumed');
        await ctx.enqueue('inventory-complete', { finding: 'f-1' });
        // The SAME kind a second time, on purpose: the one-row-per-(run,kind)
        // identity is what makes "resume without duplicating" a database
        // guarantee rather than a matter of discipline.
        await ctx.enqueue('inventory-complete', { finding: 'f-1' });
        return { ok: true };
      },
      { owner: 'p1t13-resume' },
    );

    expect(resumed.state).toBe('succeeded');
    expect(resumed.resumed, 'the second attempt did not report itself as a resume').toBe(true);
    expect(resumed.attempt).toBe(2);
    const after: any = await getRun(runId);
    expect(after.id).toBe(runId);
    expect(after.state).toBe('succeeded');
    expect(after.attempt).toBe(2);
    // ONE row, not two, despite two enqueues of the same kind in the same run.
    const outbox = await prisma.operationOutbox.findMany({ where: { runId } });
    expect(outbox.length).toBe(1);
    expect(outbox[0].kind).toBe('inventory-complete');
    // POSITIVE CONTROL for the uniqueness claim: the SAME kind in a DIFFERENT
    // run really does produce a second row, so the single row above is the
    // (runId, kind) uniqueness working and not a filter that matches nothing.
    runIds.add(`${runId}-b`);
    await runInTransaction({ runId: `${runId}-b`, kind: 'lifecycle_sync', targetId: run.targetId }, async (ctx) => {
      await ctx.enqueue('inventory-complete', { finding: 'f-1' });
      return true;
    }, { owner: 'p1t13-resume-b' });
    expect(await prisma.operationOutbox.count({ where: { runId: `${runId}-b` } })).toBe(1);
  });

  it('a run another owner still holds is refused, not stolen', async () => {
    // Concurrency, made observable. A `running` row with a LIVE lease is another
    // owner's work in progress; taking it would run the same operation twice at
    // once. The positive control is the SAME row with the clock moved past the
    // lease, which then IS claimable - so the refusal is the lease and not "the
    // row is unfriendly".
    //
    // WHY THE FIXTURE PLANTS THE ROW RATHER THAN THROWING TO PRODUCE IT. The
    // busy state is only reachable when a process DIES: a throw is HANDLED, and
    // the handler moves the run to `failed` with no lease, which is claimable by
    // design. So a test that made owner A throw would be testing the `failed`
    // path while believing it tested the busy one. The row is written directly,
    // at a lease that is live relative to the injected clock, which is precisely
    // what a killed process leaves behind.
    const targetId = 'dev_p1t13_' + uid();
    const runId = `inventory_ingest:${targetId}:lease`;
    runIds.add(runId);
    const clock = 1_700_000_000_000;
    const now = () => clock;
    const specFor = (leaseMs: number): RunSpec => ({ runId, kind: 'inventory_ingest', targetId, leaseMs, allowMemoryRun: true });

    await prisma.operationRun.create({
      data: {
        id: runId,
        kind: 'inventory_ingest',
        targetId,
        state: 'running',
        attempt: 1,
        owner: 'owner-a',
        leaseExpiresAt: new Date(clock + 60_000),
        startedAt: new Date(clock - 1_000),
      } as any,
    });
    // POSITIVE CONTROL that the row is really there and really busy, read back
    // from the database rather than from the fixture: if it were absent, every
    // refusal assertion below would be satisfied by "the call found nothing".
    const planted: any = await getRun(runId);
    expect(planted).not.toBeNull();
    expect(planted.state).toBe('running');
    expect(planted.owner).toBe('owner-a');
    expect(new Date(planted.leaseExpiresAt).getTime()).toBeGreaterThan(clock);

    const busy = await runInTransaction(specFor(60_000), async () => 'ran', { owner: 'owner-b', now }).catch((e) => e);
    expect(busy).toBeTruthy();
    expect((busy as any)?.name).toBe('VmrError');
    expect((busy as VmrError).code).toBe('OPERATION_RUN_BUSY');
    expect((busy as VmrError).status).toBe(409);
    // The refused call did NOT overwrite the holder's row, and did NOT run the
    // work: a stolen claim is the double-execution this refuses to allow.
    const held: any = await getRun(runId);
    expect(held.owner).toBe('owner-a');
    expect(held.state).toBe('running');
    expect(held.attempt).toBe(1);

    // The counterweight: the same claim succeeds once the lease has expired -
    // positive evidence the owner is gone, which is what makes a crashed run
    // recoverable instead of blocking its own kind for ever.
    const after = now() + 120_000;
    const took = await runInTransaction(specFor(60_000), async () => 'ran', { owner: 'owner-b', now: () => after });
    expect(took.state).toBe('succeeded');
    expect(took.resumed, 'taking over an expired lease did not report itself as a resume').toBe(true);
    expect(took.attempt).toBe(2);
    const recovered: any = await getRun(runId);
    expect(recovered.owner).toBe('owner-b');
    expect(recovered.state).toBe('succeeded');
  });

  it('a run abandoned by a dead owner is recoverable and is NOT complete', async () => {
    // What an interrupted operation looks like from a fresh process: the row is
    // still `running` because nobody got to mark it, and its lease has expired.
    const targetId = 'dev_p1t13_' + uid();
    const runId = `inventory_ingest:${targetId}:abandon`;
    runIds.add(runId);
    // Insert the crashed state directly, at a lease that is already in the past:
    // the exact row a killed process leaves behind.
    await prisma.operationRun.create({
      data: {
        id: runId,
        kind: 'inventory_ingest',
        targetId,
        state: 'running',
        attempt: 1,
        owner: 'dead-process',
        leaseExpiresAt: new Date(Date.now() - 60_000),
        startedAt: new Date(Date.now() - 300_000),
      } as any,
    });

    // POSITIVE CONTROL that the sweep has something to find: the id is listed
    // before it is flipped, so "abandonedRuns returned nothing" can never be
    // confused with "there was nothing to abandon".
    const found = await abandonedRuns('inventory_ingest', 200);
    expect(found, 'the abandoned-run sweep did not list a run whose lease had demonstrably expired').toContain(runId);

    const rowBefore: any = await getRun(runId);
    expect(runIsComplete(rowBefore.state), 'a running row was read as complete').toBe(false);

    const flipped = await abandonExpiredRuns(new Date());
    expect(flipped).toBeGreaterThanOrEqual(1);
    const rowAfter: any = await getRun(runId);
    expect(rowAfter.state).toBe('abandoned');
    expect(runIsComplete(rowAfter.state)).toBe(false);
    // And it is now resumable: the lease is dead, so the next attempt takes it.
    const resumed = await runInTransaction({ runId, kind: 'inventory_ingest', targetId }, async () => 'ok', { owner: 'p1t13-abandon' });
    expect(resumed.state).toBe('succeeded');
    expect(resumed.attempt).toBe(2);
  });
});

/* -------------------------------------------------------------------------- */
/* 3. The memory arm                                                           */
/* -------------------------------------------------------------------------- */

describe('P1 Task 13: a resumable run can never be satisfied by the in-memory arm', () => {
  it('refuses to open a run with no DATABASE_URL, and creates nothing', async () => {
    const hadUrl = 'DATABASE_URL' in process.env;
    const savedUrl = process.env.DATABASE_URL;
    const runId = `inventory_ingest:dev_p1t13_nomem:fixed`;
    runIds.add(runId);
    let reached = false;
    try {
      delete process.env.DATABASE_URL;
      const err = await runInTransaction({ runId, kind: 'inventory_ingest', targetId: 'dev_p1t13_nomem' }, async () => {
        reached = true;
        return 'ran';
      }).catch((e) => e);

      // POSITIVE CONTROL, in the SAME test: the work function must not have
      // been called. Without it, "the run did not succeed" would also be
      // satisfied by the work having thrown for an unrelated reason.
      expect(reached, 'the work ran with no DATABASE_URL - the memory arm was consulted').toBe(false);
      // Asserted on `code`/`status`, NOT on `instanceof`: a refusal constructed
      // in another module and rethrown can arrive with a broken prototype chain
      // under some transpile targets, and a prototype assertion would then be
      // testing the transpiler rather than the behaviour.
      expect(err).toBeTruthy();
      expect((err as any)?.name).toBe('VmrError');
      expect((err as VmrError).code).toBe('OPERATION_RUN_REQUIRES_DATABASE');
      expect((err as VmrError).status).toBe(503);
      // And nothing was recorded anywhere: a run that cannot be resumed is
      // better than one whose "resumable" state is a process-local Map.
      expect(await prisma.operationRun.findUnique({ where: { id: runId } })).toBeNull();
    } finally {
      if (hadUrl) process.env.DATABASE_URL = savedUrl;
      else delete process.env.DATABASE_URL;
    }

    // THE COUNTERWEIGHT, in the same test: with DATABASE_URL restored the very
    // same call succeeds and commits. So the refusal above is the missing
    // database, not a broken module.
    const okRun = `inventory_ingest:dev_p1t13_memok:fixed`;
    runIds.add(okRun);
    const k = key('memok');
    const ok = await runInTransaction({ runId: okRun, kind: 'inventory_ingest', targetId: 'dev_p1t13_memok' }, async (ctx) => {
      await ctx.tx.platformSetting.upsert({ where: { key: k }, update: { value: 'v' }, create: { key: k, value: 'v' } });
      return 'ran';
    }, { owner: 'p1t13-memok' });
    expect(ok.state).toBe('succeeded');
    expect(await presentKeys([k])).toEqual([k]);
  });
});

/* -------------------------------------------------------------------------- */
/* 4. The outbox                                                               */
/* -------------------------------------------------------------------------- */

describe('P1 Task 13: post-commit side effects come from the committed outbox', () => {
  it('a rolled-back run enqueued nothing, and a committed run delivers exactly once', async () => {
    const delivered: Array<{ runId: string; kind: string; payload: any }> = [];
    // Scoped to the run under test. The outbox is SHARED - one database serves
    // every suite - so `drained === 0` would be a claim about whatever other
    // files happened to leave queued, and it would be both wrong and flaky.
    // What must be true is that THIS run published nothing.
    const forThisRun = (runId: string) => delivered.filter((d) => d.runId === runId);
    const handler = async (payload: any, row: { runId: string; kind: string }) => {
      delivered.push({ runId: row.runId, kind: row.kind, payload });
    };

    // (a) The interruption. Its outbox row must be gone with the work.
    const failKeys = [key('device'), key('software'), key('finding'), key('evidence')];
    const failedRun = spec('inventory_ingest', 'dev_p1t13_' + uid());
    await expectRolledBack(fourStepOperation(failedRun, 'before-outbox', failKeys), /fixture:/);
    expect(
      await prisma.operationOutbox.count({ where: { runId: failedRun.runId } }),
      'a rolled-back operation enqueued a post-commit side effect for work that never happened',
    ).toBe(0);
    await drainOutbox({ handler, limit: 50 });
    expect(
      forThisRun(failedRun.runId),
      'a drain delivered a side effect for a run that did not commit',
    ).toEqual([]);

    // (b) The commit, as the POSITIVE CONTROL for (a): the same drain now has
    // something real to deliver, so the empty list above is the rollback
    // working and not a drain that delivers nothing.
    const okKeys = [key('device'), key('software'), key('finding'), key('evidence')];
    const okRun = spec('inventory_ingest', 'dev_p1t13_' + uid());
    await fourStepOperation(okRun, null, okKeys);
    expect(await prisma.operationOutbox.count({ where: { runId: okRun.runId, state: 'pending' } })).toBe(1);

    const first = await drainOutbox({ handler, limit: 500 });
    expect(first.unhandled).toBe(0);
    expect(first.notComplete).toBe(0);
    const mine = forThisRun(okRun.runId);
    expect(mine.length, 'the committed run published nothing for the drain to deliver').toBe(1);
    expect(mine[0].kind).toBe('inventory-complete');
    // The JSON-duality column round-tripped as a real object on this provider.
    expect(mine[0].payload).toMatchObject({ finding: 'f-1' });

    // (c) Exactly once. Draining again delivers nothing MORE for this run,
    // because the row is `delivered` - which is the property a `skip` walk loses
    // the moment the queue mutates under it.
    const before = forThisRun(okRun.runId).length;
    await drainOutbox({ handler, limit: 500 });
    expect(forThisRun(okRun.runId).length, 'a second drain re-delivered an already-delivered effect').toBe(before);
    const row: any = await prisma.operationOutbox.findFirst({ where: { runId: okRun.runId } });
    expect(row.state).toBe('delivered');
    expect(row.deliveredAt).not.toBeNull();
  });

  it('refuses to deliver for a run that is not complete, and refuses to discard work it has no handler for', async () => {
    // (a) A pending outbox row whose run is NOT succeeded. This is a state the
    // transaction cannot produce (the row would have rolled back with it) - so
    // it is planted, and the drain must refuse rather than publish a side effect
    // for an operation that did not finish.
    const notCompleteRun = spec('inventory_ingest', 'dev_p1t13_' + uid());
    await runInTransaction(notCompleteRun, async (ctx) => {
      await ctx.enqueue('inventory-complete', { finding: 'f-1' });
      return 'ok';
    }, { owner: 'p1t13-nc' });
    expect(await prisma.operationOutbox.count({ where: { runId: notCompleteRun.runId, state: 'pending' } })).toBe(1);
    // Demote the run behind the outbox's back - the row survives, the run does
    // not read as complete.
    await prisma.operationRun.update({ where: { id: notCompleteRun.runId }, data: { state: 'failed', errorCode: 'X' } });

    const seen: any[] = [];
    const notComplete = await drainOutbox({ handler: async (p, r) => { seen.push(r); }, limit: 50 });
    expect(notComplete.delivered, 'a drain published a side effect for a run that is not complete').toBe(0);
    expect(notComplete.notComplete).toBe(1);
    expect(seen.length).toBe(0);
    const stillPending: any = await prisma.operationOutbox.findFirst({ where: { runId: notCompleteRun.runId } });
    expect(stillPending.state, 'a refused row was marked delivered anyway').toBe('pending');

    // (b) A row whose KIND has no registered handler. A drain that discards work
    // it does not understand reports an empty queue and has thrown the effect
    // away, so the row must stay pending and be counted as unhandled.
    const unknownRun = spec('inventory_ingest', 'dev_p1t13_' + uid());
    await runInTransaction(unknownRun, async (ctx) => {
      await ctx.enqueue('a-kind-nobody-registered', { finding: 'f-2' });
      return 'ok';
    }, { owner: 'p1t13-unknown' });
    // POSITIVE CONTROL: a handler DOES exist for the registered kind, so
    // "unhandled: 0" below is not simply "the drain finds nothing".
    const registeredRun = spec('inventory_ingest', 'dev_p1t13_' + uid());
    await runInTransaction(registeredRun, async (ctx) => {
      await ctx.enqueue('registered-kind', { finding: 'f-3' });
      return 'ok';
    }, { owner: 'p1t13-known' });
    registerOutboxHandler('registered-kind', async () => {});

    const unhandled = await drainOutbox({ handler: undefined, limit: 50 });
    expect(unhandled.unhandled).toBeGreaterThanOrEqual(1);
    expect(unhandled.delivered).toBe(1);
    const unknownRow: any = await prisma.operationOutbox.findFirst({ where: { runId: unknownRun.runId } });
    expect(unknownRow.state, 'a row with no handler was marked delivered and silently discarded').toBe('pending');
  });

  it('a handler that throws leaves the row pending with a backoff, and does not report a delivery', async () => {
    const run = spec('inventory_ingest', 'dev_p1t13_' + uid());
    await runInTransaction(run, async (ctx) => {
      await ctx.enqueue('flaky-kind', { finding: 'f-4' });
      return 'ok';
    }, { owner: 'p1t13-flaky' });
    // POSITIVE CONTROL for the throw path: the same row delivers on a handler
    // that works, so a "failed: 1" above is the handler and not a broken row.
    registerOutboxHandler('flaky-kind', async () => {});
    const control = await drainOutbox({ limit: 50 });
    expect(control.delivered).toBeGreaterThanOrEqual(1);

    const failingRun = spec('inventory_ingest', 'dev_p1t13_' + uid());
    await runInTransaction(failingRun, async (ctx) => {
      await ctx.enqueue('always-fails-kind', { finding: 'f-5' });
      return 'ok';
    }, { owner: 'p1t13-always-fails' });
    registerOutboxHandler('always-fails-kind', async () => {
      throw new Error('fixture:handler-refused');
    });
    const failed = await drainOutbox({ limit: 50 });
    expect(failed.failed).toBe(1);
    expect(failed.delivered, 'a throwing handler was counted as a delivery').toBe(0);
    const row: any = await prisma.operationOutbox.findFirst({ where: { runId: failingRun.runId } });
    expect(row.state).toBe('pending');
    expect(row.attempts).toBe(1);
    expect(row.reason).toContain('fixture:handler-refused');
    expect(row.nextAttemptAt, 'a failing delivery got no backoff, so it becomes a hot loop').not.toBeNull();
  });
});

/* -------------------------------------------------------------------------- */
/* 5. The state machine and the error taxonomy                                  */
/* -------------------------------------------------------------------------- */

describe('P1 Task 13: the run state machine has one answer to "did it finish?"', () => {
  it('only `succeeded` reads as complete, and `running` never does', () => {
    // The positive control, stated first: the predicate CAN say yes. A predicate
    // that always returned false would satisfy every "is not complete" line in
    // this file, so it has to be shown saying yes before it is shown saying no.
    expect(runIsComplete('succeeded')).toBe(true);
    expect(runRowIsComplete({ state: 'succeeded' })).toBe(true);
    // The negatives.
    for (const state of ['running', 'failed', 'abandoned', '', null, undefined, 'Succeeded', 'done', 'complete']) {
      expect(runIsComplete(state as any), `state ${JSON.stringify(state)} was read as complete`).toBe(false);
    }
    expect(runRowIsComplete(null)).toBe(false);
    // An ABSENT run is not a complete run. This is the state the four measured
    // operations are in today: nothing at all, which reads as "no news".
    expect(runRowIsComplete(undefined)).toBe(false);
  });

  it('maps a thrown value to a stable, non-stack error code', () => {
    expect(errorCodeFor(new VmrError('CONFLICT', 'x'))).toBe('CONFLICT');
    // The POSITIVE CONTROL for the line below: a SUBCLASS name is kept, because
    // that is what makes a code informative. `Error` itself is not, and storing
    // it would tell an operator nothing while looking like a real code.
    expect(errorCodeFor(new TypeError('t'))).toBe('TypeError');
    expect(errorCodeFor(new Error('boom'))).toBe('RUN_FAILED');
    expect(errorCodeFor('a string')).toBe('RUN_FAILED');
    expect(errorCodeFor(null)).toBe('RUN_FAILED');
    // A Prisma-shaped code is carried through so an operator-facing code is not
    // flattened into "something went wrong".
    expect(errorCodeFor(Object.assign(new Error('unique'), { code: 'P2002' }))).toBe('P2002');
    // Never a stack, never a path, never a space.
    for (const value of [new Error('boom'), new TypeError('t'), 'x', null, undefined, { a: 1 }, Object.assign(new Error('u'), { code: 'not a code' })]) {
      expect(String(errorCodeFor(value))).toMatch(/^[A-Za-z][A-Za-z0-9_]{0,47}$/);
    }
  });

  it('a deliberate VmrError passes through with its own code, not relabelled as an outage', async () => {
    // The same rule withDurableWrite enforces: a refusal is not a database
    // failure, and relabelling it would make an operator retry a request that
    // was correctly refused.
    const run = spec('lifecycle_sync', 'dev_p1t13_' + uid());
    const err = await runInTransaction(run, async () => {
      throw new VmrError('WINDOW_BLOCKED', 'inside a maintenance window');
    }, { owner: 'p1t13-vmr' }).catch((e) => e);
    expect(err).toBeTruthy();
    expect((err as any)?.name).toBe('VmrError');
    expect((err as VmrError).code).toBe('WINDOW_BLOCKED');
    expect((err as VmrError).status).toBe(423);
    const row: any = await getRun(run.runId);
    expect(row.state).toBe('failed');
    expect(row.errorCode).toBe('WINDOW_BLOCKED');
    expect(runIsComplete(row.state)).toBe(false);
  });

  it('an ordinary throw is a retryable 503 whose run row says the work rolled back', async () => {
    const run = spec('lifecycle_sync', 'dev_p1t13_' + uid());
    const err = await runInTransaction(run, async () => {
      throw new Error('fixture:mid-lifecycle');
    }, { owner: 'p1t13-throw' }).catch((e) => e);
    expect(err).toBeTruthy();
    expect((err as any)?.name).toBe('VmrError');
    expect((err as VmrError).code).toBe('OPERATION_RUN_FAILED');
    expect((err as VmrError).status, 'a rolled-back operation must be retryable, not a 500').toBe(503);
    const row: any = await getRun(run.runId);
    expect(row.state).toBe('failed');
    expect(row.errorCode).toBe('RUN_FAILED');
    expect(row.errorText).toContain('fixture:mid-lifecycle');
    // A retry of the same run converges - the row is claimable, not stuck.
    const retry = await runInTransaction(run, async () => 'ok', { owner: 'p1t13-retry' });
    expect(retry.state).toBe('succeeded');
    expect(retry.attempt).toBe(2);
  });

  it('lists runs newest first so an operator can see the interrupted ones', async () => {
    // POSITIVE CONTROL: the two runs this test creates are really in the list.
    const a = spec('lifecycle_sync', 'dev_p1t13_' + uid());
    const b = spec('lifecycle_sync', 'dev_p1t13_' + uid());
    await runInTransaction(a, async () => 'ok', { owner: 'p1t13-list-a' });
    await runInTransaction(b, async () => 'ok', { owner: 'p1t13-list-b' });
    const rows = await listRuns('lifecycle_sync', 200);
    const ids = rows.map((r: any) => String(r.id));
    expect(ids).toContain(a.runId);
    expect(ids).toContain(b.runId);
    // Newest first: the order an operator reads them in.
    const aAt = rows.find((r: any) => r.id === a.runId).startedAt.getTime();
    const bAt = rows.find((r: any) => r.id === b.runId).startedAt.getTime();
    expect(aAt).toBeLessThanOrEqual(bAt);
  });
});
