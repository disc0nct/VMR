import { describe, it, expect } from 'vitest';
import { prisma } from './prisma.js';
import { serializableTxOptions, runInTransaction } from './operation-run.js';
import { requireDb } from '../../tests/require-db.js';

/**
 * `WK-010`. The row was filed as needing a MIGRATION — a durable per-device slot — and that is one valid
 * answer. This is the cheaper half, and it needs no migration.
 *
 * THE DEFECT IS A WRITE SKEW. `scan-scheduler` reads "zero inflight scans" INSIDE its transaction and then
 * inserts. On SQLite the interactive transaction serialises writers, so the count is authoritative. On
 * POSTGRES at the default READ COMMITTED it is not: two transactions each read zero, each insert, and both
 * commit. A claim cannot see it, because the two attempts have DIFFERENT run ids whenever they are on
 * different ticks — so there is no primary key to collide on. `Serializable` closes it by having the ENGINE
 * abort one of the two, and `P2034` turns that abort into the same refusal a colliding claim already
 * produces.
 *
 * `createTaskGuarded` in `lib/remediation-dedupe.ts` does this exact pair for the same class of
 * double-create. This row makes the run store the SECOND site of one pattern rather than a third dialect.
 */
describe('WK-010: the run store takes Serializable on Postgres, and a serialization abort reads as BUSY', () => {
  it('gives a file: database NO isolation level, because Prisma rejects one it does not implement', () => {
    // POSITIVE CONTROL FIRST: the same function with a postgres URL must return the level, or
    // "sqlite gets {}" would be satisfied by a function that always returns {}.
    expect(
      serializableTxOptions('postgresql://u:p@host:5432/vmr'),
      'a postgres URL did not get Serializable, so the branch below proves nothing',
    ).toEqual({ isolationLevel: 'Serializable' });

    // And the SQLite case. This one is not cosmetic: passing an unsupported level to a SQLite
    // transaction throws, which would break EVERY transactional caller on the platform's primary engine.
    expect(serializableTxOptions('file:./test.db')).toEqual({});
    expect(serializableTxOptions('file:C:/abs/test.db')).toEqual({});
    // An unset URL must not be treated as sqlite — an unconfigured deployment must still get the
    // stricter behaviour rather than silently losing the guarantee.
    expect(serializableTxOptions('')).toEqual({ isolationLevel: 'Serializable' });
  });

  it('a P2034 from the transaction is reported as OPERATION_RUN_BUSY, not as a failed operation', async () => {
    await requireDb('WK-010: P2034 maps to BUSY');
    // Simulate the ENGINE abort rather than a work failure. The two are different facts: nothing about
    // the work failed, it was rolled back untouched because a concurrent attempt to do overlapping work
    // won. Reporting FAILED would tell the caller to retry into the very race that just lost.
    const abort: any = new Error('could not serialize access due to concurrent update');
    abort.code = 'P2034';

    let code = '';
    let message = '';
    try {
      await runInTransaction(
        { runId: `wk010_p2034_${Math.random().toString(36).slice(2, 10)}`, kind: 'scan_dispatch', targetId: 'wk010-p2034', tenantId: null, leaseMs: 60_000, onConcurrentDuplicate: 'refuse' },
        async () => { throw abort; },
        { op: 'wk010-p2034-probe' },
      );
    } catch (e: any) {
      code = String(e?.code || '');
      message = String(e?.message || '');
    }

    expect(
      code,
      `a serialization abort was not mapped to a refusal. Reported as "${code}": "${message}". ` +
        'OPERATION_RUN_BUSY is what a caller already handles as "someone else holds this"; ' +
        'OPERATION_RUN_FAILED would send it back into the race that just lost.',
    ).toBe('OPERATION_RUN_BUSY');
    expect(message, 'the refusal does not say the conflict was a serialization abort').toMatch(/serializ/i);
  }, 60_000);

  it('POSITIVE CONTROL: a NON-serialization failure is still reported as OPERATION_RUN_FAILED', async () => {
    // Without this, the case above is satisfied by a function that maps EVERY error to BUSY — which
    // would tell an operator "someone else is doing this" when in fact their own work broke.
    await requireDb('WK-010: a plain failure is not a conflict');
    let code = '';
    try {
      await runInTransaction(
        { runId: `wk010_plain_${Math.random().toString(36).slice(2, 10)}`, kind: 'scan_dispatch', targetId: 'wk010-plain', tenantId: null, leaseMs: 60_000, onConcurrentDuplicate: 'refuse' },
        async () => { throw new Error('the tool was not found'); },
        { op: 'wk010-plain-probe' },
      );
    } catch (e: any) {
      code = String(e?.code || '');
    }
    expect(
      code,
      'an ordinary work failure was reported as a concurrency conflict, so an operator would be told ' +
        'to wait for someone else when their own remediation broke',
    ).toBe('OPERATION_RUN_FAILED');
  }, 60_000);

  it('POSITIVE CONTROL: a real transaction still commits and reports succeeded', async () => {
    // The whole primitive is worthless if the new options broke the happy path, and "the failure cases
    // still pass" is not evidence of that.
    await requireDb('WK-010: the happy path still commits');
    const runId = `wk010_happy_${Math.random().toString(36).slice(2, 10)}`;
    const out = await runInTransaction(
      { runId, kind: 'scan_dispatch', targetId: 'wk010-happy', tenantId: null, leaseMs: 60_000, onConcurrentDuplicate: 'refuse' },
      async (ctx: any) => ctx.tx.operationRun.update({ where: { id: runId }, data: { step: 'probe' } }),
      { op: 'wk010-happy-probe' },
    );
    expect(out.state, 'a clean run did not report succeeded').toBe('succeeded');
    const row: any = await prisma.operationRun.findUnique({ where: { id: runId } });
    expect(row?.state, 'the run row did not commit as succeeded').toBe('succeeded');
    expect(row?.step, 'the work\'s own write did not commit with the marker').toBe('probe');
  }, 60_000);
});
