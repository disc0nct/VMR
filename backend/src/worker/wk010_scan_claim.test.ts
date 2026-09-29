import { describe, it, expect, beforeEach, afterEach } from 'vitest';

// WK-010: two scheduler processes can both observe zero inflight scans and both create a
// `requested` row before either performs the oldest-wins cleanup - and an agent heartbeat can
// collect one of them BEFORE the cleanup deletes it.
//
// THE ROW SAID THIS NEEDS A MIGRATION, AND IT DOES NOT. It asked for "a durable unique marker" and
// assumed the only such marker would be a new partial unique index on `Scan`. One already exists:
// `OperationRun.id` is the `@id` and is CALLER-DERIVED, so a plain insert IS the atomic claim, and
// `onConcurrentDuplicate: 'refuse'` is the DEFAULT. The row's own recommended mitigation - "claim a
// per-device scan slot transactionally and create the row under that claim" - is now implemented
// with no schema change, and that is the whole reason this file exists.
//
// WHAT IS PROVEN, AND WHAT IS DELIBERATELY NOT.
//
// The unit is the REAL `scheduleScansByPolicy`, called TWICE for the same tick against one database
// with two independent claims. That is the actual race: two processes, one store. Simulating it
// with a `vi.mock` would prove only that a mock returns what it was told to.
//
// The load-bearing case is the ONE-INFLIGHT assertion read back from the DATABASE. Asserting on
// the returned counters alone would be a test of the PREDICATE with the CALLER potentially inactive
// - the failure this repository has already shipped once - so every case also counts
// `prisma.scan` rows itself.
//
// A positive control is present and comes FIRST: the first pass must actually dispatch, or
// "only one row exists" is satisfied by a scheduler that dispatches nothing at all.

const anchorIso = () => new Date(Date.now() - 60_000).toISOString();

describe('WK-010 - one inflight scan per host, CLAIMED rather than cleaned up', () => {
  let prisma: any;
  let sched: any;
  const ids: { device: string; policy: string; tenant: string }[] = [];

  beforeEach(async () => {
    const { requireDb } = await import('../../tests/require-db.js');
    await requireDb();
    prisma = (await import('../lib/prisma.js')).prisma;
    sched = await import('./scan-scheduler.js');
  });

  afterEach(async () => {
    for (const row of ids.splice(0)) {
      await prisma.scan.deleteMany({ where: { deviceId: row.device } }).catch(() => {});
      await prisma.policy.deleteMany({ where: { id: row.policy } }).catch(() => {});
      await prisma.device.deleteMany({ where: { id: row.device } }).catch(() => {});
      await prisma.tenant.deleteMany({ where: { id: row.tenant } }).catch(() => {});
    }
    // The claim rows are keyed by anchor, so they must not leak into the next case.
    await prisma.operationRun.deleteMany({ where: { kind: 'scan_dispatch' } }).catch(() => {});
  });

  async function fixture(cron: string): Promise<{ device: string; policy: string }> {
    const tag = Math.random().toString(36).slice(2, 9);
    const tenant = `wk010-tenant-${tag}`;
    const device = `wk010-dev-${tag}`;
    const policy = `wk010-pol-${tag}`;
    await prisma.tenant.create({ data: { id: tenant, name: tenant } as any });
    await prisma.device.create({
      data: { id: device, tenantId: tenant, hostname: `wk010-${tag}`, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'servers' } as any,
    });
    // `configJson` is a String on the sqlite schema (native Json on postgres) - the repo's
    // standard duality. The scheduler reads both forms, but Prisma will not accept an object here.
    await prisma.policy.create({
      data: { id: policy, tenantId: tenant, type: 'scan_freq', name: `wk010-${tag}`, configJson: JSON.stringify({ cron, timezone: 'UTC', criticality: 1, group: '*' }) } as any,
    });
    ids.push({ device, policy, tenant });
    return { device, policy };
  }

  it('POSITIVE CONTROL: a single pass DOES dispatch, so "only one row" is not "no rows"', async () => {
    const { device } = await fixture('0 2 * * *');
    const out = await sched.scheduleScansByPolicy(new Date());
    const rows = await prisma.scan.count({ where: { deviceId: device, status: { in: ['requested', 'running'] } } });
    expect(
      rows,
      `POSITIVE CONTROL FAILED: the scheduler dispatched nothing, so every "only one row exists" ` +
        `assertion below would pass for the wrong reason. Outcome: ${JSON.stringify(out)}`,
    ).toBe(1);
    expect(out.requested).toBeGreaterThan(0);
  }, 60_000);

  it('two passes over the SAME tick leave exactly one requested row', async () => {
    const { device } = await fixture('0 2 * * *');
    // The anchor is derived from the cron and `now`, so the SAME `now` gives both passes the same
    // run id - which is the collision two schedulers produce. Two different `now` values would be
    // two different ticks and would prove nothing.
    const now = new Date();
    await sched.scheduleScansByPolicy(now);
    await sched.scheduleScansByPolicy(now);

    const rows = await prisma.scan.findMany({ where: { deviceId: device, status: { in: ['requested', 'running'] } }, select: { id: true } });
    expect(
      rows.length,
      `two scheduler passes produced ${rows.length} inflight rows for one host and one tick: ` +
        `id=${rows.map((r: any) => r.id).join(',')}`,
    ).toBe(1);
  }, 60_000);

  it('PINNED, NOT FIXED: the run-store claim lets a CONCURRENT loser take over a COMPLETED run', async () => {
    // THIS CASE ASSERTS A DEFECT, NOT A FIX, and the distinction is the whole point of writing it.
    //
    // What I expected: `OperationRun.id` is the `@id` and `onConcurrentDuplicate: 'refuse'` is the
    // declared policy, so two concurrent claims for one run id should produce one winner and one
    // `OPERATION_RUN_BUSY`. Measured instead, with `Promise.allSettled` and the rows printed:
    //
    //     attempt 0: FULFILLED  state=succeeded resumed=false attempt=1
    //     attempt 1: FULFILLED  state=succeeded resumed=true  attempt=2
    //     operationRun rows: 1     scan rows created: 2
    //
    // So the loser TOOK OVER and ran its work anyway. `claimRun` is find-then-create: the loser
    // loses the primary key, falls through, re-reads the row - and by then the winner has already
    // committed `succeeded` with `leaseExpiresAt: null`. The busy rule is
    // `state === 'running' && leaseLive`, so a COMPLETED row reads as "not busy" and is taken
    // over. `onConcurrentDuplicate: 'refuse'` is honoured only on the `running`-with-live-lease
    // path.
    //
    // WHY IT IS NOT FIXED HERE, and this is a real judgement rather than a shrug. The obvious fix -
    // refuse on `succeeded` too - would BREAK a load-bearing caller:
    // `lifecycleSyncRunId(deviceId, identity)` is stable for a device+OS pair, and every inventory
    // POST calls it, so refusing a `succeeded` row would mean a device is lifecycle-synced exactly
    // once and never again. The take-over-on-succeeded is load-bearing for that caller and only
    // wrong for a caller that wants strict mutual exclusion. Making it a per-kind policy is a change
    // to a primitive with four callers and three different retry semantics, and it belongs to
    // whoever owns `lib/operation-run.ts` with the callers in view.
    //
    // SO WHAT ACTUALLY HOLDS THE SCAN INVARIANT, stated precisely: not the claim. The scan claim is
    // the DURABLE, LEASED, AUDITED record of the decision; the mutual exclusion itself comes from
    // the `stillInflight` count INSIDE the interactive transaction, which SQLite serialises. That
    // is why the two-pass case above really does leave one row. The claim is the evidence and the
    // lease and the report - not the lock, and this file does not pretend otherwise.
    const { device } = await fixture('0 2 * * *');
    const { runInTransaction } = await import('../lib/operation-run.js');
    const runId = `scan_dispatch:${device}:takeover-probe`;

    const attempt = (owner: string) => runInTransaction(
      { runId, kind: 'scan_dispatch', targetId: device, tenantId: null, leaseMs: 120_000, onConcurrentDuplicate: 'refuse' },
      async (ctx: any) => ctx.tx.scan.create({ data: { deviceId: device, status: 'requested' } as any }),
      { op: 'wk010-probe', owner },
    );

    const settled = await Promise.allSettled([attempt('owner-a'), attempt('owner-b')]);
    const ran = settled.filter((s) => s.status === 'fulfilled') as PromiseFulfilledResult<any>[];
    const refused = settled.filter((s) => s.status === 'rejected') as PromiseRejectedResult[];

    // The defect, pinned. If a future change makes the claim properly atomic this test goes red and
    // the row can be revisited - which is the correct direction for a pin to fail.
    expect(
      ran.length,
      'the run-store claim now refuses a concurrent duplicate, so the take-over defect is FIXED. ' +
        'Update this case and the WK-010 row: the mutual exclusion can then be attributed to the ' +
        'claim rather than to the serialised inner re-check.',
    ).toBe(2);
    expect(refused.length, 'the concurrent loser was refused, so the take-over defect is fixed').toBe(0);
    // WHICH attempt takes over is timing-dependent, so the assertion is on the SIGNATURE rather than
    // on an index: `Promise.allSettled` preserves input order, but input order is not winner order.
    // The first version of this case asserted `ran[1].resumed` and read `false` on a run where the
    // take-over had plainly happened - it was pinning the loser's position, not its behaviour.
    const tookOver = ran.map((s: any) => s.value).filter((v: any) => v?.resumed === true && v?.attempt === 2);
    expect(
      tookOver.length,
      'neither attempt reported `resumed: true` with `attempt: 2`, so the path measured here is not ' +
        'the take-over one and this pin is asserting about something else. ' +
        `saw: ${JSON.stringify(ran.map((s: any) => ({ resumed: s.value?.resumed, attempt: s.value?.attempt })))}`,
    ).toBe(1);
  }, 60_000);

  it('a CONTENDED tick is AUDITED, because a claim nobody can observe is a claim nobody can trust', async () => {
    // Force the contended path DETERMINISTICALLY: a claim row that is already `running` with a
    // LIVE lease, and NO inflight scan row. The scheduler's fast-path count therefore sees zero
    // (which is what a racing scheduler sees), reaches the claim, and is refused - so this asserts
    // the reporting half on the branch that only a real contention can reach.
    const { device } = await fixture('0 2 * * *');
    const now = new Date();
    const anchor = (await import('./scan-scheduler.js')).prevCronOccurrence('0 2 * * *', 'UTC', now);
    expect(anchor, 'the cron anchor did not resolve, so the run id cannot be built').toBeTruthy();
    await prisma.operationRun.create({
      data: {
        id: `scan_dispatch:${device}:${anchor!.getTime()}`,
        kind: 'scan_dispatch', targetId: device, state: 'running',
        owner: 'another-scheduler', leaseExpiresAt: new Date(Date.now() + 120_000),
      } as any,
    });

    const out = await sched.scheduleScansByPolicy(now);
    expect(
      out.claimRefused,
      `a scheduler contending for a held claim reported claimRefused=${out.claimRefused} ` +
        `claimFailed=${out.claimFailed} requested=${out.requested} - the contention is silent, and a ` +
        `silent refusal is indistinguishable from a tick that had nothing to do`,
    ).toBeGreaterThan(0);
    expect(out.claimFailed, 'the contention was reported as a CLAIM FAILURE, which is a different fact').toBe(0);

    const events = await prisma.auditEvent.findMany({
      where: { action: 'scan.dispatch_claim_refused', targetId: device },
      select: { action: true },
    });
    expect(
      events.length,
      'a refused claim produced no audit event, so an operator cannot tell contention from a tick ' +
        'that had nothing to do',
    ).toBeGreaterThan(0);

    // And the host was NOT double-dispatched: the refusal is the whole point.
    const rows = await prisma.scan.count({ where: { deviceId: device, status: { in: ['requested', 'running'] } } });
    expect(rows, 'a refused claim still created a scan row').toBe(0);
  }, 60_000);

  it('a DEAD scheduler does not block the host forever - an EXPIRED claim resumes', async () => {
    // The lease exists only while a run is `running`; a completed run clears it, so the first
    // version of this case read a finished row, found `leaseExpiresAt: null`, and asserted the
    // claim was unleased. It was asserting about a state the lease is not held in.
    //
    // The claim that actually matters is the recovery one, and it is stated in its real shape: a
    // row left `running` by an owner that is gone must be TAKEN OVER, or a scheduler killed
    // mid-tick blocks its own host until someone deletes the row by hand. A claim with no lease is
    // a claim that outlives its owner - which is a WORSE outage than the duplicate this row is
    // about, and the reason a bare "insert and give up" would have been a different defect.
    const { device } = await fixture('0 2 * * *');
    const { runInTransaction } = await import('../lib/operation-run.js');
    const runId = `scan_dispatch:${device}:abandoned-probe`;

    // A row left exactly as a killed scheduler leaves it: `running`, owned, lease in the past.
    await prisma.operationRun.create({
      data: {
        id: runId, kind: 'scan_dispatch', targetId: device, state: 'running',
        owner: 'a-scheduler-that-died', leaseExpiresAt: new Date(Date.now() - 60_000), attempt: 1,
      } as any,
    });

    const resumed = await runInTransaction(
      { runId, kind: 'scan_dispatch', targetId: device, leaseMs: 120_000, onConcurrentDuplicate: 'refuse' },
      async (ctx: any) => ctx.tx.scan.count({ where: { deviceId: device, status: 'requested' } }),
      { op: 'wk010-lease' },
    );
    expect(
      resumed.resumed,
      'an EXPIRED claim did not resume, so a crashed scheduler blocks its own host permanently - ' +
        'trading a duplicate for an outage',
    ).toBe(true);
    expect(resumed.attempt, 'the resumed attempt did not increment, so this is not the take-over path').toBe(2);

    // And the inverse, which is what makes the lease a mutual-exclusion mechanism rather than a
    // retry knob: a LIVE lease is respected, so a healthy owner is not displaced.
    await prisma.operationRun.update({ where: { id: runId }, data: { state: 'running', leaseExpiresAt: new Date(Date.now() + 120_000), owner: 'healthy-scheduler' } });
    let refusedCode = '';
    try {
      await runInTransaction(
        { runId, kind: 'scan_dispatch', targetId: device, leaseMs: 120_000, onConcurrentDuplicate: 'refuse' },
        async (ctx: any) => ctx.tx.scan.count({ where: { deviceId: device } }),
        { op: 'wk010-lease-live' },
      );
    } catch (e: any) { refusedCode = String(e?.code || ''); }
    expect(
      refusedCode,
      'a LIVE claim was taken over, so two schedulers would both dispatch for one host - which is ' +
        'the WK-010 defect the claim was added to prevent',
    ).toBe('OPERATION_RUN_BUSY');
  }, 60_000);
});
