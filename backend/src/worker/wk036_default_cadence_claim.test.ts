import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';

// WK-036: the platform-default cadence path (`platformSetting.scan_frequency_hours`,
// Settings > Scan behavior) still ran the exact `count` -> `create` -> `findFirst oldest` ->
// `delete loser` sequence WK-010 was filed about, with no claim, no `claimRefused` and no
// `claimFailed`, while the per-policy path next to it had been converted to a claim. The row
// exists because a fix was copied to one of two paths.
//
// THE TEST THAT DID NOT EXIST IS WHY THE ROW IS OPEN. `wk010_scan_claim.test.ts`'s fixture
// creates a `scan_freq` policy, and the seed does not set `scan_frequency_hours` at all, so NO
// case in the tree reached this code. Every case below SETS both platform settings, and every
// case proves the default path was the one that ran - see `expectDefaultPathRan`.

const HOURS = 24;

describe('WK-036 - the platform-default cadence path CLAIMS, like the per-policy path', () => {
  let prisma: any;
  let sched: any;
  const ids: { device: string }[] = [];
  let savedSettings: Record<string, string | null> = {};

  beforeEach(async () => {
    const { requireDb } = await import('../../tests/require-db.js');
    await requireDb('wk036');
    prisma = (await import('../lib/prisma.js')).prisma;
    sched = await import('./scan-scheduler.js');
    savedSettings = {};
    for (const key of ['scan_frequency_hours', 'default_scan_group']) {
      const row: any = await prisma.platformSetting.findUnique({ where: { key } });
      savedSettings[key] = row ? String(row.value) : null;
    }
  });

  afterEach(async () => {
    for (const row of ids.splice(0)) {
      await prisma.scan.deleteMany({ where: { deviceId: row.device } }).catch(() => {});
      await prisma.operationRun.deleteMany({ where: { targetId: row.device } }).catch(() => {});
      await prisma.device.deleteMany({ where: { id: row.device } }).catch(() => {});
      // The AUDIT rows are deliberately NOT deleted, and the deletion is not even attempted:
      // `lib/audit-chain-append-only.ts` refuses `auditEvent.deleteMany` under VITEST because a
      // mid-chain deletion is the tamper the hash chain exists to detect, so a `.catch()` around
      // it would be a swallowed refusal rather than cleanup. The database is per-run and
      // disposable, so the rows cost nothing, and every device id in this file is unique - so a
      // leftover event can never satisfy another case's `findMany`.
    }
    // The platform settings are GLOBAL, so they are put back rather than left as this test's
    // values: a leaked `scan_frequency_hours=24` would change the default path's behaviour for
    // every later suite in the run.
    //
    // THE RESTORE IS NOT `.catch()`-GUARDED, deliberately. It is the one write in this file whose
    // failure must FAIL the test rather than be swallowed: a restore that throws and is caught
    // leaks the value, and the next `beforeEach` then snapshots the LEAK as "the original" - so the
    // damage becomes permanent and undetectable within the same run. The read-back below is the
    // belt to that braces: it compares the two keys against the snapshot this test took, so a
    // restore that silently did the wrong thing is caught even if it did not throw.
    for (const [key, value] of Object.entries(savedSettings)) {
      if (value === null) await prisma.platformSetting.deleteMany({ where: { key } });
      else await prisma.platformSetting.upsert({ where: { key }, create: { key, value }, update: { value } } as any);
    }
    for (const [key, value] of Object.entries(savedSettings)) {
      const now: any = await prisma.platformSetting.findUnique({ where: { key } });
      const nowValue = now ? String(now.value) : null;
      expect(
        nowValue,
        `the test did not put the GLOBAL platform setting \`${key}\` back (now ${JSON.stringify(nowValue)}, ` +
          `expected ${JSON.stringify(value)}), so every later suite in this run sees this file's cadence`,
      ).toBe(value);
    }
  });

  /**
   * A device in the `default` tenant, in a group of its own, with both platform settings set.
   *
   * The group is unique and `default_scan_group` is pointed at it, so the default path's device
   * query matches this device and NOTHING ELSE. That matters twice: the outcome counters are
   * then attributable to this device, and the fixture cannot be swept up by a device another
   * suite left behind.
   *
   * The group is deliberately NOT `servers` and the criticality is below 4, because the PRODUCTION
   * seed's `scan_freq` policy is `{ group: 'servers', cron: '0 2 * * *', criticality: 4 }`
   * (`src/seed.ts:129`). A device such a policy covers is added to `policyCovered` and is SKIPPED by
   * the default path - so a device in that shape would exercise the per-policy path while this
   * file's name claimed otherwise.
   *
   * THE CROSS-FILE HAZARD THIS FIXTURE USED TO DEFEND AGAINST IS GONE, AND THE DEFENCE WENT WITH
   * IT. `scan-scheduler.test.ts` created enabled `scan_freq` policies with NO teardown at all
   * (`WK-037`), so with `fileParallelism: false` and one shared database a policy it leaked with
   * `group: '*'` and `criticality: 1` covered this device, put it in `policyCovered`, and every case
   * below silently exercised the PER-POLICY path while its own name claimed otherwise. This fixture
   * therefore used to query every enabled `scan_freq` policy in the `default` tenant and refuse if
   * one covered the device.
   *
   * THAT DEFENCE IS DELETED RATHER THAN KEPT, because a guard that outlives its cause hides the
   * cause's return: it would have gone on passing after a future regression reintroduced the leak,
   * and its own passing would have read as "the hazard is still handled". The leak is now prevented
   * where it starts - `scan-scheduler.test.ts` deletes its policies, devices, scan rows and claim
   * rows in an `afterEach`, and two cases in that file assert the teardown really removed them (they
   * fail both with a no-op teardown body and with the hook unwired).
   *
   * THE LINK WAS MEASURED BOTH WAYS rather than assumed. With the teardown body emptied back to a
   * no-op, `scan-scheduler.test.ts` ran first, leaked its `group: '*'` policies, and the deleted
   * defensive query fired for 6 of this file's 7 cases at what was then line 124. With the teardown
   * restored the query finds nothing and all 7 pass. So the hazard was real, it was THIS file's
   * hazard, and the prevention is upstream of it.
   */
  async function fixture(): Promise<{ device: string; group: string }> {
    const tag = Math.random().toString(36).slice(2, 9);
    const group = `wk036-grp-${tag}`;
    const device = `wk036-dev-${tag}`;

    const dflt: any = await prisma.tenant.findFirst({ where: { name: 'default' }, select: { id: true } });
    expect(
      dflt?.id,
      'no tenant named `default` exists, and the default path fails closed without one - so this ' +
        'file would assert against a path that never runs',
    ).toBeTruthy();

    await prisma.platformSetting.upsert({ where: { key: 'scan_frequency_hours' }, create: { key: 'scan_frequency_hours', value: String(HOURS) }, update: { value: String(HOURS) } } as any);
    await prisma.platformSetting.upsert({ where: { key: 'default_scan_group' }, create: { key: 'default_scan_group', value: group }, update: { value: group } } as any);

    await prisma.device.create({
      data: { id: device, tenantId: String(dflt.id), hostname: `wk036-${tag}`, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 1, group } as any,
    });
    ids.push({ device });
    return { device, group };
  }

  /**
   * THE POSITIVE CONTROL FOR THE WHOLE FILE, and it is an assertion rather than a comment: a test
   * that sets `scan_frequency_hours` and then exercises the PER-POLICY path proves nothing about
   * this row, and it would go green with the entire defect present. Three independent facts have
   * to hold, and each one fails for a different wrong reason:
   *
   *  - `policyId` is null: the default path creates the row with no policy, the per-policy path
   *    always stamps one. This is what makes "the per-policy path covered it instead" impossible.
   *  - a `scan_dispatch_default:` run row exists for the device: the CLAIM was taken. With the
   *    defect present there is no run row at all, because there is no claim.
   *  - the `scan.scheduled` audit event carries `platform-default-cadence`.
   */
  async function expectDefaultPathRan(device: string, runId: string): Promise<any> {
    const scan: any = await prisma.scan.findFirst({ where: { deviceId: device, status: { in: ['requested', 'running'] } }, orderBy: { id: 'asc' } });
    expect(
      scan,
      'POSITIVE CONTROL FAILED: the default path created no scan row, so every "exactly one row" ' +
        'assertion below would be satisfied by a scheduler that dispatches nothing',
    ).toBeTruthy();
    expect(
      scan.policyId,
      'the row was created WITH a policyId, which means the PER-POLICY path dispatched this device ' +
        '- this file asserts about the platform-default path and would be proving nothing',
    ).toBeNull();

    const runs: any[] = await prisma.operationRun.findMany({ where: { targetId: device, kind: 'scan_dispatch' }, orderBy: { startedAt: 'asc' } });
    expect(
      runs.some((r: any) => r.id === runId),
      `POSITIVE CONTROL FAILED: no claim run row ${runId} was written for this dispatch, so the ` +
        `default path created a Scan with no claim - which is the defect this row is about. ` +
        `runs=${JSON.stringify(runs.map((r: any) => r.id))}`,
    ).toBe(true);

    const events: any[] = await prisma.auditEvent.findMany({ where: { action: 'scan.scheduled', targetId: device }, select: { afterJson: true } });
    expect(
      events.some((e: any) => String(e.afterJson || '').includes('platform-default-cadence')),
      'the dispatch was not audited as `platform-default-cadence`, so the path that ran cannot be ' +
        'identified from the trail',
    ).toBe(true);
    return scan;
  }

  /**
   * The expected run id, computed INDEPENDENTLY of the function production calls.
   *
   * This is deliberate and it is the correction of a defect in the first version of this file: the
   * helper originally called `sched.cadenceBucketStart(...)`, so `expect(run.id).toBe(claimIdFor
   * (...))` shared its oracle with the code under test and could not fail for ANY defect inside
   * `cadenceBucketStart` - a bucket returning `now.getTime()` passes. The boundary is therefore
   * derived here from the cadence alone, and the id is spelled out literally.
   */
  const bucketSpanMs = HOURS * 3600000;
  const expectedBucket = (now: Date) => Math.floor(now.getTime() / bucketSpanMs) * bucketSpanMs;
  const claimIdFor = (device: string, now: Date) => `scan_dispatch_default:${device}:${expectedBucket(now)}`;

  /**
   * An instant safely INSIDE a cadence window, so a `+1000ms` step can never straddle the boundary.
   * Taken from the middle of the window, this removes a 1-in-86,400 dependency on the wall clock -
   * without it, a tick at 23:59:59.5 UTC computes a different bucket on the next tick and the
   * "same window" cases below fail, or worse, the contended fixture's pre-created claim row is
   * simply never the row the scheduler looks for and the contention silently does not happen.
   */
  const insideWindow = () => new Date(expectedBucket(new Date()) + bucketSpanMs / 2);

  it('POSITIVE CONTROL: one pass takes a CLAIM and creates exactly one scan row, and it is the default path', async () => {
    const { device } = await fixture();
    const now = insideWindow();
    const out = await sched.scheduleScansByPolicy(now);
    await expectDefaultPathRan(device, claimIdFor(device, now));
    const rows = await prisma.scan.count({ where: { deviceId: device, status: { in: ['requested', 'running'] } } });
    expect(rows, 'the winner created more than one row, so the "exactly one" cases below prove nothing').toBe(1);
    expect(out.requested, 'the outcome did not report the dispatch it just made').toBeGreaterThan(0);
  }, 60_000);

  it('the claim id is BUCKETED BY THE CADENCE, so two ticks in one cadence window share it', async () => {
    // THE TRAP THIS ROW EXISTS TO AVOID, stated as a measurement rather than as a comment.
    //
    // The per-policy path's run id is `scan_dispatch:<device>:<anchorMs>` and its anchor is
    // `prevCronOccurrence(...)`, a QUANTISED function of the tick. This path's eligibility anchor
    // is `now - hours*3600000`, which is ROLLING: two schedulers a millisecond apart compute
    // different values. Copying the per-policy recipe against a rolling anchor mints a different
    // id on every call, the claim refuses nothing, and the suite stays GREEN - a fix in
    // appearance, guarded by a claim that cannot fail.
    //
    // So the second pass is a different INSTANT inside the same 24h bucket. The first pass's scan
    // is completed with an old `finishedAt` so the device is eligible again (otherwise the fast-path
    // inflight count skips the second pass before the claim is ever reached, and the assertion
    // would pass for the wrong reason).
    const { device } = await fixture();
    const t1 = insideWindow();
    await sched.scheduleScansByPolicy(t1);
    // The bucketing assertion comes FIRST, before the shared positive-control helper, and its
    // expected value is computed here from the cadence rather than from the function under test.
    const firstRuns: any[] = await prisma.operationRun.findMany({ where: { targetId: device, kind: 'scan_dispatch' }, orderBy: { startedAt: 'asc' } });
    expect(
      firstRuns.length,
      `the first tick took no claim at all (runs=${JSON.stringify(firstRuns.map((r: any) => r.id))}), so ` +
        `the two-tick comparison below would compare nothing`,
    ).toBe(1);
    expect(
      firstRuns[0].id,
      `the run id carries ${firstRuns[0].id} rather than the cadence bucket ` +
        `${claimIdFor(device, t1)}, so it is derived from the rolling anchor and every scheduler ` +
        `mints its own id - the fix in appearance this row exists to prevent`,
    ).toBe(claimIdFor(device, t1));
    // The property stated directly, so it holds even if the id format is ever renamed: the suffix is
    // a multiple of the cadence, and `now` itself is not on that grid.
    // Asserted against the CADENCE, not against `cadenceBucketStart`: `suffix % bucketSpanMs === 0`
    // and `suffix !== t1.getTime()` both hold for any correct bucket and neither holds for a rolling
    // `now` or a rolling `now - hours*3600000`, so this is the assertion that would have caught the
    // fix in appearance even if the helper and the oracle below shared an implementation.
    const suffix = Number(String(firstRuns[0].id).split(':').pop());
    expect(
      suffix % bucketSpanMs,
      `the run id's time component ${suffix} is not a multiple of the ${HOURS}h cadence, so it is a ` +
        `rolling wall-clock value rather than a bucket boundary`,
    ).toBe(0);
    expect(suffix, 'the run id carries the current instant rather than a bucket boundary').not.toBe(t1.getTime());
    expect(suffix, 'the run id carries the eligibility anchor rather than a bucket boundary').not.toBe(t1.getTime() - bucketSpanMs);
    await expectDefaultPathRan(device, claimIdFor(device, t1));

    await prisma.scan.updateMany({ where: { deviceId: device }, data: { status: 'completed', finishedAt: new Date(t1.getTime() - 5 * 24 * 3600000) } });
    const t2 = new Date(t1.getTime() + 1_000); // a different instant, the same cadence window
    await sched.scheduleScansByPolicy(t2);

    const runs: any[] = await prisma.operationRun.findMany({ where: { targetId: device, kind: 'scan_dispatch' }, orderBy: { startedAt: 'asc' } });
    const ids = runs.map((r: any) => r.id);
    expect(
      ids.length,
      `two ticks inside one ${HOURS}h cadence window produced ${ids.length} claim rows ` +
        `(${ids.join(', ')}), so the run id is derived from the CURRENT INSTANT: one scheduler's ` +
        `dispatch is not RECORDED against a shared, per-window identity`,
    ).toBe(1);
    expect(ids[0]).toBe(claimIdFor(device, t1));
    // The taken-over row, not a fresh one: same id, attempt incremented.
    expect(runs[0].attempt, 'the second tick did not re-claim the SAME row, so the ids differ').toBe(2);

    // WHAT THE BUCKET ACTUALLY BUYS, stated as a measurement so this case does not over-claim.
    // The second tick is NOT excluded: `claimRun` refuses only a `running` row with a live lease,
    // this one is `succeeded`, so it is taken over and the in-claim count decides. Since the first
    // scan was completed above, the count is zero and the second tick legitimately dispatches -
    // which is correct, because the cadence has not elapsed for this host. The invariant is
    // therefore the COUNT inside the claim, not the id, exactly as the `WK-010` decision record
    // says; the bucket's job is to make both ticks agree on WHICH dispatch is being recorded.
    const inflight = await prisma.scan.count({ where: { deviceId: device, status: { in: ['requested', 'running'] } } });
    expect(
      inflight,
      `${inflight} inflight rows for one host after two ticks in one cadence window: the second tick ` +
        `should have re-dispatched (the first scan was completed, so the host is due again)`,
    ).toBe(1);
  }, 60_000);

  it('the bucket does NOT pin the device forever: the next cadence window mints a NEW claim', async () => {
    // The inverse control, and it is the one that keeps the case above honest. A per-device claim
    // with no time component would satisfy "two ticks share an id" perfectly and would scan each
    // host exactly once, ever - a worse outage than the duplicate this row is about. The bucket has
    // to move with the cadence.
    const { device } = await fixture();
    const t1 = insideWindow();
    await sched.scheduleScansByPolicy(t1);
    await expectDefaultPathRan(device, claimIdFor(device, t1));

    await prisma.scan.updateMany({ where: { deviceId: device }, data: { status: 'completed', finishedAt: new Date(t1.getTime() - 5 * 24 * 3600000) } });
    const t3 = new Date(t1.getTime() + (HOURS + 1) * 3600000); // the next cadence window
    const out = await sched.scheduleScansByPolicy(t3);

    const runs: any[] = await prisma.operationRun.findMany({ where: { targetId: device, kind: 'scan_dispatch' }, orderBy: { startedAt: 'asc' } });
    expect(
      runs.length,
      `the claim id did not move with the cadence, so this host is pinned to a single scan ever ` +
        `(runs=${runs.map((r: any) => r.id).join(', ')})`,
    ).toBe(2);
    expect(runs[1].id).toBe(claimIdFor(device, t3));
    const rows = await prisma.scan.count({ where: { deviceId: device, status: { in: ['requested', 'running'] } } });
    expect(rows, 'the next cadence window did not dispatch the host').toBe(1);
    expect(out.requested).toBeGreaterThan(0);
  }, 60_000);

  it('a CONTENDED cadence window is REFUSED and REPORTED, not dispatched and then hidden', async () => {
    // The race, in the only shape this caller can be driven in from one process, and the shape is
    // stated rather than glossed: the module-level `schedRunning` latch makes a second in-process
    // concurrent call return the empty outcome, so two overlapping SCHEDULER PROCESSES cannot be
    // simulated here. What can be reproduced exactly is the state a racing scheduler finds: the
    // claim row for this host and this cadence window is `running` under another owner with a LIVE
    // lease, and NO scan row is inflight. That is precisely the window the old code ran through -
    // its `count` sees zero, which is what a racing scheduler sees.
    //
    // POSITIVE CONTROL FIRST, in this same case: with the claim row absent, this identical fixture
    // DOES dispatch. Without it, "no scan row was created" below is satisfied by a scheduler that
    // dispatches nothing, which is the unfailable shape this campaign keeps finding.
    const { device } = await fixture();
    const now = insideWindow();
    const control = await sched.scheduleScansByPolicy(now);
    await expectDefaultPathRan(device, claimIdFor(device, now));
    expect(control.requested, 'POSITIVE CONTROL FAILED: the uncontended pass dispatched nothing').toBeGreaterThan(0);
    expect(control.claimRefused, 'POSITIVE CONTROL FAILED: the uncontended pass already reported a refusal').toBe(0);

    // Reset to the contended state: the host's scan finished, so the fast-path count reads zero
    // exactly as it does for a scheduler racing a peer, and the claim is held by someone else.
    await prisma.scan.deleteMany({ where: { deviceId: device } });
    await prisma.operationRun.deleteMany({ where: { targetId: device } });
    const runId = claimIdFor(device, now);
    // THE LEASE IS ANCHORED TO THE REAL CLOCK, not to `now`, and that is a fix rather
    // than a style choice. `claimRun` evaluates liveness with `at = opts.now ?? Date.now()`
    // (`lib/operation-run.ts:668`), and this path calls `runInTransaction` WITHOUT `opts.now`
    // - so the comparison is against the wall clock, while `now` is a SYNTHETIC instant.
    //
    // It used to read `new Date(now.getTime() + 120_000)`, and `insideWindow()` places `now`
    // at the MIDDLE of the current 24h bucket - which is in the PAST for most of the day. So
    // the "live lease" was computed from an instant up to 12 hours stale and the claim saw an
    // EXPIRED lease, took it over, and ran the work: the case failed at its own invariant with
    // "a refused default-path dispatch still created 1 scan rows - the claim refused nothing",
    // which reads as the production defect this row is about and is not one.
    //
    // MEASURED on this host, 2026-09-29 13:49 UTC: real now 13:49:30Z, `insideWindow()`
    // 12:00:00Z, `leaseExpiresAt` 12:02:00Z, so `leaseExpiresAt > Date.now()` was FALSE by
    // 6 571 seconds. The case could only pass while the real UTC clock was inside a 2-minute
    // window at the top of the bucket - i.e. it was a coin on the wall clock, not a test.
    const lease = new Date(Date.now() + 120_000);
    expect(
      lease.getTime(),
      'the contended lease is already expired against the wall clock `claimRun` compares with, ' +
        'so this case is asserting on a TAKEN-OVER claim rather than a refused one',
    ).toBeGreaterThan(Date.now());
    await prisma.operationRun.create({
      data: { id: runId, kind: 'scan_dispatch', targetId: device, tenantId: null, state: 'running', owner: 'another-scheduler', leaseExpiresAt: lease, attempt: 1 } as any,
    });

    const contended = await sched.scheduleScansByPolicy(new Date(now.getTime() + 1_000));

    // THE INVARIANT. The old path created the row here and then deleted it under its own
    // oldest-wins branch, so it ended with one row and `requested=1` - indistinguishable from a
    // clean dispatch. Asserting on the row count alone would therefore have PASSED with the whole
    // defect present, which is why the two assertions below are the ones that carry the row.
    const rows = await prisma.scan.findMany({ where: { deviceId: device }, select: { id: true, status: true } });
    expect(
      rows.length,
      `a refused default-path dispatch still created ${rows.length} scan rows ` +
        `(${rows.map((r: any) => `${r.id}:${r.status}`).join(', ')}) - the claim refused nothing`,
    ).toBe(0);

    expect(
      contended.claimRefused,
      `the contended invocation reported claimRefused=${contended.claimRefused} ` +
        `claimFailed=${contended.claimFailed} requested=${contended.requested} - the contention is ` +
        `silent, and a silent refusal is indistinguishable from a tick that had nothing to do`,
    ).toBe(1);
    expect(contended.claimFailed, 'the contention was reported as a CLAIM FAILURE, which is a different fact').toBe(0);
    expect(contended.requested, 'a refused dispatch was also counted as a request').toBe(0);

    const events: any[] = await prisma.auditEvent.findMany({ where: { action: 'scan.dispatch_claim_refused', targetId: device }, select: { afterJson: true } });
    expect(
      events.length,
      'the refused default-path dispatch produced no audit event, so an operator cannot tell ' +
        'contention on this path from a tick that had nothing to do',
    ).toBeGreaterThan(0);
    expect(
      events.some((e: any) => String(e.afterJson || '').includes('platform-default-cadence')),
      'the refusal was audited without naming the path it came from, so the per-policy and ' +
        'platform-default cadences are indistinguishable in the trail',
    ).toBe(true);
  }, 60_000);

  it('a device the sweep cannot EVALUATE is counted, not swallowed by the per-device catch', async () => {
    // The absence class, one level down from the row. The per-device `catch {}` on this path
    // (and on the per-policy path) swallowed EVERY throw outside the claim with no counter and no
    // audit, so a fleet whose device reads were failing would be silently under-dispatched with
    // every counter on `ScanSchedOutcome` reading zero. A bound reached quietly is the same defect
    // this campaign keeps finding, so it is now `deviceErrored` and it is logged.
    //
    // INJECTED AT THE REAL CALL, not with `vi.mock`: a `vi.mock` module function that throws is a
    // TEST ERROR even when production code catches it, so a mock could never have proven a `catch`
    // block does anything. `vi.spyOn` on the module-level `prisma` is used instead, and the
    // assertion is on the OUTCOME the caller reports, which is the thing the row is about.
    const { device } = await fixture();
    const realFindFirst: any = (prisma as any).scan.findFirst;
    const real: any = (await import('../lib/prisma.js')).prisma;
    const spy = vi.spyOn(real.scan, 'findFirst').mockImplementation(async (...args: any[]) => {
      const where = (args[0] as any)?.where;
      if (where && where.status === 'completed' && String(where.deviceId || '') === device) {
        throw Object.assign(new Error('injected: last-completed-scan read failed'), { code: 'WK036_INJECTED' });
      }
      return realFindFirst.apply(real.scan, args as any);
    });
    try {
      const out = await sched.scheduleScansByPolicy(insideWindow());
      // POSITIVE CONTROL, in the same case: the failure was attributed to THIS device and this
      // fixture, not to a scheduler that was going to do nothing anyway.
      expect(
        out.deviceErrored,
        'the per-device throw was swallowed, so the sweep reported success while dispatching ' +
          'nothing for this host - the silent under-dispatch this counter exists to make visible',
      ).toBe(1);
      expect(out.requested, 'a device the sweep could not evaluate was still counted as dispatched').toBe(0);
      expect(out.claimRefused, 'an evaluation failure was reported as contention with a peer').toBe(0);
      expect(out.claimFailed, 'an evaluation failure was reported as a claim that could not be taken').toBe(0);
      const rows = await prisma.scan.count({ where: { deviceId: device } });
      expect(rows, 'a device whose eligibility read threw was dispatched anyway').toBe(0);
      const runs: any[] = await prisma.operationRun.findMany({ where: { targetId: device, kind: 'scan_dispatch' } });
      expect(runs.length, 'a claim was taken for a device the sweep could not evaluate').toBe(0);
    } finally {
      spy.mockRestore();
    }
  }, 60_000);

  it('two CONCURRENT invocations in one process are collapsed by the overlap latch, and still leave one row', async () => {
    // Stated as what it is: the module-level `schedRunning` latch means a second in-process
    // invocation returns the empty outcome, so this case cannot be the two-process race above and
    // does not pretend to be. What it does pin is that the concurrent form is SAFE - one row, no
    // exception - and it carries the positive control that the pair did dispatch something.
    const { device } = await fixture();
    const now = insideWindow();
    const settled = await Promise.allSettled([sched.scheduleScansByPolicy(now), sched.scheduleScansByPolicy(now)]);
    const reasons = settled.filter((s) => s.status === 'rejected').map((s: any) => String(s.reason?.message || s.reason));
    expect(reasons, `a concurrent invocation threw: ${reasons.join(' | ')}`).toHaveLength(0);

    const requested = (settled.filter((s) => s.status === 'fulfilled') as PromiseFulfilledResult<any>[])
      .reduce((n, s) => n + Number(s.value?.requested || 0), 0);
    expect(
      requested,
      'POSITIVE CONTROL FAILED: neither concurrent invocation dispatched anything, so the ' +
        'one-row assertion below would be satisfied by a scheduler that does nothing',
    ).toBeGreaterThan(0);

    const rows = await prisma.scan.count({ where: { deviceId: device, status: { in: ['requested', 'running'] } } });
    expect(rows, 'two concurrent invocations of the default path double-dispatched one host').toBe(1);
    await expectDefaultPathRan(device, claimIdFor(device, now));
  }, 60_000);

  it('cadenceBucketStart is a pure function of the CADENCE, not of the instant', async () => {
    // The bucket is named and exported so it can be pinned, and these are the properties the claim
    // depends on. A bucket derived from the current instant passes neither.
    const bucket = sched.cadenceBucketStart;
    const a = new Date('2026-09-29T23:59:59.500Z');
    const b = new Date('2026-09-29T23:59:59.900Z');
    expect(
      bucket(a, HOURS),
      'two schedulers 400ms apart in the same cadence window got different buckets, so the claim ' +
        'they take is not the same claim',
    ).toBe(bucket(b, HOURS));
    expect(bucket(new Date(bucket(a, HOURS) + 1), HOURS), 'the bucket is not aligned to the cadence boundary').toBe(bucket(a, HOURS));
    expect(
      bucket(new Date(bucket(a, HOURS) + HOURS * 3600000), HOURS),
      'the bucket did not move at the cadence boundary, so a host would be pinned to one scan ever',
    ).not.toBe(bucket(a, HOURS));
    expect(bucket(a, 1), 'a 1h cadence produced the same bucket as a 24h one').not.toBe(bucket(a, HOURS));

    // A FRACTIONAL cadence, measured at its own granularity rather than "is it positive". The
    // first version of this case asserted `bucket(a, 1.5) > 0`, which every epoch passes and which
    // would also pass for a bucket returning `now.getTime()`. `modules/settings/routes.ts` accepts
    // any string for `scan_frequency_hours` and the only caller gate is `hours >= 1`, so 90 minutes
    // is reachable - and an implementation that truncated it to 1h would produce two ids per 90
    // minutes, so the cadence boundary is checked at 5 400 000 ms and one millisecond either side.
    const ninety = 1.5;
    const ninetySpan = 90 * 60 * 1000;
    const at90 = bucket(a, ninety);
    expect(at90 % ninetySpan, `a 90-minute cadence produced ${at90}, which is not on a 90-minute grid`).toBe(0);
    expect(bucket(new Date(at90 + ninetySpan - 1), ninety), 'the 90-minute bucket moved before its boundary').toBe(at90);
    expect(bucket(new Date(at90 + ninetySpan), ninety), 'the 90-minute bucket did not move at its boundary').not.toBe(at90);
    expect(bucket(a, 1), 'a 1h cadence shares the 90-minute boundary, so the two are not distinguished').not.toBe(at90);

    // Below the caller's `hours >= 1` gate, and pinned as a hard floor rather than as "positive":
    // a sub-hour cadence must not collapse to a zero-length bucket, which would make every instant
    // its own window and reintroduce the rolling-anchor defect at a different scale.
    const fifteen = 0.25;
    const fifteenSpan = 15 * 60 * 1000;
    expect(bucket(a, fifteen) % fifteenSpan, `a 15-minute cadence produced ${bucket(a, fifteen)}, which is not on a 15-minute grid`).toBe(0);
    expect(bucket(new Date(1), fifteen), 'a 15-minute cadence moved the bucket within its first window').toBe(0);
    // A cadence of ZERO - reachable only if the `hours >= 1` gate is ever removed - is CLAMPED to the
    // 15-minute floor rather than producing a zero-length bucket, because `floor(now / 0)` is NaN
    // and a NaN suffix would mint a fresh id on every call: the rolling-anchor defect again, at a
    // different scale. Asserted as the clamp rather than as "is positive", which anything passes.
    expect(bucket(a, 0), 'a zero cadence was not clamped to the 15-minute floor').toBe(bucket(a, fifteen));
    expect(bucket(a, -5), 'a negative cadence was not clamped to the 15-minute floor').toBe(bucket(a, fifteen));
  });
});
