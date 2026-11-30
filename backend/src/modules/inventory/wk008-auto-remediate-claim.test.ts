/**
 * WK-008 — two paths can create a remediation task for the same finding.
 *
 * WHAT THE ROW SAID, RE-MEASURED AGAINST THE CODE. The row names two
 * `findFirst`-then-`create` pairs and a second create site at
 * `worker/auto-dispatch.ts:269-290`. There is ONE `prisma.remediationTask.create()`
 * on the auto path — `inventory/routes.ts`, inside `maybeAutoRemediate` — reached
 * by four entry points (`:1267`, `:1487`, `:1504` and the backlog sweep, which
 * CALLS this function and creates nothing of its own), and the cited range is
 * the `WORKER_FAULT` backoff block and contains no create. What IS true is the
 * other half: `RemediationTask` carries an `@id` and four `@@index`es and NO
 * unique constraint in either schema.
 *
 * WHY THE FILED UNIQUE CONSTRAINT IS NOT WHAT SHIPPED. `targetCve` and
 * `targetPkg` are nullable and both SQLite and PostgreSQL treat NULLs as
 * distinct inside a unique index, so a plain unique index on
 * (deviceId, action, targetCve) would not bind a row whose `targetCve` is null;
 * the invariant is conditional on status, which needs a partial index Prisma
 * does not model. And migrations are forbidden for every lane. What ships
 * instead is an `OperationRun` claim — `OperationRun.id` is a caller-derived
 * `@id`, so a plain insert IS the atomic claim, the same primitive `WK-010`
 * closed on.
 *
 * THE RELEASE-POINT QUESTION, WHICH IS THE WHOLE POINT. A claim closes this row
 * when the operation's own OUTPUT is created inside the claimed window, because
 * the next caller can then re-run its check and find it. The output here is a
 * `RemediationTask`, so the claim is SELF-RELEASING: `claimRun` refuses only a
 * `running` row with a LIVE lease, so once the task exists the next caller
 * re-claims the same id, re-runs the same re-check on its own transaction,
 * finds the task and converges on it. Nothing has to release the claim, and no
 * sweeper is needed. That is exactly what `WK-012`'s bundle reservation lacks —
 * its output is a directory created by a route no worker holds a window over.
 *
 * AND IT CO-EXISTS WITH THE 2026-09-29 PROVENANCE FIX IN `lib/operation-run.ts`.
 * That fix refuses a caller which LOST THE PRIMARY KEY on the run-row create,
 * whatever the row says since. The two rules are separated by WHETHER THE
 * CREATE LOST THE KEY, so a caller that finds the row already present
 * re-claims it and converges, while a caller that collided on the insert is
 * refused. Both leave exactly one task. That is the load-bearing interaction and
 * it is what case 3 below measures.
 *
 * WHY NO "TWO SWEEP PROCESSES" CASE DRIVING THE SWEEP TWICE. The sweep's
 * keyset rotation (`sweepTraversal` in `worker/auto-dispatch.ts`) is
 * process-global, so two sweeps inside one vitest process are NOT two backend
 * processes: the second would read the first's cursor and walk a different
 * page. A test staged that way would be measuring the cursor, not the claim.
 * The concurrent half is therefore driven at the ONE create site both doors
 * funnel through (case 2), and the sweep's own reporting half is driven
 * deterministically through a held claim (case 4).
 *
 * Every case asserts against rows read back FROM THE DATABASE. Asserting on
 * returned counters would be a test of the predicate with the caller possibly
 * inactive — the failure this repository has already shipped — and every
 * negative claim carries a positive control in the SAME case.
 *
 * Timeouts: each case declares 30s (60s for the sweep case) against a MEASURED
 * assertion time of 70-170ms per case, ~700ms for the file. The budget is
 * headroom, not a slow test: the barrier in case 3 polls the database in a loop
 * and the sweep does real keyset paging, so a raised ceiling would be how a
 * machine under four concurrent lanes reported a genuine hang.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { prisma } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';
import { getRemediationBreaker } from '../remediation/breaker-instance.js';
import {
  maybeAutoRemediate,
  setAutoRemediateBarrierForTests,
  autoRemediateRunId,
  autoRemediateClaimStats,
  resetAutoRemediateClaimStats,
} from './routes.js';
import { sweepBacklogAutoRem, resetBacklogSweepTraversal } from '../../worker/auto-dispatch.js';

const PKG = 'openssl';
const uid = () => Math.random().toString(36).slice(2, 9);

interface Fixture { tenant: string; device: any; finding: any; cve: string; policy: string; }

async function fixture(): Promise<Fixture> {
  const t = await prisma.tenant.findFirst({ where: { name: 'default' } });
  const tenant = t!.id;
  const device: any = await prisma.device.create({
    data: { id: `wk008dev${uid()}`, tenantId: tenant, hostname: `wk008-${uid()}`, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'wk008' } as any,
  });
  await prisma.agent.create({ data: { deviceId: device.id, version: 'test', status: 'online', lastHeartbeat: new Date() } as any }).catch(() => {});
  // The id has to satisfy lib/finding-index.ts's `CVE-` shape or `targetCve` is
  // stamped null and the whole CVE-keyed dedup arm is dead in the FIXTURE.
  const cve = `CVE-2099-WK008${uid().toUpperCase()}`;
  const v: any = await prisma.vulnerability.create({ data: { cveId: cve, cvss: 9.8, fixedVersion: '3.0.1', aliases: `trivy,${PKG}` } as any });
  const finding: any = await prisma.finding.create({
    data: {
      tenantId: tenant, deviceId: device.id, vulnerabilityId: v.id, status: 'open', riskScore: 99,
      evidenceKind: 'trivy',
      evidenceJson: JSON.stringify({ software: { name: PKG, version: '3.0.0', vendor: 'debian' }, matchedAlias: true }),
    } as any,
  });
  const policy = `wk008-${uid()}`;
  await prisma.policy.create({
    data: { tenantId: tenant, type: 'auto_remediate', name: policy, enabled: true, configJson: JSON.stringify({ riskThreshold: 50, allowActions: ['pkg_update'], requireApproval: true }) } as any,
  });
  await prisma.platformSetting.upsert({ where: { key: 'auto_remediation_enabled' }, create: { key: 'auto_remediation_enabled', value: 'true' }, update: { value: 'true' } });
  return { tenant, device, finding, cve, policy };
}

async function cleanup(f: Fixture): Promise<void> {
  await prisma.remediationTask.deleteMany({ where: { deviceId: f.device.id } }).catch(() => {});
  await prisma.operationRun.deleteMany({ where: { id: { startsWith: `auto_remediate:${f.device.id}:` } } }).catch(() => {});
  await prisma.finding.deleteMany({ where: { deviceId: f.device.id } }).catch(() => {});
  await prisma.agent.deleteMany({ where: { deviceId: f.device.id } }).catch(() => {});
  await prisma.device.deleteMany({ where: { id: f.device.id } }).catch(() => {});
  await prisma.vulnerability.deleteMany({ where: { cveId: f.cve } }).catch(() => {});
  await prisma.policy.deleteMany({ where: { name: f.policy } }).catch(() => {});
  await prisma.platformSetting.update({ where: { key: 'auto_remediation_enabled' }, data: { value: 'false' } }).catch(() => {});
}

/** One evaluation of the one finding — the exact call the sweep makes at :621. */
async function evaluate(f: Fixture): Promise<void> {
  await maybeAutoRemediate({
    device: f.device,
    agentHeartbeat: new Date(),
    tenantId: f.tenant,
    createdFindingId: f.finding.id,
    cveId: f.cve,
    pkgRaw: PKG,
    targetVersionRaw: '3.0.1',
    risk: 99,
    vendorRaw: 'debian',
  });
}

/**
 * A two-party barrier, so the interleaving the row is about is PRODUCED rather
 * than hoped for. Both callers park in the production test seam after their
 * dedup read and are released together, so both have provably finished every
 * read that could authorise a second insert before either reaches the create.
 */
function twoPartyBarrier(): { arrive: () => Promise<void>; arrivals: () => number } {
  let arrived = 0;
  let release!: () => void;
  const open = new Promise<void>((res) => { release = res; });
  return {
    arrive: async () => {
      arrived += 1;
      if (arrived >= 2) { release(); return; }
      // Bounded, so a caller that never arrives fails an assertion instead of
      // hanging the suite until the vitest ceiling.
      await Promise.race([open, new Promise((r) => setTimeout(r, 8000))]);
    },
    arrivals: () => arrived,
  };
}

const auditsFor = (action: string, deviceId: string) =>
  prisma.auditEvent.findMany({ where: { action, targetId: deviceId }, select: { id: true, afterJson: true } });

describe('WK-008 — one open auto-remediation task per finding, CLAIMED', () => {
  beforeEach(async () => {
    await requireDb('src/modules/inventory/wk008-auto-remediate-claim.test.ts');
    // The breaker is a process-wide singleton (breaker-instance.ts pins it on
    // globalThis), so a trip recorded by an earlier file would silently make
    // every case below pass for the wrong reason.
    getRemediationBreaker().reset();
    resetAutoRemediateClaimStats();
    resetBacklogSweepTraversal();
  });

  afterEach(async () => {
    setAutoRemediateBarrierForTests(null);
    resetBacklogSweepTraversal();
  });

  it('POSITIVE CONTROL: ONE evaluation really creates ONE task, so "only one row" is never "no rows"', async () => {
    const f = await fixture();
    try {
      await evaluate(f);
      const tasks: any[] = await prisma.remediationTask.findMany({ where: { deviceId: f.device.id } });
      expect(
        tasks.length,
        'POSITIVE CONTROL FAILED: the trigger created no task, so every "exactly one task" assertion in ' +
          'this file would pass for the wrong reason — a caller that creates nothing also creates nothing twice',
      ).toBe(1);
      expect(tasks[0].action).toBe('pkg_update');
      expect(tasks[0].status).toBe('pending_approval');
      // The indexed dedup keys are stamped, or the re-check inside the claim is
      // reading columns that are null.
      expect(tasks[0].targetCve).toBe(f.cve);
      expect(tasks[0].targetPkg).toBe(PKG);
      const errs = await auditsFor('remediation.auto_error', f.device.id);
      expect(errs.length, 'the trigger swallowed an error instead of creating the task, so the row above proved nothing').toBe(0);
    } finally { await cleanup(f); }
  }, 30_000);

  it('TWO CONCURRENT evaluations of one finding create exactly ONE task, and it is announced once', async () => {
    const f = await fixture();
    const bar = twoPartyBarrier();
    setAutoRemediateBarrierForTests(bar.arrive);
    try {
      await Promise.all([evaluate(f), evaluate(f)]);

      // POSITIVE CONTROL on the harness, in the SAME test: both callers really
      // reached the point after their dedup read. Without this, "one task" is
      // satisfied by a race that was never staged.
      expect(
        bar.arrivals(),
        `only ${bar.arrivals()} of the two concurrent evaluations reached the barrier, so the race was never ` +
          `staged and "one task" proves nothing about concurrency`,
      ).toBe(2);

      const tasks: any[] = await prisma.remediationTask.findMany({ where: { deviceId: f.device.id }, select: { id: true, action: true } });
      expect(
        tasks.length,
        `two concurrent evaluations of ${f.cve} on one device produced ${tasks.length} tasks ` +
          `(${tasks.map((t) => t.id).join(',')}) — duplicate package commands, duplicate mutex contention, ` +
          `and conflicting verification outcomes for one finding`,
      ).toBe(1);
      expect(tasks[0].action).toBe('pkg_update');

      // The converging second attempt must NOT re-run the post-create side
      // effects: two audit rows on one task is a duplicate claim about work
      // that happened once.
      const created = await auditsFor('remediation.auto_created', f.device.id);
      expect(
        created.length,
        `one task carries ${created.length} remediation.auto_created events, so the converging path re-ran its ` +
          `post-create side effects`,
      ).toBe(1);

      // The claim key is the caller-derived content key. A time component
      // would be invisible here only if it were absent, so this pins it: it is
      // read back from the row, not from the source text.
      const run: any = await prisma.operationRun.findUnique({ where: { id: autoRemediateRunId(f.device.id, f.cve, 'pkg_update') } });
      expect(
        run,
        `no claim row under the caller-derived key ${autoRemediateRunId(f.device.id, f.cve, 'pkg_update')}, so the ` +
          `create was not taken under a claim at all`,
      ).toBeTruthy();
      expect(run.state).toBe('succeeded');
    } finally { await cleanup(f); }
  }, 30_000);

  it('a LATER evaluation RE-CLAIMS the finished run and converges on the winner, without re-announcing it', async () => {
    const f = await fixture();
    // A barrier that holds the FIRST arrival until the SECOND is also parked at
    // the seam, and then holds the second until the first evaluation's task is
    // COMMITTED. The held caller's outer dedup read has already run and was empty,
    // so when it finally reaches the claim the run is `succeeded` - the one
    // interleaving the self-release property exists for, and the one the
    // 2026-09-29 provenance fix deliberately still allows: a caller that FINDS the
    // row may take it over, a caller that LOST the create may not. The task row and
    // the `succeeded` marker commit in the same transaction, so seeing the task IS
    // seeing the completed run.
    //
    // THE FIRST VERSION OF THIS BARRIER RELEASED THE FIRST CALLER IMMEDIATELY and
    // relied on the second caller simply turning up next. That is a race against
    // the scheduler, and it lost: in a full run on a loaded box the second
    // `evaluate()` had not reached the seam by the time the first had already
    // created and committed, so the positive control below reported 1 of 2 and the
    // case failed for a reason that had nothing to do with the property under test.
    // The interleaving has to be PRODUCED, which is what `twoPartyBarrier` above
    // exists for; this is the same idiom with a second phase.
    //
    // It also carried a `held` promise that was resolved and NEVER AWAITED - a
    // barrier that read like it held a caller and held nothing. The wait is real
    // now, and the 8s bound is this file's own: a backstop that turns a caller
    // which never arrives into a failed assertion instead of a hung suite, never
    // the mechanism the interleaving depends on.
    let arrived = 0;
    let secondAtSeam!: () => void;
    const bothAtSeam = new Promise<void>((res) => { secondAtSeam = res; });
    setAutoRemediateBarrierForTests(async () => {
      arrived += 1;
      if (arrived === 1) {
        await Promise.race([bothAtSeam, new Promise((r) => setTimeout(r, 8000))]);
        return;
      }
      // The first caller is now provably parked BEFORE its create, so waiting for
      // that create to commit cannot race it.
      secondAtSeam();
      for (let i = 0; i < 400; i += 1) {
        if (await prisma.remediationTask.count({ where: { deviceId: f.device.id } })) break;
        await new Promise((r) => setTimeout(r, 25));
      }
    });
    try {
      await Promise.all([evaluate(f), evaluate(f)]);

      // POSITIVE CONTROL on the harness, in the SAME test: the race really was
      // staged - the second caller waited on a committed task instead of
      // short-circuiting somewhere earlier.
      expect(arrived, `only ${arrived} of the two evaluations reached the seam before the create, so nothing was staged`).toBe(2);

      const second: any[] = await prisma.remediationTask.findMany({ where: { deviceId: f.device.id } });
      expect(
        second.length,
        `two evaluations of ${f.cve} - the second re-running its check after the first committed - produced ` +
          `${second.length} tasks (${second.map((t) => t.id).join(',')})`,
      ).toBe(1);

      const created = await auditsFor('remediation.auto_created', f.device.id);
      expect(
        created.length,
        `one task carries ${created.length} remediation.auto_created events, so the converging evaluation re-ran its post-create side effects`,
      ).toBe(1);

      // The self-release property, MEASURED rather than asserted in prose: the
      // second evaluation took the SAME claim over and found it complete. If
      // the id carried a time component, this row's second, legitimate
      // remediation would be refused forever and the run would never advance
      // past attempt 1.
      const run: any = await prisma.operationRun.findUnique({ where: { id: autoRemediateRunId(f.device.id, f.cve, 'pkg_update') } });
      expect(run, 'the claim row is missing, so the create was not taken under a claim at all').toBeTruthy();
      expect(
        Number(run.attempt),
        `the claim row is still at attempt ${run.attempt}, so the second evaluation took a DIFFERENT claim id - ` +
          `the key is carrying a component it must not carry (a time bucket refuses the second legitimate remediation)`,
      ).toBeGreaterThanOrEqual(2);
      expect(run.state, 'a converged evaluation left the run in a state a reader could mistake for work in progress').toBe('succeeded');
    } finally { await cleanup(f); }
  }, 30_000);

  it('a claim HELD by another owner DEFERS: no task, a counter, an audit, and a finding that stays re-evaluable', async () => {
    const f = await fixture();
    try {
      const runId = autoRemediateRunId(f.device.id, f.cve, 'pkg_update');
      // Exactly what another backend process leaves behind while it holds the
      // claim: `running`, owned, lease in the future. Forcing it is what makes
      // the contended branch reachable deterministically — the concurrent case
      // above can also legitimately CONVERGE instead of being refused.
      await prisma.operationRun.create({
        data: { id: runId, kind: 'auto_remediate', targetId: f.device.id, tenantId: f.tenant, state: 'running', attempt: 1, owner: 'another-backend-process', leaseExpiresAt: new Date(Date.now() + 120_000) } as any,
      });
      resetAutoRemediateClaimStats();
      await evaluate(f);

      const tasks = await prisma.remediationTask.findMany({ where: { deviceId: f.device.id } });
      expect(tasks.length, 'a refused claim still created a task, so the claim is not a gate').toBe(0);

      const contended = await auditsFor('remediation.auto_claim_contended', f.device.id);
      expect(
        contended.length,
        'a deferral produced no audit event, so an operator cannot tell contention from a device that had nothing to do',
      ).toBe(1);
      expect(autoRemediateClaimStats().contended, 'the deferral was not counted, so contention is invisible in the tick summary').toBe(1);
      const detail: any = typeof contended[0].afterJson === 'string' ? JSON.parse(contended[0].afterJson) : contended[0].afterJson;
      expect(
        String(detail?.findingId || ''),
        'the contention audit does not name the finding, so an operator cannot find the work that was deferred',
      ).toBe(f.finding.id);

      // A deferral is NOT a result. The finding must still be in a state the
      // next sweep pass will pick it up in, or a claim holder that then rolled
      // back would have turned the race into a permanently lost remediation.
      const finding: any = await prisma.finding.findUnique({ where: { id: f.finding.id }, select: { status: true } });
      expect(['open', 'triaged'], 'the deferral advanced the finding, so nothing will ever re-evaluate it').toContain(finding.status);

      // POSITIVE CONTROL, same test: with the foreign claim released the VERY
      // SAME evaluation creates the task, so "no task" above is a refusal and
      // not a caller that quietly stopped working.
      await prisma.operationRun.update({ where: { id: runId }, data: { state: 'failed', leaseExpiresAt: null } });
      await evaluate(f);
      const after = await prisma.remediationTask.count({ where: { deviceId: f.device.id } });
      expect(
        after,
        'with the foreign claim released the same evaluation still created nothing, so the "refused" ' +
          'assertions above prove nothing about the claim',
      ).toBe(1);
      const created = await auditsFor('remediation.auto_created', f.device.id);
      expect(created.length, 'the released re-evaluation did not announce the task it created').toBe(1);
    } finally { await cleanup(f); }
  }, 30_000);

  it('the SWEEP reports a contended claim as a deferral on its own outcome, and queues once when the claim is free', async () => {
    const f = await fixture();
    try {
      const runId = autoRemediateRunId(f.device.id, f.cve, 'pkg_update');
      await prisma.operationRun.create({
        data: { id: runId, kind: 'auto_remediate', targetId: f.device.id, tenantId: f.tenant, state: 'running', attempt: 1, owner: 'another-backend-process', leaseExpiresAt: new Date(Date.now() + 120_000) } as any,
      });
      resetAutoRemediateClaimStats();
      resetBacklogSweepTraversal();
      const contended = await sweepBacklogAutoRem(Date.now());
      expect(
        Number(contended.claimContended || 0),
        `the sweep deferred onto a held claim but reported claimContended=${contended.claimContended} — the contention ` +
          `is invisible, which is the same absence class as the offset-rotation bug`,
      ).toBeGreaterThan(0);
      expect(contended.queued, 'the sweep reported a queued task while its only claim was held by another owner').toBe(0);
      expect(
        await prisma.remediationTask.count({ where: { deviceId: f.device.id } }),
        'the sweep created a task while another process held the claim',
      ).toBe(0);

      // POSITIVE CONTROL, same test: release the claim, reset the rotation, and
      // the very same sweep queues exactly one.
      await prisma.operationRun.update({ where: { id: runId }, data: { state: 'failed', leaseExpiresAt: null } });
      resetBacklogSweepTraversal();
      const free = await sweepBacklogAutoRem(Date.now());
      expect(
        free.queued,
        `with the claim free the sweep queued ${free.queued} tasks (evaluated=${free.evaluated} blocked=${free.blocked}), ` +
          `so the "contended" assertions above are satisfied by a sweep that never reaches the trigger`,
      ).toBe(1);
      expect(await prisma.remediationTask.count({ where: { deviceId: f.device.id } })).toBe(1);
    } finally { await cleanup(f); }
  }, 60_000);
});
