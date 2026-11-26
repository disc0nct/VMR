// Remediation timeout sweeper (Tier 2 stability).
//
// A dispatched/executing task whose agent goes silent past its action budget
// is failed server-side, classified, fed to the circuit breaker, and — for
// transient/timeout failures under the retry cap — re-queued automatically
// with backoff metadata in the audit trail.
//
// WK-007: the retry and the failure commit together, so by the time the
// post-commit side effects run the finding already has live work next to it.
// The promotion reversal is therefore ONE compare-and-set that requires no live
// task (see `demoteFindingIfUnworked`), and a withheld reversal is reported in
// `SweepOutcome.demotionSkipped` rather than being indistinguishable from a
// reversal that happened.
//
// Startup cron at the bottom: first sweep 90s after boot, then every 60s,
// skipped when NODE_ENV=test (the exported sweepTimedOutTasks() is pure
// enough to call directly from tests with an injected now).
import { prisma, isDbAvailable } from '../lib/prisma.js';
import { isSqliteUrl } from '../lib/db.js';
import { actionTimeoutMs, MAX_AUTO_RETRIES, type FailureClassification } from '../modules/remediation/timeouts.js';
import { taskIndexFields } from '../lib/finding-index.js';
// AG-022: the shared attempt-lease derivations. Imported, never restated - the
// heartbeat that hands commands out and this sweeper must answer "is this
// task's outcome still uncertain?" identically or one of them is lying.
import { unresolvedAttemptCounts, deviceInContactAt, DEVICE_CONTACT_WINDOW_MS } from '../modules/agent/attempt-lease.js';
import { registerWorker, scheduleWorkerTick } from './worker-registry.js';
import { lockTaskRow, withTaskResultLock } from '../lib/task-result-lock.js';

const ACTIVE_STATUSES = ['dispatched', 'executing'];

/**
 * The finding statuses a timeout reversal acts on. This is the SAME pair the
 * filed row names and the same pair `promoteLinkedFinding` was called with, so
 * the demotion still reverses exactly what the old call reversed and nothing
 * else. Named once because the CAS predicate and the diagnostic re-read below
 * must agree, and two spellings of "still promoted" that drift is the same
 * defect one level down.
 */
const PROMOTED_FINDING_STATUSES = ['in_progress', 'remediation_approved'];

export type SweepOutcome = {
  timedOut: number;
  retried: number;
  parked: number;
  /**
   * WK-007. Promoted findings this pass REFUSED to demote to `failed` because
   * live remediation work for them exists right now — almost always the retry
   * this same sweep just created, or one an operator dispatched inside the
   * post-commit window.
   *
   * Before WK-007 this number did not exist and could not: the demotion was an
   * unconditional post-commit write, so a pass that demoted a finding under a
   * live retry was indistinguishable from a pass that demoted an orphan. The
   * counter is what makes "the demotion was withheld" a fact a caller can read
   * rather than a thing it has to go and prove against the database.
   */
  demotionSkipped?: number;
  /**
   * AG-022. Overdue tasks this pass left ALONE because a durable attempt for
   * them was issued and never resolved, and their device is still in contact.
   *
   * It is optional and it is only present when non-zero, deliberately: a sweep
   * that withheld nothing is exactly the sweep the P2 Task 24 contract pins with
   * a whole-object comparison, and a permanently-present zero would be a
   * fabricated claim that the guard ran on a sweep that never reached it. A
   * number that only exists when it says something is a number that means
   * something.
   */
  attemptsDeferred?: number;
  /**
   * AG-022. The bound was REACHED: an unresolved attempt on a device that is
   * still in contact has now been deferred for the whole grace window, so the
   * platform stopped waiting and did the ordinary fail-and-retry. Reported
   * because a bound that is silently hit is the same defect one level down - an
   * operator would otherwise see the retry and never learn that the guard had
   * been holding the line until it gave up.
   */
  attemptLeasesExpired?: number;
};

/**
 * AG-022: how much longer than an action's own budget the sweeper will keep
 * waiting for a device that is demonstrably still in contact and has not
 * accepted a result.
 *
 * The guard has to be bounded, because the evidence it waits for is an absence
 * - a device that heartbeats forever and never reports would otherwise pin the
 * task `dispatched` for good. Fifteen minutes is one heartbeat-cadence window
 * past the budget, and it is a bound on the WAIT, never on the suppression: at
 * `budget + DEFER_GRACE_MS` the row is handled exactly as it was before AG-022
 * existed, and `attemptLeasesExpired` says so.
 */
export const DEFER_GRACE_MS = 15 * 60 * 1000;

/**
 * P2 Task 24. Set by the registry's stop hook, and never cleared: once
 * shutdown has begun this worker must not fail, retry or park a task, because
 * every write it makes is a claim about work that either committed or did not.
 * A sweep that reads rows and then finds the client gone would otherwise
 * return the zero triple, which is indistinguishable from "nothing was
 * overdue" — the same fabrication the SLA sweeper had.
 */
let shuttingDown = false;

/** Test-only: read the latch. Never a setter — production has no way to clear it. */
export function taskTimeoutsShuttingDown(): boolean {
  return shuttingDown;
}

/**
 * Test-only: drive the latch. Named with the `__` prefix used by the sweep-guard
 * seam above, and deliberately the ONLY way to set it.
 *
 * Why a seam rather than a boot-level test: the latch is set by the registry's
 * stop hook, which only runs when the module is imported with
 * `NODE_ENV !== 'test'` — i.e. never inside a vitest worker. Testing the
 * latch's BEHAVIOUR (does a sweep that starts after shutdown report work it did
 * not do?) needs to set it, and the alternative — booting a child process with
 * a live database — would prove the same thing far more slowly and with a real
 * chance of touching a database. The e2e half (the timers actually stop) is
 * covered by worker-drain-e2e.test.ts and main-shutdown-contract.test.ts, which
 * do boot real processes.
 */
export function __setTaskTimeoutsShutdownForTests(on: boolean): void {
  shuttingDown = on;
}

/**
 * Fail every active task that exceeded its action budget, then auto-retry
 * transient/timeout failures up to MAX_AUTO_RETRIES (per device+CVE+action
 * chain within the last 24h) and park anything beyond that for an operator.
 *
 * Race safety (Task 2): the sweep snapshots overdue rows, then claims each
 * one with a conditional updateMany constrained to (id + still-active status
 * + updatedAt no newer than the snapshot) inside a transaction that also
 * creates the retry. An agent success committed after the snapshot fails the
 * match (count 0) and wins — the stale sweep write never overwrites it, no
 * retry is created, and no audit/breaker side effect fires for the unclaimed
 * row. The recency half is `lte`, not bare equality: PG timestamptz
 * round-trips through the driver at lower precision than it stores, so a
 * read-side upward rounding must not look like a rival write (silent no-op),
 * while any genuine rival write bumps updatedAt ~hours forward and still
 * defeats the claim. Status-preserving touches (e.g. auto-dispatch wait
 * markers) also bump updatedAt, so the predicate still protects them.
 * A module-level overlap guard collapses concurrent timer callbacks (and
 * concurrent callers) into a single running sweep.
 */
let sweepRunning = false;

// Test-only: overlap-guard toggle so the concurrent-sweep test can force two
// sweeps to truly race the conditional claim (guard ON collapses them into
// one execution before any claim runs). Default ON (prod behavior).
let sweepGuardEnabled = true;
export function __setTaskTimeoutSweepGuardForTests(on: boolean): void {
  sweepGuardEnabled = on;
}

// Test seam (Task 2 fix-round): awaited per overdue row AFTER the snapshot
// but BEFORE the claim transaction opens, so race tests can deterministically
// interleave T1 (rival write) between T0 (snapshot) and T2 (claim). It MUST
// sit outside $transaction: an interactive tx takes a SQLite write lock, so a
// delay inside it would serialize the rival write behind the claim and the
// T0->T1->T2 ordering would never actually happen (false-positive green).
// Never set in prod. Reset with __setTaskTimeoutClaimHookForTests(null).
type ClaimHook = (taskId: string) => Promise<void> | void;
let claimHookForTests: ClaimHook | null = null;
export function __setTaskTimeoutClaimHookForTests(fn: ClaimHook | null): void {
  claimHookForTests = fn;
}

/**
 * WK-007 test seam: awaited per claimed row AFTER the claim+retry transaction
 * has COMMITTED and BEFORE the post-commit finding demotion.
 *
 * It sits there and nowhere else on purpose. The window this row is about is
 * exactly "the retry exists and is live, the timed-out task is already failed,
 * and the demotion has not run yet", so a seam before the transaction would let
 * a fixture create its task where the pre-fix code would already have refused
 * to demote (the pre-fix code demoted unconditionally, so no placement is safe
 * for it — but a seam after the claim would make the retry unreachable and the
 * fixture unrepresentative of the reported interleaving). Same justification,
 * and the same "never set in prod" rule, as `claimHookForTests` above.
 */
type PostCommitHook = (info: { taskId: string; retryId: string | null }) => Promise<void> | void;
let postCommitHookForTests: PostCommitHook | null = null;
export function __setTaskTimeoutPostCommitHookForTests(fn: PostCommitHook | null): void {
  postCommitHookForTests = fn;
}

export async function sweepTimedOutTasks(now: number = Date.now()): Promise<SweepOutcome> {
  const out: SweepOutcome = { timedOut: 0, retried: 0, parked: 0, demotionSkipped: 0 };
  if (shuttingDown) return out;
  if (sweepGuardEnabled && sweepRunning) return out;
  sweepRunning = true;
  try {
    if (!(await isDbAvailable())) return out;

    const active = await prisma.remediationTask.findMany({
      where: { status: { in: ACTIVE_STATUSES } },
      select: { id: true, deviceId: true, action: true, paramsJson: true, payloadHash: true, signature: true, findingId: true, tenantId: true, dryRun: true, resultJson: true, updatedAt: true },
      take: 200,
      orderBy: { updatedAt: 'asc' },
    });

    // AG-022: the two pieces of evidence the concurrency guard needs, read in
    // ONE batch the first time an overdue row asks for them (lazily, and inside
    // the loop on purpose, so the P2 Task 24 shutdown latch above still holds:
    // a sweep that began shutting down never issues these reads at all).
    //
    // `uncertain` = "the platform put an attempt on the wire for this task and
    // never accepted a result for it", which is history and stays true after
    // every lease has expired. `inContact` = "the device is still heartbeating",
    // which is the only thing that distinguishes a host mid-install from a host
    // that was powered off an hour ago. Both are required: either alone is a
    // guard that either never fires or blocks work forever.
    let evidencePromise: Promise<{ uncertain: Map<string, number>; beats: Map<string, Date> }> | null = null;
    const evidence = (ids: string[], deviceIds: string[]) => {
      if (!evidencePromise) {
        evidencePromise = (async () => {
          const [counts, agents] = await Promise.all([
            unresolvedAttemptCounts(ids),
            prisma.agent.findMany({ where: { deviceId: { in: deviceIds } }, select: { deviceId: true, lastHeartbeat: true } }),
          ]);
          return {
            uncertain: counts,
            beats: new Map(agents.map((a: any) => [String(a.deviceId), new Date(a.lastHeartbeat)] as const)),
          };
        })();
      }
      return evidencePromise;
    };

  for (const t of active) {
    // P2 Task 24: re-checked PER ROW, not once per sweep. The list above is a
    // snapshot taken before shutdown may have begun, and a sweep that keeps
    // failing/parking rows after `$disconnect` writes nothing while still
    // incrementing `timedOut` — a fabricated outcome for work that did not
    // happen. Refusing here keeps the zero triple honest.
    if (shuttingDown) return out;
    const budget = actionTimeoutMs(String(t.action));
    const idleMs = now - new Date(t.updatedAt).getTime();
    if (idleMs <= budget) continue;

    // AG-022: do not auto-create a CONCURRENT attempt for a task whose previous
    // attempt is unresolved while its device is still in contact.
    //
    // The row used to be failed and a fresh retry created unconditionally on
    // silence, and silence is not evidence of anything: it is equally what a
    // 30-minute KB install looks like at the 10-minute mark and what a powered-
    // off host looks like. Creating the retry anyway runs two copies of the
    // same work on one machine - apt/dnf lock contention, a second reboot, a
    // second package removal - which is AG-022's blast radius verbatim, and the
    // per-action budgets in `timeouts.ts` already name it ("the sweeper fails a
    // still-working install, auto-creates a concurrent retry (apt/dnf lock
    // contention)").
    //
    // It is a DEFER, not a fail: the task is left exactly as it is, so a result
    // that arrives still lands on a live row, and the next pass re-decides with
    // fresh evidence. The bound is DEFER_GRACE_MS above, and reaching it is
    // reported rather than absorbed.
    const graceExpired = idleMs > budget + DEFER_GRACE_MS;
    try {
      const { uncertain, beats } = await evidence(
        active.filter((r: any) => now - new Date(r.updatedAt).getTime() > actionTimeoutMs(String(r.action))).map((r: any) => String(r.id)),
        Array.from(new Set(active.map((r: any) => String(r.deviceId)))),
      );
      const unresolved = Number(uncertain.get(String(t.id)) || 0);
      const inContact = deviceInContactAt(beats.get(String(t.deviceId)) ?? null, now);
      if (unresolved > 0 && inContact && !graceExpired) {
        out.attemptsDeferred = (out.attemptsDeferred || 0) + 1;
        console.warn(
          `[task-timeouts] task ${String(t.id)} (${String(t.action)}) past its ${Math.round(budget / 60000)} min budget but NOT failed: ${unresolved} unresolved attempt(s) on a device that heartbeated within ${Math.round(DEVICE_CONTACT_WINDOW_MS / 60000)} min — no concurrent retry was created`,
        );
        continue;
      }
      if (unresolved > 0 && inContact && graceExpired) {
        out.attemptLeasesExpired = (out.attemptLeasesExpired || 0) + 1;
        console.warn(
          `[task-timeouts] task ${String(t.id)} (${String(t.action)}) still unresolved after the ${Math.round(DEFER_GRACE_MS / 60000)} min grace window — the AG-022 concurrency bound was REACHED and the row is being failed now`,
        );
        try {
          const a: any = await import('../modules/audit/routes.js');
          await a.appendAudit({
            action: 'remediation.attempt_lease_expired',
            targetType: 'remediation',
            targetId: String(t.id),
            afterJson: {
              deviceId: String(t.deviceId),
              action: String(t.action),
              unresolvedAttempts: unresolved,
              budgetMinutes: Math.round(budget / 60000),
              graceMinutes: Math.round(DEFER_GRACE_MS / 60000),
              note: 'the AG-022 concurrency guard held this retry back for the whole grace window and has now released it; the device was still in contact the whole time',
            },
          });
        } catch {}
      }
    } catch (e) {
      // Fail TOWARD the old behaviour and say why: an unreadable attempt
      // journal is an outage, not evidence that the outcome is resolved, and
      // refusing every sweep on a flaky read would be a worse product than the
      // defect. The log line is the difference between the two.
      console.warn('[task-timeouts] attempt-journal evidence unavailable; falling back to the pre-AG-022 decision', String((e as any)?.message || e).slice(0, 200));
    }

    // How many attempts has this device+action chain already burned in 24h?
    // P3: counted over the SAME terminal set as the retry-cap query below
    // (verify_failed included) — the old unfiltered count disagreed with
    // retriesAlready in the audit trail. +1 for this row (not terminal yet,
    // about to fail).
    const TERMINAL_RETRY_STATUSES = ['failed', 'verified', 'success', 'rolled_back', 'rejected', 'verify_failed'];
    const since = new Date(now - 24 * 60 * 60 * 1000);
    const prior = await prisma.remediationTask.findMany({
      where: {
        deviceId: t.deviceId,
        action: t.action,
        status: { in: TERMINAL_RETRY_STATUSES },
        updatedAt: { gte: since },
      },
      select: { id: true, status: true },
    });
    const attempt = prior.length + 1; // including this one

    // Preserve any agent-supplied result already on the row (live incident:
    // a resurrected task carried a real exit-127 agent result that the
    // timeout marker overwrote). Timeout metadata overlays it; the agent's
    // exitCode/stdout/attestation survive for forensics.
    let priorResult: any = {};
    try { priorResult = typeof t.resultJson === 'string' ? JSON.parse(t.resultJson) : (t.resultJson || {}); } catch { priorResult = {}; }
    const resultJson: any = {
      ...priorResult,
      timeout: true,
      errorClass: 'timeout' as const,
      reason: `No agent result within ${Math.round(budget / 60000)} min`,
      receivedAt: new Date(now).toISOString(),
    };
    const resultData = (isSqliteUrl() ? JSON.stringify(resultJson) : resultJson) as any;

    // Retry chain: same device+action (+same CVE when params carry one)
    const params: any = parseMaybeJson(t.paramsJson);
    const cve: string | null = typeof params?.cve === 'string' ? params.cve : null;

    // Claim the row and decide the retry atomically. The update only matches
    // while the row is exactly as snapshotted — a rival sweep or an agent
    // result committed after the snapshot yields count 0 and we skip the row
    // entirely (no retry, no audits, no breaker signal for it).
    let claimed = false;
    let createRetry = false;
    let retriesAlready = 0;
    let retryId: string | null = null;
    if (claimHookForTests) await claimHookForTests(t.id);
    await withTaskResultLock(String(t.id), () => prisma.$transaction(async (tx) => {
      await lockTaskRow(tx, String(t.id));
      // A durable result receipt may have committed just before a crash even
      // though the task transition did not. Timing out that row would make the
      // authenticated replay unrecoverable (replay only resumes open tasks).
      // Receipt presence is therefore a timeout veto, checked in the same
      // transaction as the claim.
      const existingReceipt = await tx.commandResultReceipt.findFirst({
        where: { taskId: t.id },
        select: { id: true },
      });
      if (existingReceipt) return;
      const res = await tx.remediationTask.updateMany({
        where: { id: t.id, updatedAt: { lte: t.updatedAt }, status: { in: ACTIVE_STATUSES } },
        data: { status: 'failed', resultJson: resultData, updatedAt: new Date(now) },
      });
      if (res.count !== 1) return; // someone else won the race
      claimed = true;

      const terminalPrior = await tx.remediationTask.findMany({
        where: {
          deviceId: t.deviceId,
          action: t.action,
          // P2: verify_failed is terminal (auto-verify parks chains there) —
          // omitting it undercounted retriesAlready and granted extra
          // auto-retries past MAX_AUTO_RETRIES. Shared const with the
          // pre-claim attempt count above (P3: they must never drift apart).
          status: { in: TERMINAL_RETRY_STATUSES },
          // Windowed count: terminal tasks OLDER than `since` (24h, above) are
          // excluded — ancient history must neither park retries prematurely
          // nor grant extra retries (behavioral pin: task-timeouts.test.ts).
          updatedAt: { gte: since },
          ...(cve ? { targetCve: cve } : {}),
        },
        select: { id: true },
      });
      retriesAlready = terminalPrior.length - 1; // excluding the one we just failed

      createRetry = retriesAlready < MAX_AUTO_RETRIES;
      if (createRetry) {
        // AG-001: the retry row is seeded with the previous stamp, then RE-SIGNED
        // as its own canonical envelope below. A retry is a new attempt, so it
        // must never inherit the timed-out attempt's signature.
        const created = await tx.remediationTask.create({
          data: {
            tenantId: t.tenantId,
            deviceId: t.deviceId,
            findingId: t.findingId,
            ...taskIndexFields(params),
            action: t.action,
            paramsJson: t.paramsJson,
            payloadHash: t.payloadHash,
            signature: t.signature,
            status: 'scheduled',
            // AG-002: the retry inherits the timed-out attempt's SIGNED dry-run
            // value. A sweep that silently promoted a simulation to real work
            // would be an unattended privilege escalation.
            dryRun: Boolean(t.dryRun),
          } as any,
        });
        // WK-007: the demotion below is withheld when this row is live, so the
        // sweep has to be able to NAME the row that owns the finding — a count
        // that says "not demoted" without saying what blocked it is the same
        // absence the row is about.
        retryId = String((created as any)?.id || '');
        if (!retryId) retryId = null;
      }
    }));
    if (!claimed) continue;
    out.timedOut++;

    // AG-001: the retry row gets its OWN canonical envelope (fresh nonce at its
    // dispatch, and a stamp that is already canonical here). Never the failed
    // attempt's signature.
    if (createRetry) {
      try {
        const { issueTaskCommand, stampTaskSignature } = await import('../modules/remediation/routes.js');
        const clone: any = await prisma.remediationTask.findFirst({
          where: { deviceId: t.deviceId, action: t.action, status: 'scheduled', findingId: t.findingId ?? null },
          orderBy: { createdAt: 'desc' },
        });
        if (clone) {
          // AG-002: re-sign the retry with ITS OWN signed dry-run value. The
          // clone row is the source of truth (it inherited it at create above),
          // so the sweep can never re-sign a simulation as a real command.
          //
          // recordAttempt:false (wave 1). This stamp is a PLACEHOLDER signature
          // on a `scheduled` row - the real wire envelope is minted at dispatch
          // by the task-attempt path, which reserves its own nonce. Recording a
          // `delivery` attempt here inserted a commandNonce row in state
          // `ready` with the delivery TTL (300 s), and createReservation treats
          // any unexpired ready/reserved row for the task as a LIVE attempt: the
          // retry then answered COMMAND_ATTEMPT_ACTIVE to every dispatch for
          // five minutes and was swept to failed without ever being delivered
          // (live: 108 attempt_lease_held rows on one run_scan retry).
          const envelope = await issueTaskCommand({ task: clone, params, persistence: 'delivery', dryRun: Boolean(clone.dryRun), recordAttempt: false });
          await stampTaskSignature(clone.id, envelope);
        }
      } catch (e) {
        console.warn('[task-timeouts] retry envelope re-sign failed', String((e as any)?.message || e).slice(0, 200));
      }
    }

    // Post-commit side effects only: audits, finding demotion, and the
    // circuit-breaker signal fire after the claim+retry transaction commits.
    // Round-5 (A1/E1): a timed-out task must demote its promoted finding too -
    // otherwise 'in_progress' findings linger with no live work and the
    // reopenable-state machinery never sees them.
    //
    // WK-007. WHY THIS IS NO LONGER `promoteLinkedFinding(t,'failed',…)`.
    // The transaction above CREATES the retry in the same commit that fails the
    // old task, so by the time any post-commit code runs the finding already has
    // live remediation work sitting next to it. The old call demoted anyway:
    //   updateMany({ id, deviceId, status: { in: ['in_progress',
    //     'remediation_approved'] } })
    // carries NO condition about that work, so a retry an operator dispatched
    // inside this window (manual dispatch has no 30s settle restriction, and the
    // auto-dispatch tick only skips retries younger than 30s — the re-sign
    // `await` above is easily longer than that) had its finding demoted out from
    // under it, leaving `failed` next to a live `dispatched` task.
    //
    // The demotion is now ONE statement whose predicate carries the invariant
    // that the count-then-write shape could not:
    //
    //   updateMany({ where: { id, deviceId, status: { in: PROMOTED },
    //                        remediationTasks: { none: { status: { in: OPEN } } } },
    //                data:  { status: 'failed' } })
    //
    // `none` is evaluated by the database in the same statement as the write, so
    // a retry that committed before it is seen and one that commits after it was
    // never there to protect. The identity half is `promoteLinkedFinding`'s, not
    // a new one: a task with no findingId, or with no device identity, has no
    // provable target and is refused the same way that function refuses it — the
    // device predicate is load-bearing, because a findingId alone would flip
    // whatever row that id names on another host. The "is a status open"
    // vocabulary is `openTaskStatuses()`, the same single helper the orphan
    // reconciler in worker/auto-dispatch.ts uses, so the two sweeps cannot
    // disagree about what "live work" means.
    //
    // `count === 0` is therefore a COUNT OF WHAT IT COUNTED, not the thing that
    // authorised the write, and a withheld demotion is reported in
    // `demotionSkipped` rather than being folded into a success.
    if (postCommitHookForTests) await postCommitHookForTests({ taskId: t.id, retryId });
    const openStatuses = await liveTaskStatuses();
    const demoted = await demoteFindingIfUnworked(t).catch(() => 0);
    if (demoted !== 1) {
      // WHY THE RE-READ HERE IS DIAGNOSTIC AND NOT THE DECISION. The decision
      // is the statement above; this read only classifies WHY it wrote nothing,
      // because `count === 0` has two very different causes and reporting them
      // as one number is the absence this row is about:
      //   (a) the finding was never promoted (`open`/`triaged`), so the
      //       demotion was a no-op and there is nothing to report; and
      //   (b) the finding IS still promoted, which — given the id, the device
      //       and the status predicate all matched a moment ago — can only mean
      //       a live task blocked it. That is the withhold worth a count, a log
      //       line and an audit record.
      // (a) with no `findingId`/`deviceId` is also (a): `demoteFindingIfUnworked`
      // refuses an unprovable target, and the read below finds no promoted row
      // to name, so it is not reported. A race in this window can mislabel the
      // cause, which is why the CAS - not this read - is what authorises the
      // write.
      const [stillPromoted, live] = await Promise.all([
        prisma.finding.findFirst({
          where: { id: String(t.findingId ?? ''), deviceId: String(t.deviceId ?? '') },
          select: { status: true },
        }).catch(() => null),
        prisma.remediationTask
          .findFirst({
            where: { findingId: t.findingId ?? undefined, status: { in: openStatuses } },
            select: { id: true, status: true },
          })
          .catch(() => null),
      ]);
      const promoted = !!stillPromoted && PROMOTED_FINDING_STATUSES.includes(String(stillPromoted.status));
      if (!promoted) {
        // Case (a): nothing was withheld because there was nothing to reverse.
        // Recorded as a demotion of nothing rather than as a skip, so
        // `demotionSkipped` means what it says.
      } else {
        out.demotionSkipped = (out.demotionSkipped || 0) + 1;
        console.warn(
          `[task-timeouts] finding ${String(t.findingId)} left promoted: live task ${String(live?.id)} (${String(live?.status)})` +
          `${retryId ? ` — retry ${retryId} created by this sweep` : ''}`,
        );
        try {
          const a: any = await import('../modules/audit/routes.js');
          await a.appendAudit({
            action: 'remediation.timeout_finding_retained',
            targetType: 'finding',
            targetId: String(t.findingId),
            afterJson: {
              deviceId: t.deviceId,
              action: t.action,
              taskId: t.id,
              retryId,
              liveTaskId: live?.id ?? null,
              liveTaskStatus: live?.status ?? null,
              note: 'timed-out attempt would have demoted its finding, but live remediation work for that finding exists — the promotion was NOT reversed',
            },
          });
        } catch {}
      }
    }

    try {
      const a: any = await import('../modules/audit/routes.js');
      await a.appendAudit({ action: 'remediation.timeout', targetType: 'remediation', targetId: t.id, afterJson: { deviceId: t.deviceId, action: t.action, budgetMinutes: Math.round(budget / 60000), attempt } });
    } catch {}

    // Feed the circuit breaker (timeout is a failure for tripping purposes)
    try {
      const { getRemediationBreaker } = await import('../modules/remediation/breaker-instance.js');
      getRemediationBreaker().record(String(t.deviceId), String(t.action), 'timeout');
    } catch {}

    const classification: FailureClassification = { errorClass: 'timeout', retryable: true, detail: 'agent silent past budget' };

    if (createRetry) {
      out.retried++;
      try {
        const a: any = await import('../modules/audit/routes.js');
        await a.appendAudit({ action: 'remediation.auto_retry', targetType: 'remediation', targetId: t.id, afterJson: { deviceId: t.deviceId, action: t.action, attempt: retriesAlready + 2, classification: classification.errorClass } });
      } catch {}
    } else {
      out.parked++;
      try {
        const a: any = await import('../modules/audit/routes.js');
        await a.appendAudit({ action: 'remediation.needs_attention', targetType: 'remediation', targetId: t.id, afterJson: { deviceId: t.deviceId, action: t.action, retriesExhausted: MAX_AUTO_RETRIES, classification: classification.errorClass, reason: 'retries exhausted', taskId: t.id } });
      } catch {}
    }
  }
  } finally { sweepRunning = false; }
  return out;
}

/** Plan-facing alias for the timeout sweep (same race-free entry point). */
export const runTimeoutSweepOnce = sweepTimedOutTasks;

function parseMaybeJson(v: any): any {
  if (v == null) return null;
  if (typeof v === 'object') return v;
  if (typeof v === 'string') { try { return JSON.parse(v); } catch { return null; } }
  return null;
}

/**
 * The statuses that count as "remediation work is still live", from the ONE
 * derivation every dedup path in this repository uses
 * (modules/remediation/breaker.ts `openTaskStatuses`). A restated list here would
 * be a second answer to "is there work in flight", and the two answers would
 * disagree the first time a status was added. Dynamically imported and cached
 * because `breaker.ts` is a module the dispatch stack already loads, and this
 * file only needs it on the demotion path.
 */
let liveStatuses: string[] | null = null;
async function liveTaskStatuses(): Promise<string[]> {
  if (liveStatuses) return liveStatuses;
  try {
    const { openTaskStatuses } = await import('../modules/remediation/breaker.js');
    liveStatuses = openTaskStatuses();
  } catch {
    // A refusal must not demote: if "live" cannot be established, treat
    // everything as possibly-live and leave the finding promoted. The
    // reconciler in auto-dispatch.ts is what eventually demotes a genuinely
    // orphaned row, and it re-evaluates the same predicate.
    liveStatuses = ['pending_approval', 'scheduled', 'dispatched', 'executing'];
  }
  return liveStatuses;
}

/**
 * WK-007. The compare-and-set the demotion has to be: reverse the promotion ONLY
 * while the finding is still promoted AND nothing is working on it. Returns the
 * number of rows the statement wrote — 1 demoted, 0 withheld, and 0 is a real
 * answer the caller must report rather than a silent success.
 *
 * `promoteLinkedFinding` is deliberately NOT called here and the reason is
 * spelled out at the call site: it cannot express the `none:` half of the
 * invariant, and calling it would reintroduce the demotion-under-a-live-retry
 * bug. The identity contract it defines (findingId AND deviceId, or nothing) is
 * honoured here exactly.
 */
async function demoteFindingIfUnworked(t: { findingId?: string | null; deviceId?: string | null }): Promise<number> {
  const findingId = t?.findingId;
  if (!findingId) return 0;
  const deviceId = t?.deviceId;
  if (!deviceId) return 0;
  const open = await liveTaskStatuses();
  const res = await prisma.finding.updateMany({
    where: {
      id: findingId,
      deviceId,
      status: { in: PROMOTED_FINDING_STATUSES },
      remediationTasks: { none: { status: { in: open } } },
    } as any,
    data: { status: 'failed' } as any,
  });
  return res.count;
}

// Startup cron: skip under test (NODE_ENV=test) so suites can call
// sweepTimedOutTasks() directly with injected time.
//
// P2 Task 24: the timers are armed THROUGH the worker registry, not with a
// bare setInterval. `shutdownWorkers()` clears them, and a sweep already
// inside its body is refused from claiming a new row once shutdown has begun —
// a sweep that started after `prisma.$disconnect()` would report a
// timedOut/retried/parked triple for work the dead client never committed.
if (process.env.NODE_ENV !== 'test') {
  const run = () => sweepTimedOutTasks().catch((e) => console.warn('[task-timeouts] sweep failed', String(e).slice(0, 200)));
  registerWorker({
    name: 'task-timeouts',
    stop: () => { shuttingDown = true; },
    timers: scheduleWorkerTick('task-timeouts', run, { firstDelayMs: 90 * 1000, intervalMs: 60 * 1000 }),
  });
}
