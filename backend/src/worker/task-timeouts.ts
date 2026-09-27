// Remediation timeout sweeper (Tier 2 stability).
//
// A dispatched/executing task whose agent goes silent past its action budget
// is failed server-side, classified, fed to the circuit breaker, and — for
// transient/timeout failures under the retry cap — re-queued automatically
// with backoff metadata in the audit trail.
//
// Startup cron at the bottom: first sweep 90s after boot, then every 60s,
// skipped when NODE_ENV=test (the exported sweepTimedOutTasks() is pure
// enough to call directly from tests with an injected now).
import { prisma, isDbAvailable } from '../lib/prisma.js';
import { isSqliteUrl } from '../lib/db.js';
import { actionTimeoutMs, MAX_AUTO_RETRIES, type FailureClassification } from '../modules/remediation/timeouts.js';
import { taskIndexFields } from '../lib/finding-index.js';
import { registerWorker, scheduleWorkerTick } from './worker-registry.js';

const ACTIVE_STATUSES = ['dispatched', 'executing'];

export type SweepOutcome = { timedOut: number; retried: number; parked: number };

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

export async function sweepTimedOutTasks(now: number = Date.now()): Promise<SweepOutcome> {
  const out: SweepOutcome = { timedOut: 0, retried: 0, parked: 0 };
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
    if (claimHookForTests) await claimHookForTests(t.id);
    await prisma.$transaction(async (tx) => {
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
        await tx.remediationTask.create({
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
      }
    });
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
          const envelope = await issueTaskCommand({ task: clone, params, persistence: 'delivery', dryRun: Boolean(clone.dryRun) });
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
    try {
      const { promoteLinkedFinding } = await import('../modules/remediation/routes.js');
      // P1 Task 6: the whole task, so the promotion compare-and-sets on the
      // target device too (a findingId alone could name another device's row).
      await promoteLinkedFinding(t, 'failed', ['in_progress', 'remediation_approved']);
    } catch {}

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
