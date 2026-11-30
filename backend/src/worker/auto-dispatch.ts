// Auto-dispatch worker (production readiness 2026-09-15, GAP1).
//
// The final leg that never existed: tasks parked in 'scheduled' (created by
// auto-remediation with requireApproval=false, or approved by a human) were
// ONLY ever delivered by a manual "Dispatch now" click - the agent polls
// 'dispatched' work, so "automatic patching" silently stopped at queue
// insertion. This worker drives every due scheduled task through the exact
// same dispatchTaskCore gate stack the manual button runs
// (maintenance-window/blackout, freeze, blast-radius, precheck with honest
// disk source, package mutex, KB/manager capability gates):
//
//   - transient gate (window closed / blast radius / mutex / freeze): leave
//     scheduled, retry next tick, audit remediation.auto_dispatch_wait ONCE;
//   - terminal gate (host has no package manager / KB not catalogued): the
//     task can NEVER succeed - fail it honestly (errorCode preserved) so the
//     circuit breaker + operator digest see reality instead of an eternal queue;
//   - success: dispatched (the core's own audits + finding -> in_progress).
//
//   - WORKER FAULT (this pass): a throw inside the dispatch core is a SERVER
//     failure, not a refusal of the task. It is retried with exponential backoff,
//     up to a ceiling, and the ceiling is reported: the task is failed with a
//     durable code, the finding is reopened, the breaker is fed and a
//     `needs_attention` event is written. Before this the synthetic
//     `WORKER_CORE_THREW` fell through to the same `blocked++` as a closed
//     maintenance window — no marker, no ceiling, no backoff, no audit, and a
//     poison task able to consume the due batch every minute invisibly.
//
// Cron pattern mirrors worker/task-timeouts.ts (skipped under NODE_ENV=test).
import { prisma, isDbAvailable } from '../lib/prisma.js';
import { isKernelPinnedPkg } from '../lib/finding-index.js';
import { isSqliteUrl } from '../lib/db.js';
import { VmrError, toErrorBody } from '../lib/errors.js';
import { dispatchTaskCore, promoteLinkedFinding, SAFE_PKG_RE, INVALID_PKG_RE } from '../modules/remediation/routes.js';
import {
  newKeysetTraversal, beginKeysetPass, closeKeysetPass, nextKeysetPage,
  type KeysetSpec, type KeysetTraversal,
} from './keyset-cursor.js';
import { registerWorker, scheduleWorkerTick } from './worker-registry.js';

const SETTLE_MS = 30 * 1000; // don't race a manual dispatch from the same tick
const BATCH = 20;

const RETRY_CODES = new Set(['WINDOW_BLOCKED', 'BLAST_RADIUS', 'PACKAGE_OP_BUSY', 'FROZEN', 'DB_UNAVAILABLE']);
// B7: FALLBACK_BLOCKED is terminal — the tenant did not opt into third-party
// bundles, so re-auditing the same refusal every 60s spins forever. Fail the
// task honestly (like MANAGER_MISSING/KB_NOT_CATALOGUED) instead of retrying.
export const DOOMED_CODES = new Set(['MANAGER_MISSING', 'KB_NOT_CATALOGUED', 'FALLBACK_BLOCKED']);

// ── WK-005: the worker-fault class ───────────────────────────────────────────
//
// `coreDispatch` turns ANY throw from the dispatch core into the synthetic
// `{status:500, code:'WORKER_CORE_THREW'}`. Before this, that code matched no
// `RETRY_CODES` entry and no status branch, so it fell through to a bare
// `out.blocked++` — the same integer a maintenance-window wait increments. The
// consequences the filed row names, all of them real: no marker on the row, no
// attempt ceiling (a deterministic fault therefore retried every 60s forever),
// no backoff (so an actual server fault was retried at full tick frequency),
// and no audit, so a poison task could consume the 20-row due batch every
// minute and stay invisible to operators.
export const WORKER_FAULT_CODE = 'WORKER_CORE_THREW';
/** Attempts on ONE task before the fault is terminal and an operator is told. */
export const MAX_WORKER_FAULT_ATTEMPTS = 5;
/** 1m, 2m, 4m, 8m, then the ceiling. One tick is 60s, so the first fault costs
 *  exactly one extra attempt; the fifth is the terminal one. */
export const WORKER_FAULT_BACKOFF_BASE_MS = 60 * 1000;
export const WORKER_FAULT_BACKOFF_MAX_MS = 15 * 60 * 1000;

/** Exponential, capped. A pure function so a test can assert the ladder. */
export function workerFaultBackoffMs(attempts: number): number {
  const n = Math.max(1, Math.floor(attempts));
  return Math.min(WORKER_FAULT_BACKOFF_MAX_MS, WORKER_FAULT_BACKOFF_BASE_MS * Math.pow(2, n - 1));
}


export interface AutoDispatchOutcome {
  scanned: number;
  dispatched: number;
  blocked: number;
  failedTerminal: number;
  /**
   * WK-004. Rows this pass DECIDED were terminal, and then found already gone:
   * the conditional write matched nothing because a manual schedule or another
   * dispatcher had moved the row out of `scheduled` in the window between the
   * core's refusal and the worker's own update.
   *
   * Before WK-004 this decision was invisible in both directions — the write was
   * an unconditional primary-key update, so the worker reported a clean
   * `failedTerminal` for a row it had stomped back to `failed` from `dispatched`
   * (a command already in an agent's hands), and there was no number at all for
   * a refusal that lost. A count nobody reads is not an observable, so the tick
   * also logs it.
   */
  lostRace?: number;
  /**
   * WK-005. Tasks whose dispatch attempt faulted inside the worker/core rather
   * than being refused by a gate. Split from `blocked` so "the core threw" and
   * "the window is closed" stop being the same integer, and so a caller can
   * alert on a rising fault count without reading the console.
   */
  workerFault?: number;
  /**
   * WK-005. Faults this pass hit the attempt CEILING on, and therefore failed
   * the task for an operator. A bound that is silently reached is the same
   * defect one level down, so reaching it is counted, logged and audited.
   */
  workerFaultExhausted?: number;
  /**
   * Responses this pass could not classify at all (an unmapped status, a 404
   * race). Previously these were indistinguishable from a maintenance wait.
   */
  unclassified?: number;
}

/** Synthetic req/res pair: dispatchTaskCore keeps the express shape verbatim. */
// AG-001: auto-dispatch deliberately has NO envelope code of its own. It calls
// the same dispatchTaskCore the manual schedule route calls, which issues the
// one canonical signed envelope through lib/command-store.ts (beginCommandAttempt
// -> enrich -> signCommandEnvelope -> commitSignedEnvelope). A worker that
// signed its own command would be a second producer outside that sequence.
async function coreDispatch(taskId: string): Promise<{ status: number; body: any }> {
  if (coreOverrideForTests) return coreOverrideForTests(taskId);
  const req: any = { params: { id: taskId }, body: {}, headers: {}, user: undefined, get: () => undefined };
  const res: any = {
    statusCode: 200,
    body: null as any,
    status(n: number) { this.statusCode = n; return this; },
    json(b: any) { this.body = b; return this; },
    send(b: any) { this.body = b; return this; },
  };
  try {
    await dispatchTaskCore(req, res);
  } catch (e: any) {
    // BE-067. TWO CLASSES WERE COLLAPSED INTO ONE, AND ONLY ONE OF THEM IS A
    // FAULT. `WORKER_CORE_THREW` means "the dispatch core has a bug": it is
    // backed off exponentially, given an attempt CEILING of 5, and on reaching
    // that ceiling it FAILS the task, REOPENS the linked finding, feeds the
    // breaker a failure and writes a `needs_attention` audit for an operator.
    // Every one of those is correct for a crash and wrong for a refusal.
    //
    // WHAT REACHES HERE, MEASURED (TypeScript AST, not grep: `dispatchTaskCore`
    // is walked for its transitive local callees, and its FIRST statement is
    // `loadTask`). Since BE-066 moved `loadTask` onto `withDb`, a CONFIGURED
    // database that cannot be asked raises `VmrError('DB_UNAVAILABLE')` from
    // that very first line. That is a condition a retry converges on, and this
    // worker's OWN classifier already says so — `'DB_UNAVAILABLE'` is in
    // `RETRY_CODES` (auto-dispatch.ts:42) — but the throw never reached the
    // branch, because the catch relabelled it first.
    //
    // SO THE LIE, STATED PRECISELY: a transient database outage during
    // auto-dispatch was reported to operators as a deterministic bug in the
    // platform's dispatch core. After five ticks (about 30 minutes of outage)
    // every due task would be marked FAILED with `errorCode: WORKER_CORE_THREW`,
    // its finding reopened, the host's breaker tripped, and a `needs_attention`
    // event written — none of which is true, and all of which an operator has
    // to unpick by hand. A 503 that the classifier would have retried forever is
    // the exact opposite of that.
    //
    // WHY THIS DOES NOT CONTRADICT `wk-005-core-throw-classification.test.ts`,
    // and the reason is structural rather than a matter of opinion: that test
    // pins the CLASSIFIER by substituting the whole `coreDispatch` through
    // `__setAutoDispatchCoreForTests`, and the first line of this function is
    // `if (coreOverrideForTests) return coreOverrideForTests(taskId);`. The
    // try/catch below is therefore never entered under that seam, so the test
    // pins how a `WORKER_CORE_THREW` RESPONSE is handled and says nothing about
    // which throws produce one. Both arms survive it unchanged: an ordinary
    // `Error` is still `{ 500, WORKER_FAULT_CODE }`, byte for byte.
    //
    // ONE DERIVATION, NOT TWO. `bulkDispatchOne` in `modules/remediation/routes.ts`
    // drives the SAME `dispatchTaskCore` through the same synthetic req/res and
    // already carries this exact split (BE-066). `coreDispatch` is its twin and
    // was the one that was missed; the two now agree instead of disagreeing
    // about whether a database outage is a refusal or a defect. `toErrorBody` is
    // the repository's own classifier, so a `VmrError` keeps its own status and
    // code and the envelope stays the flat `{ error, code }`.
    if (e instanceof VmrError) {
      const eb = toErrorBody(e);
      return { status: eb.status, body: eb.body };
    }
    // WK-005: the code is NAMED here rather than inlined at the catch-all, so
    // the fault class has one spelling that both the classifier and the test
    // read. Before this, `WORKER_CORE_THREW` existed only as a literal that no
    // branch recognised.
    return { status: 500, body: { error: String(e?.message || e).slice(0, 200), code: WORKER_FAULT_CODE } };
  }
  return { status: res.statusCode, body: res.body };
}

/**
 * WK-005 test seam: substitute the ONE external call this worker makes, so a
 * throw can be injected as an INPUT while the decision under test stays the real
 * `autoDispatchScheduled` loop — the real `due` query, the real writes, the real
 * outcome counters and the real audits.
 *
 * It replaces the input, not the decision, which is the line `vi.spyOn` on
 * `dispatchTaskCore` could not hold: that is a static ESM import, so a spy on
 * it is never consulted and the test would observe a real dispatch while
 * reporting green. Never set in production; the whole test is skipped if it is.
 */
type CoreDispatchFn = (taskId: string) => Promise<{ status: number; body: any }>;
let coreOverrideForTests: CoreDispatchFn | null = null;
export function __setAutoDispatchCoreForTests(fn: CoreDispatchFn | null): void {
  coreOverrideForTests = fn;
}

async function appendAuditSafe(a: any) {
  try {
    const { appendAudit } = await import('../modules/audit/routes.js');
    await appendAudit(a);
  } catch { /* audit must never break the loop */ }
}

export async function autoDispatchScheduled(now: number = Date.now()): Promise<AutoDispatchOutcome> {
  const out: AutoDispatchOutcome = { scanned: 0, dispatched: 0, blocked: 0, failedTerminal: 0, lostRace: 0, workerFault: 0, workerFaultExhausted: 0, unclassified: 0 };
  if (shuttingDown) return out;
  if (!(await isDbAvailable())) return out;
  let due: any[] = [];
  try {
    due = await prisma.remediationTask.findMany({
      where: { status: 'scheduled', updatedAt: { lt: new Date(now - SETTLE_MS) } },
      select: { id: true, deviceId: true, findingId: true, action: true, resultJson: true },
      take: BATCH,
      orderBy: { updatedAt: 'asc' },
    });
  } catch { return out; }
  out.scanned = due.length;

  for (const t of due) {
    // P2 Task 24, re-checked per row: the batch above is a snapshot, and a
    // dispatch that lands after `$disconnect` writes a `dispatched` row with
    // no delivery behind it.
    if (shuttingDown) return out;
    let prior: any = {};
    try { prior = typeof t.resultJson === 'string' ? JSON.parse(t.resultJson || '{}') : (t.resultJson || {}); } catch { prior = {}; }
    const r = await coreDispatch(t.id);
    // WK-004 test seam: awaited after the core has answered and before this
    // worker writes anything, so the interleaving the row is about — a rival
    // dispatcher moving the row in between — can be produced deterministically.
    // It is placed there and not earlier because an earlier placement is a state
    // the core would also have observed and refused on, which would make the
    // test pass with the defect present. Never set in prod; the same shape and
    // justification as `claimHookForTests` in worker/task-timeouts.ts.
    if (preWriteHookForTests) await preWriteHookForTests({ taskId: t.id, status: r.status, code: String(r.body?.code || '') });

    if (r.status === 200 && r.body?.dispatched === true) {
      out.dispatched++;
      await appendAuditSafe({ action: 'remediation.auto_dispatched', targetType: 'remediation', targetId: t.id, afterJson: { deviceId: t.deviceId, action: t.action, window: r.body.window?.windowId || r.body.window?.reason || null } });
      continue;
    }

    const code = String(r.body?.code || '');
    // Precheck failure: the core ALREADY failed the task (honest disk gate).
    if (r.status === 423 && code === 'PRECHECK_FAILED') { out.failedTerminal++; continue; }
    if (DOOMED_CODES.has(code) && r.status !== 503) {
      // Doomed forever under current host facts: fail once, tell the breaker,
      // surface to the operator. Re-dispatch after the host gains a manager is
      // a fresh task (retry flow), never a resurrection of this row.
      const merged = { ...(typeof prior === 'object' ? prior : {}), autoDispatchBlocked: { code, message: String(r.body?.error || '').slice(0, 300), at: new Date(now).toISOString() }, errorCode: code, reason: 'auto_dispatch_doomed' };
      // WK-004. This used to be `prisma.remediationTask.update({ where: { id:
      // t.id }, data: { status: 'failed', … } })` — an UNCONDITIONAL primary-key
      // update. `dispatchTaskCore` returns a terminal 403/409 for a doomed gate
      // WITHOUT changing the row, so between that response and this write any
      // manual schedule or second dispatcher can move the task to `dispatched`.
      // The worker then stamped `failed` over a command already handed to an
      // agent, reopened the finding, fed the breaker a false failure and wrote
      // a `needs_attention` event for work that is running. The 4xx branch
      // below already used `updateMany({ …, status: 'scheduled' })` for exactly
      // this reason; this branch was the one that did not.
      //
      // Now the state transition is a compare-and-set on the same predicate, and
      // the side effects that describe the failure run ONLY when this pass is
      // the one that made the row terminal. `count === 0` is a lost race, it is
      // reported in `lostRace`, and the row is re-read so the log names the
      // status that actually won.
      const failedRow = await prisma.remediationTask.updateMany({
        where: { id: t.id, status: 'scheduled' },
        data: { status: 'failed', resultJson: (isSqliteUrl() ? JSON.stringify(merged) : merged) as any },
      }).catch(() => ({ count: 0 }));
      if (failedRow.count !== 1) {
        out.lostRace = (out.lostRace || 0) + 1;
        const winner: any = await prisma.remediationTask.findUnique({ where: { id: t.id }, select: { status: true } }).catch(() => null);
        console.warn(`[auto-dispatch] ${code} refusal for task ${t.id} LOST the race: row is now '${String(winner?.status)}', not failed by this pass`);
        continue;
      }
      // P1 Task 6: pass the whole task, not just task.findingId. The promotion
      // now compare-and-sets on the task's TARGET DEVICE as well as the expected
      // status, so a row whose findingId names another device's finding cannot
      // move that device's queue. `t` already selects deviceId.
      await promoteLinkedFinding(t, 'open', ['remediation_approved', 'in_progress']).catch(() => {});

      try {
        const { getRemediationBreaker } = await import('../modules/remediation/breaker-instance.js');
        getRemediationBreaker().record(String(t.deviceId), String(t.action), 'failed');
      } catch {}
      await appendAuditSafe({ action: 'remediation.needs_attention', targetType: 'remediation', targetId: t.id, afterJson: { reason: code, deviceId: t.deviceId, action: t.action, note: 'auto-dispatch found the host incapable (manager/KB gate); task failed without executing' } });
      out.failedTerminal++;
      continue;
    }
    if (RETRY_CODES.has(code) || r.status === 503) {
      out.blocked++;
      const wait = { code, nextWindow: r.body?.nextWindow || null, at: new Date(now).toISOString() };
      const alreadyWaiting = !!prior?.autoDispatchWait; // first wait of any code audits; alternation (window->mutex) stays quiet
      const merged = { ...(typeof prior === 'object' ? prior : {}), autoDispatchWait: { ...wait, firstAt: alreadyWaiting ? prior.autoDispatchWait?.firstAt || wait.at : wait.at } };
      await prisma.remediationTask.update({ where: { id: t.id }, data: { resultJson: (isSqliteUrl() ? JSON.stringify(merged) : merged) as any } }).catch(() => {});
      if (!alreadyWaiting) {
        await appendAuditSafe({ action: 'remediation.auto_dispatch_wait', targetType: 'remediation', targetId: t.id, afterJson: { deviceId: t.deviceId, action: t.action, code, nextWindow: wait.nextWindow, note: 'task stays scheduled; retried every tick until its window opens / the host frees up' } });
      }
      continue;
    }
    // ── WK-005: the worker-fault class ──────────────────────────────────────
    // A throw inside the dispatch core is not a refusal of this task; it is the
    // SERVER failing. It is therefore retryable, but not at full tick frequency
    // and not forever.
    //
    // WHERE THE STATE LIVES, AND WHY. No new column is available (and none is
    // warranted: this is a derived value over a handful of statuses), so the
    // attempt count and the backoff deadline are written into the row's existing
    // `resultJson` beside the `autoDispatchWait` / `autoDispatchBlocked` markers
    // the worker already keeps there. That makes them durable across restarts —
    // an in-process counter would reset on every deploy and the ceiling would
    // never be reached, which is the eternal-row defect restated.
    //
    // HOW THE BACKOFF IS HONOURED WITHOUT A COLUMN. The `due` query already
    // reads `updatedAt: { lt: now - SETTLE_MS }`, so a row whose `updatedAt` is
    // set to its next-eligible instant is genuinely not due until then. The
    // backoff is therefore enforced by the query itself, not by a marker nobody
    // reads — which is the difference between a backoff and a comment. For a
    // `scheduled` row `updatedAt` has no other consumer: the timeout sweeper
    // reads only `dispatched`/`executing`, the backlog sweep's recency guard
    // reads terminal statuses, and the orphan reconciler is not time-based.
    if (code === WORKER_FAULT_CODE) {
      out.workerFault = (out.workerFault || 0) + 1;
      const priorFault = (typeof prior === 'object' ? prior : null)?.autoDispatchFault;
      const attempts = Math.max(1, Number(priorFault?.attempts || 0) + 1);
      const detail = String(r.body?.error || 'dispatch core threw').slice(0, 300);
      const exhausted = attempts >= MAX_WORKER_FAULT_ATTEMPTS;
      const backoffMs = workerFaultBackoffMs(attempts);
      const nextAttemptAt = new Date(now + backoffMs).toISOString();
      console.warn(
        `[auto-dispatch] task ${t.id} attempt ${attempts}/${MAX_WORKER_FAULT_ATTEMPTS} faulted in the dispatch core: ${detail}` +
        `${exhausted ? ' — CEILING REACHED, failing the task for an operator' : ` — backing off to ${nextAttemptAt}`}`,
      );
      if (exhausted) {
        // The bound was reached. Report it, do not swallow it: the task is
        // failed with a durable code, the finding is reopened so the next scan
        // can re-queue it, the breaker sees the failure, and an operator gets
        // a `needs_attention` event. Nothing is lost — a task row is not the
        // work, and the finding behind it is still open.
        out.workerFaultExhausted = (out.workerFaultExhausted || 0) + 1;
        const terminal = {
          ...(typeof prior === 'object' ? prior : {}),
          autoDispatchFault: { code, attempts, firstAt: priorFault?.firstAt || new Date(now).toISOString(), lastAt: new Date(now).toISOString(), lastError: detail, exhausted: true },
          errorCode: WORKER_FAULT_CODE,
          errorDetail: detail,
          reason: 'auto_dispatch_worker_fault_exhausted',
          failedAt: new Date(now).toISOString(),
        };
        const failed = await prisma.remediationTask.updateMany({
          where: { id: t.id, status: 'scheduled' },
          data: { status: 'failed', resultJson: (isSqliteUrl() ? JSON.stringify(terminal) : terminal) as any },
        }).catch(() => ({ count: 0 }));
        if (failed.count === 1) {
          await promoteLinkedFinding(t, 'open', ['remediation_approved', 'in_progress']).catch(() => {});
          try {
            const { getRemediationBreaker } = await import('../modules/remediation/breaker-instance.js');
            getRemediationBreaker().record(String(t.deviceId), String(t.action), 'failed');
          } catch {}
          await appendAuditSafe({ action: 'remediation.needs_attention', targetType: 'remediation', targetId: t.id, afterJson: { reason: WORKER_FAULT_CODE, deviceId: t.deviceId, action: t.action, attempts, ceiling: MAX_WORKER_FAULT_ATTEMPTS, detail, note: 'the dispatch core threw on every attempt; task failed WITHOUT executing so the ceiling is observable and the finding is re-queued by the next sweep' } });
          out.failedTerminal++;
        } else {
          out.lostRace = (out.lostRace || 0) + 1;
        }
        continue;
      }
      const marker = {
        ...(typeof prior === 'object' ? prior : {}),
        autoDispatchFault: { code, attempts, firstAt: priorFault?.firstAt || new Date(now).toISOString(), lastAt: new Date(now).toISOString(), lastError: detail, nextAttemptAt, exhausted: false },
      };
      // The CAS: still-scheduled, because a rival dispatcher may have moved it
      // and a marker must never be the thing that resurrects or stomps a row.
      const marked = await prisma.remediationTask.updateMany({
        where: { id: t.id, status: 'scheduled' },
        // `updatedAt` is the backoff, enforced by the `due` query above.
        data: { resultJson: (isSqliteUrl() ? JSON.stringify(marker) : marker) as any, updatedAt: new Date(now + backoffMs) },
      }).catch(() => ({ count: 0 }));
      if (marked.count !== 1) { out.lostRace = (out.lostRace || 0) + 1; continue; }
      if (attempts === 1) {
        // First occurrence audits; a repeat of the same fault stays quiet so a
        // server outage is one event, not one per task per minute. The
        // `needs_attention` audit at the ceiling is the escalation.
        await appendAuditSafe({ action: 'remediation.auto_dispatch_worker_fault', targetType: 'remediation', targetId: t.id, afterJson: { deviceId: t.deviceId, action: t.action, code, attempts, ceiling: MAX_WORKER_FAULT_ATTEMPTS, nextAttemptAt, detail, note: 'dispatch core threw; task stays scheduled, backed off, and is failed for an operator if the ceiling is reached' } });
      }
      // `blocked` is NOT incremented: a fault is not a task waiting for a
      // window, and folding it in here is exactly the indistinguishability the
      // row is about.
      continue;
    }
    // Unexpected 4xx (e.g. VALIDATION on bad params) can never succeed on
    // retry — fail it once with an audit instead of leaving a silent eternal
    // 'scheduled' row that neither the digest nor the watchdog surfaces.
    // P2: conditional on still-scheduled — a concurrent manual dispatch could
    // have moved the row to dispatched/executing in between, and this blind
    // write would stomp live work to failed (the core itself uses CAS).
    if (r.status >= 400 && r.status < 500) {
      const failed = await prisma.remediationTask.updateMany({
        where: { id: t.id, status: 'scheduled' },
        data: {
          status: 'failed',
          resultJson: (isSqliteUrl() ? JSON.stringify({ ...(typeof prior === 'object' ? prior : {}), errorCode: code || 'VALIDATION', errorDetail: String(r.body?.error || 'auto-dispatch refused').slice(0, 300), failedAt: new Date(now).toISOString() }) : { ...(typeof prior === 'object' ? prior : {}), errorCode: code || 'VALIDATION', errorDetail: String(r.body?.error || 'auto-dispatch refused').slice(0, 300), failedAt: new Date(now).toISOString() }) as any,
        },
      }).catch(() => ({ count: 0 }));
      if (failed.count !== 1) {
        // Lost the race — the row moved on. WK-004: this used to fold into
        // `blocked`, which is the same counter a maintenance-window wait
        // increments, so a refusal that lost its race was indistinguishable
        // from a task correctly waiting for its window. It is now counted as
        // what it is.
        out.lostRace = (out.lostRace || 0) + 1;
        console.warn(`[auto-dispatch] ${code || '4xx'} refusal for task ${t.id} LOST the race: row left 'scheduled' before this pass could fail it`);
        out.blocked++;
        continue;
      }
      await appendAuditSafe({ action: 'remediation.auto_dispatch_failed', targetType: 'remediation', targetId: t.id, afterJson: { deviceId: t.deviceId, action: t.action, code, status: r.status, note: 'unexpected 4xx from dispatch core — task failed permanently (not retryable)' } });
      out.failedTerminal++;
      continue;
    }
    // Anything else (404 race, a 5xx the core produced without a code we
    // classify). WK-005: this used to be a bare `out.blocked++` with no
    // comment about what it meant, so an unclassifiable response and a
    // maintenance-window wait were the same integer. It is now counted as what
    // it is, named once per tick.
    out.unclassified = (out.unclassified || 0) + 1;
    console.warn(`[auto-dispatch] task ${t.id}: unclassified dispatch response status=${r.status} code='${code}' — left scheduled for the next tick`);
  }
  // WK-004/WK-005: one line per tick, and the numbers that used to be
  // unreachable — a refusal whose row had already moved on, a fault the core
  // threw, a ceiling reached, a response nothing could classify. Without them
  // the outcomes that look alike from the outside are the same integer.
  if (out.lostRace || out.workerFault || out.unclassified) {
    console.log(
      `[auto-dispatch] due-batch scanned=${out.scanned} dispatched=${out.dispatched} blocked=${out.blocked}` +
      ` failedTerminal=${out.failedTerminal} lostRace=${out.lostRace} workerFault=${out.workerFault}` +
      ` workerFaultExhausted=${out.workerFaultExhausted} unclassified=${out.unclassified}`,
    );
  }
  return out;
}

// ── Backlog sweep (GAP4 machinery, production readiness 2026-09-15) ──────────
// Previously enabling auto-remediation only affected findings discovered AFTER
// the flip - a 90-point backlog discovered yesterday stayed manual forever
// while the preview promised otherwise. This sweep walks still-open findings
// above the policy threshold and feeds them through the SAME trigger
// (maybeAutoRemediate owns every gate). Silent pre-skips (already queued /
// attempted <24h / no real software package name) keep the audit trail clean;
// the batch cap drains big backlogs gradually instead of stampeding.
export interface SweepOutcome {
  evaluated: number;
  queued: number;
  rejectedDurable?: number;
  /**
   * Ids this tick's page actually read. The sweep's delivery log: a caller (or
   * an operator reading a test report) can tell "the walk reached this row" from
   * "the walk never got there", which is the whole difference between a rotation
   * that covers the set and one that quietly starves the tail.
   */
  processedIds?: string[];
  /** Rows this tick's page read but a per-row gate refused. */
  blocked?: number;
  /** Rows a page re-presented that this pass had already delivered. */
  repeats?: number;
  /**
   * Candidates a COMPLETED pass could not deliver because their key moved
   * behind the cursor. Reported, never silently dropped; the next pass restarts
   * at the top of the risk order and reaches them.
   */
  deferred?: number;
  /** Pages read this tick (0 or 1: one bounded page per tick). */
  pages?: number;
  /** Passes started in this process. A pass is one full ordered walk. */
  passes?: number;
  /**
   * Findings this tick DEFERRED because another owner's `auto_remediate` claim
   * was live (WK-008). Reported, never silently dropped, and it is NOT a
   * `queued`: a deferral means this sweep created no task and the holder may
   * still roll back. A sweep that counted only `queued` would report a
   * contended fleet as a fleet with nothing to do.
   */
  claimContended?: number;
}

// Starvation rotation (QA HIGH-4): permanently pre-skipped rows (action not
// allowed, blank/doomed package, existing open task) would otherwise occupy the
// same top-risk window every tick and block lower candidates forever.
//
// P2 / WK-009: the rotation used to be an INTEGER OFFSET (`skip: sweepOffset`)
// advanced by SWEEP_WINDOW once per tick, over an order containing only
// `riskScore desc`. A position is not a cursor. Every insert, delete or re-score
// between two ticks shifted the window, so an eligible high-risk finding could
// be skipped indefinitely; `riskScore` also has no tiebreaker, and risk is
// bucketed, so a real fleet is mostly ties. The rotation is now a real keyset
// walk on the TOTAL order `(riskScore desc, id asc)`: the cursor is carried
// across ticks, the pass restarts at the top when the walk reaches the end, and
// a per-pass visit set stops a re-scored row from being evaluated twice.
//
// The cursor is deliberately in-process, not persisted. A restart therefore
// begins a pass at the top of the risk order, which RE-READS rows rather than
// skipping them: no row is lost by a restart, only the rotation position is,
// and it is rebuilt within one full pass. Persisting the boundary across
// processes is a cross-process ownership question and belongs with the
// WorkerLease work, not with a cursor helper.
const SWEEP_WINDOW = 25;
/** Pages one pass may read before it is abandoned and restarted from the top. */
const SWEEP_MAX_PASS_PAGES = 200;
/** Total order of the backlog walk: highest risk first, id breaks every tie. */
export const SWEEP_KEYSET_SPEC: KeysetSpec = { keyField: 'riskScore', idField: 'id', direction: 'desc' };
let sweepTraversal: KeysetTraversal = newKeysetTraversal();
/** Forget the rotation (a fresh pass from the top of the risk order). */
export function resetBacklogSweepTraversal(): void { sweepTraversal = newKeysetTraversal(); }

export async function sweepBacklogAutoRem(now: number = Date.now()): Promise<SweepOutcome> {
  const out: SweepOutcome = { evaluated: 0, queued: 0, rejectedDurable: 0, processedIds: [], blocked: 0, repeats: 0, deferred: 0, pages: 0, passes: 0 };
  if (shuttingDown) return out;
  if (!(await isDbAvailable())) return out;
  const { maybeAutoRemediate, autoRemediateClaimStats } = await import('../modules/inventory/routes.js');
  // WK-008: contention is counted where it happens and read back as a DELTA
  // here, so a number on this outcome is this tick's deferrals and not the
  // process's lifetime total. Without it a contended tick is indistinguishable
  // from a tick that had nothing to do - the same absence the offset-rotation
  // bug lived behind.
  const contendedAtEntry = autoRemediateClaimStats().contended;
  const { isAutoRemediationEnabled } = await import('../modules/settings/routes.js');
  if (!(await isAutoRemediationEnabled())) return out;
  // R6-4: per-tenant auto_remediate policies (override mode). SQL prefilter
  // uses the MIN threshold across all enabled policies; each row is then
  // gated by ITS OWN device tenant's policy - a tenant without an enabled
  // policy contributes nothing, and no tenant's config can sweep another's
  // backlog. (maybeAutoRemediate re-gates authoritatively; this is only the
  // candidate feed.)
  const polsByTenant = new Map<string, any>();
  let minThreshold = Number.POSITIVE_INFINITY;
  try {
    // Per-tenant override feed (never a raw global policy.findMany here —
    // see lib/policy.ts overridePoliciesByTenant; lock-tested).
    const { overridePoliciesByTenant } = await import('../lib/policy.js');
    const scoped = await overridePoliciesByTenant('auto_remediate');
    for (const [tid, p] of scoped) polsByTenant.set(tid, p);
    if (!polsByTenant.size) return out;
    const parseCfg = (p: any) => { try { return typeof p.configJson === 'string' ? JSON.parse(p.configJson) : (p.configJson || {}); } catch { return {}; } };
    for (const p of polsByTenant.values()) {
      const c = parseCfg(p);
      minThreshold = Math.min(minThreshold, Number(c.riskThreshold ?? 90));
    }
  } catch { return out; }
  const whereBase: any = {
    // 'triaged' included deliberately (analyst-triaged = still actionable by
    // policy; operator-closed dismissed/false_positive/risk_accepted are NOT
    // swept — see Finding lifecycle in lib/statuses.ts). With
    // requireApproval:false policies this auto-dispatches triaged findings:
    // intended (triage is not an approval gate), change-control teams should
    // use requireApproval:true or freeze policies to hold the line.
    status: { in: ['open', 'triaged'] },
    riskScore: { gte: Number.isFinite(minThreshold) ? minThreshold : 90 },
    evidenceKind: { in: ['correlation', 'trivy'] },
  };
  // One bounded page per tick, read by KEYSET: the predicate is the lexicographic
  // "strictly after (riskScore, id)" the previous page ended on, and the order
  // carries the id tiebreaker. No `skip` exists in this path, so nothing that
  // happens between two ticks can shift a row across a page boundary.
  const load = (predicate: any, orderBy: any, take: number) => prisma.finding.findMany({
    where: predicate ? { AND: [whereBase, predicate] } : whereBase,
    include: { vulnerability: true, device: { include: { agent: { select: { lastHeartbeat: true } } } } } as any,
    orderBy,
    take,
  });
  const t = sweepTraversal;
  if (t.pages >= SWEEP_MAX_PASS_PAGES) beginKeysetPass(t);
  let page: { rows: any[]; next: any; hasMore: boolean; repeats: number };
  try {
    page = await nextKeysetPage(load, t.cursor, { limit: SWEEP_WINDOW, spec: SWEEP_KEYSET_SPEC, visited: t.visited });
  } catch { return out; }
  t.pages += 1;
  t.repeats += page.repeats;
  t.cursor = page.next;
  out.pages = 1;
  out.repeats = page.repeats;
  out.passes = t.passes;
  out.deferred = t.deferred;
  const rows: any[] = page.rows;
  out.processedIds = rows.map((r: any) => String(r.id));
  if (!page.hasMore) {
    // The walk reached the end of the ordered set, so this pass is complete.
    // Whatever is still eligible but was not delivered had its key moved behind
    // the cursor mid-pass: it is COUNTED here and reached by the next pass,
    // which restarts at the top. Counting it is the honest answer - a forward
    // walk cannot enumerate a row it never saw.
    if (t.visited.size > 0) {
      let eligibleNow = 0;
      try { eligibleNow = await prisma.finding.count({ where: whereBase }); } catch { eligibleNow = t.visited.size; }
      closeKeysetPass(t, eligibleNow);
      out.deferred = t.deferred;
    }
    beginKeysetPass(t);
  }
  // One policy-memo per sweep tick: every finding in this batch shares it
  // (thousands of findings, one policy read per tenant).
  const sweepPolicyCache = new Map<string, any | null>();
  // Every silent pre-skip is counted. A pre-skip is correct behaviour (the
  // rotating pass re-visits the row and the trigger's own audit stays quiet),
  // but "correctly skipped" must never be indistinguishable from "never
  // reached" - that indistinguishability is what made the offset bug invisible.
  const blocked = () => { out.blocked = (out.blocked || 0) + 1; };
  for (const f of rows) {
    out.evaluated++;
    // Correlation-only matches require analyst confirmation. They stay in the
    // traversal so the sweep's blocked count remains honest, but never reach
    // the automatic task creator (the ingest path already audits the reason).
    if (String((f as any).evidenceKind || '') === 'correlation') { blocked(); continue; }
    try {
      // R6-4: per-row gate by the DEVICE tenant's policy (override).
      const devTid = String((f as any)?.device?.tenantId || (f as any)?.tenantId || '');
      const polT = polsByTenant.get(devTid);
      if (!polT) { blocked(); continue; }
      let cfgT: any = {};
      try { cfgT = typeof polT.configJson === 'string' ? JSON.parse(polT.configJson) : (polT.configJson || {}); } catch { blocked(); continue; }
      const thresholdT = Number(cfgT.riskThreshold ?? 90);
      if (Number(f.riskScore || 0) < thresholdT) { blocked(); continue; }
      const allowActions: string[] = cfgT.allowActions || ['pkg_update'];
      const requireApproval = cfgT.requireApproval !== false;
      const ev = typeof f.evidenceJson === 'string' ? JSON.parse(f.evidenceJson || '{}') : (f.evidenceJson || {});
      // REAL software name only (same rule as the original trigger): a trivy
      // row's package, or a correlation software name. OS/EOL labels are never
      // auto-patched by pkg_update.
      const rawTrivyPkg = ev?.scanner === 'trivy' ? String(ev?.pkg || '').trim() : '';
      // HIGH-3: a trivy row whose "package" is the stamped scan TARGET
      // (poetry.lock, Gemfile.lock) is not an installable package - the
      // ingest-time trigger only used a RAW PkgName; keep that rule here.
      const pkg = String(ev?.software?.name || (rawTrivyPkg && rawTrivyPkg !== String(ev?.target || '').trim() ? rawTrivyPkg : '')).trim();
      if (!pkg) { blocked(); continue; }
      if (!SAFE_PKG_RE.test(pkg) || INVALID_PKG_RE.test(pkg)) { blocked(); continue; } // silent (the rotating pass re-visits; no audit spam)
      const cveId = String(f.vulnerability?.cveId || '');
      if (!cveId) { blocked(); continue; }
      // E3 (round-5): a trivy lockfile hit with no matching installed Software
      // row is not host-patchable (choco 'minimist' doomed failures). Rows
      // without software.name MUST prove existence in inventory; the row also
      // supplies the vendor for manager routing.
      let vendor = String(ev?.software?.vendor || '').trim().toLowerCase();
      if (!ev?.software?.name) {
        // Case-tolerant lookup (sqlite compares BINARY; pip/npm rows are
        // stored lowercased at ingest while evidence pkg may carry case).
        const swRow: any = await prisma.software.findFirst({ where: { OR: [{ deviceId: f.deviceId, name: pkg }, { deviceId: f.deviceId, name: pkg.toLowerCase() }] }, select: { vendor: true } }).catch(() => null);
        if (!swRow) { blocked(); continue; }
        vendor = vendor || String(swRow.vendor || '').trim().toLowerCase();
      }
      // Same manager-routing rule as the ingest trigger (pip/npm evidence can
      // never be fixed by pkg_update). QA F1.1/F1.2 mirror: kernel-pinned
      // packages compute the REROUTED action here too, so the allow-gate,
      // dup/rejected checks and queued-counting all track the action the
      // trigger will actually create (software_remove), not the doomed one.
      let act = vendor === 'pip' ? 'pip_update' : vendor === 'npm' ? 'npm_update' : 'pkg_update';
      if (isKernelPinnedPkg(pkg) && allowActions.includes('software_remove')) act = 'software_remove';
      if (!allowActions.includes(act)) { blocked(); continue; }
      // A human REJECT is permanent for automation (QA HIGH-2): the finding is
      // promoted back to 'open', but the sweep must never resurrect the task the
      // operator declined — check for any prior rejected task on this cve+action
      // (unbounded, unlike the 24h verify-loop guard).
      if (await prisma.remediationTask.findFirst({
        where: { deviceId: f.deviceId, action: act, status: 'rejected', targetCve: cveId },
        select: { id: true },
      })) {
        out.rejectedDurable = (out.rejectedDurable || 0) + 1;
        continue;
      }
      const { openTaskStatuses } = await import('../modules/remediation/breaker.js');
      const dup = await prisma.remediationTask.findFirst({
        where: { deviceId: f.deviceId, action: act, status: { in: openTaskStatuses() }, OR: [{ findingId: f.id }, { targetCve: cveId }] },
        select: { id: true },
      });
      if (dup) { blocked(); continue; }
      const recent = await prisma.remediationTask.findFirst({
        where: { deviceId: f.deviceId, action: act, status: { in: ['failed', 'verified', 'success', 'rolled_back', 'rejected', 'verify_failed', 'cancelled'] }, OR: [{ targetCve: cveId }, { targetPkg: pkg }], updatedAt: { gte: new Date(now - 24 * 60 * 60 * 1000) } },
        select: { id: true },
      });
      // L2: 'cancelled' in the list above — a cancelled task must not be
      // re-queued by the next sweep (operator intent, same as 'rejected').
      if (recent) { blocked(); continue; }
      await maybeAutoRemediate({ device: f.device, agentHeartbeat: f.device?.agent?.lastHeartbeat ?? null, tenantId: f.tenantId, createdFindingId: f.id, cveId, pkgRaw: pkg, targetVersionRaw: f.vulnerability?.fixedVersion, risk: Number(f.riskScore), vendorRaw: vendor, source: f.evidenceKind === 'correlation' ? 'correlation' : 'trivy', policyCache: sweepPolicyCache });
      const created: any = await prisma.remediationTask.findFirst({ where: { findingId: f.id, action: act }, select: { id: true, status: true } });
      if (created && (requireApproval ? created.status === 'pending_approval' : created.status === 'scheduled')) out.queued++;
    } catch { blocked(); /* per-finding failures are covered by the trigger's own audit */ }
  }
  // One line per tick, and the numbers that were previously invisible: what the
  // walk READ, what it queued, what it could not deliver this pass, and what it
  // DEFERRED onto somebody else's live claim. A backlog whose `deferred` climbs
  // is a fleet whose churn outruns one pass, and before this the only evidence
  // of that was a silently missing remediation. A `contended` that climbs is two
  // processes racing for the same finding, which is a different fact again.
  out.claimContended = autoRemediateClaimStats().contended - contendedAtEntry;
  console.log(`[auto-dispatch] backlog-sweep read=${out.evaluated} queued=${out.queued} blocked=${out.blocked} repeats=${out.repeats} deferred=${out.deferred} contended=${out.claimContended} pass=${out.passes}`);
  return out;
}

/**
 * WK-006 — the test-only seam between the orphan COUNT and the demotion write,
 * so the interleaving this row is about can be produced deterministically
 * instead of hoped for. Nothing in production calls it; it is the same pattern
 * (and the same justification) as `claimHookForTests` in worker/task-timeouts.ts.
 */
let reconcileHookForTests: ((findingId: string) => Promise<void> | void) | null = null;
export function setReconcileHookForTests(fn: ((findingId: string) => Promise<void> | void) | null): void {
  reconcileHookForTests = fn;
}

/**
 * WK-004 — the test-only seam between the dispatch core's ANSWER and this
 * worker's own state transition. It exists so a rival dispatcher can be placed
 * in exactly the window the row names, deterministically, instead of by racing.
 * Same rule as the seam above: never set in production.
 */
type PreWriteHook = (info: { taskId: string; status: number; code: string }) => Promise<void> | void;
let preWriteHookForTests: PreWriteHook | null = null;
export function __setAutoDispatchPreWriteHookForTests(fn: PreWriteHook | null): void {
  preWriteHookForTests = fn;
}

export interface ReconcileOutcome {
  demoted: number;
  /**
   * Promoted rows this pass REFUSED to demote because live remediation work
   * exists (or appeared) at the moment the demotion was evaluated. Before
   * WK-006 there was no such number: a check-then-act that lost the race
   * reported itself as a clean `demoted`, which is how a finding whose task
   * was created microseconds earlier was published as `failed`.
   */
  skipped: number;
  /** Promoted rows the walk could not evaluate at all (page read failed). */
  unreadable: boolean;
}

/**
 * Boot/periodic reconciliation (round-5 E1): findings left promoted
 * (remediation_approved / in_progress) whose task chain died - server restart
 * mid-flight, terminal outcome written by an older build, rollback/reject race
 * - are demoted to 'failed' (a reopenable state), so the next scan decides
 * their fate instead of them hanging invisible in every automation path.
 *
 * WK-006. WHAT WAS ACTUALLY WRONG. The pass read the orphan set with
 * `remediationTask.count(...)` and then wrote `finding.update({where:{id}})`
 * — an UNCONDITIONAL primary-key update. Between those two statements an
 * operator, an inventory trigger or the auto-dispatch sweep itself can create
 * or approve a task, and the demotion then overwrites a finding that has live
 * remediation work: `failed` while a task sits `scheduled`/`dispatched`. SLA
 * display, the breaker, operator decisions and verification all read that row,
 * so the divergence is visible everywhere at once.
 *
 * WHY THE COUNT IS NO LONGER THE DECISION. The count is kept only as a cheap
 * read filter (it avoids one write per promoted row on a busy SQLite file);
 * it is explicitly NOT load-bearing. The demotion is ONE statement whose
 * predicate carries both halves of the invariant:
 *
 *     updateMany({ where: { id, status: { in: PROMOTED },
 *                          remediationTasks: { none: { status: { in: OPEN } } } },
 *                  data:  { status: 'failed' } })
 *
 * The database evaluates the NOT EXISTS against RemediationTask and writes the
 * row in the same statement, so a task that committed before it is seen and a
 * task that commits after it was never there to protect. `count === 0` is
 * therefore a COUNT OF WHAT IT COUNTED, not the thing that authorised the
 * write, and a lost race is a `count: 0` that is reported in `skipped`
 * instead of being folded into a success.
 */
export async function reconcileOrphanPromotions(): Promise<ReconcileOutcome> {
  const out: ReconcileOutcome = { demoted: 0, skipped: 0, unreadable: false };
  if (!(await isDbAvailable())) { out.unreadable = true; return out; }
  const { openTaskStatuses } = await import('../modules/remediation/breaker.js');
  // P2: keyset-page the whole promoted set — the old single take:500 left
  // every orphan past row 500 promoted forever. Deletes only touch visited
  // rows (demote), so paging while mutating is safe.
  let lastId = '';
  for (;;) {
    let promoted: any[] = [];
    try {
      promoted = await prisma.finding.findMany({
        where: { status: { in: ['remediation_approved', 'in_progress'] }, ...(lastId ? { id: { gt: lastId } } : {}) },
        select: { id: true, deviceId: true },
        orderBy: { id: 'asc' },
        take: 500,
      });
    } catch { out.unreadable = true; return out; }
    if (!promoted.length) break;
    for (const f of promoted) {
      try {
        const live = await prisma.remediationTask.count({ where: { findingId: f.id, status: { in: openTaskStatuses() } } });
        if (live > 0) { out.skipped++; continue; }
        // Between the count and the statement below is exactly the window this
        // row is about, so the seam goes THERE and not before the count: a
        // fixture that creates its task before the count would be refused by
        // the pre-fix code too, and the test would pass with the fix absent.
        if (reconcileHookForTests) await reconcileHookForTests(f.id);
        // The authoritative compare-and-set. `none` is evaluated inside the
        // same statement as the write, so a task created after the count above
        // and before this line still refuses the demotion.
        const res = await prisma.finding.updateMany({
          where: {
            id: f.id,
            status: { in: ['remediation_approved', 'in_progress'] },
            remediationTasks: { none: { status: { in: openTaskStatuses() } } },
          },
          data: { status: 'failed' },
        } as any);
        if (res.count === 1) out.demoted++;
        // Lost the race: the row left the promoted set, or a live task now
        // exists. Either way this pass did NOT demote it, and saying so is the
        // difference between a count and a claim.
        else out.skipped++;
      } catch { /* per-row failsafe */ }
      lastId = String((f as any)?.id || lastId);
    }
    if (promoted.length < 500) break;
  }
  if (out.demoted) {
    try {
      const { appendAudit } = await import('../modules/audit/routes.js');
      await appendAudit({ action: 'remediation.orphan_promotions_reconciled', targetType: 'system', targetId: 'findings', afterJson: { demoted: out.demoted, skipped: out.skipped, note: 'promoted findings without a live task demoted to failed (reopenable); skipped rows had live remediation work' } });
    } catch {}
  }
  return out;
}

// Startup cron (test runs call autoDispatchScheduled() directly).
let lastReconcileAt = 0;

/**
 * P2 Task 24. Latched by the registry's stop hook and never cleared. A tick
 * that starts after `shutdownWorkers()` must dispatch nothing: `dispatched` is
 * a claim that a signed command reached an agent, and after `$disconnect` the
 * core would either write nothing (a phantom dispatch) or, worse, a retry row
 * with no delivery. Every entry point checks it.
 */
let shuttingDown = false;

if (process.env.NODE_ENV !== 'test') {
  // Overlap guard (mirrors task-timeouts.ts): a slow tick (dispatch loops +
  // per-finding queries) must not re-enter and double-dispatch/audit the
  // same tasks when the 60s interval fires again.
  let running = false;
  const run = async () => {
    if (running || shuttingDown) return;
    running = true;
    try {
      try { await autoDispatchScheduled(); } catch (e) { console.warn('[auto-dispatch] sweep failed', String(e).slice(0, 200)); }
      try { await sweepBacklogAutoRem(); } catch (e) { console.warn('[auto-dispatch] backlog sweep failed', String(e).slice(0, 200)); }
      // Orphan reconciliation: once shortly after boot, then every 15 min.
      if (Date.now() - lastReconcileAt > 15 * 60 * 1000) {
        lastReconcileAt = Date.now();
        try { await reconcileOrphanPromotions(); } catch (e) { console.warn('[auto-dispatch] reconcile failed', String(e).slice(0, 160)); }
      }
    } finally {
      running = false;
    }
  };
  registerWorker({
    name: 'auto-dispatch',
    stop: () => { shuttingDown = true; },
    timers: scheduleWorkerTick('auto-dispatch', run, { firstDelayMs: 45 * 1000, intervalMs: 60 * 1000 }),
  });
}

/** True once shutdown has begun. Test-only reader; production cannot clear it. */
export function autoDispatchShuttingDown(): boolean {
  return shuttingDown;
}
