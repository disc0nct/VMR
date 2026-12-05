// BE-059: the abandoned-operation-run sweeper.
//
// WHAT WAS BROKEN, PRECISELY, AND WHAT WAS NOT.
//
// `abandonExpiredRuns` (lib/operation-run.ts) is the statement that flips a
// `running` run whose lease has expired to `abandoned`. It had EXACTLY ONE
// caller in `backend/src/**`: its own test. Nothing in production ever called
// it, so a process killed mid-claim left its row `running` for ever.
//
// IT WAS NOT A LOCK-OUT, and no part of this file may imply that it was.
// `claimRun`'s busy rule is `running` AND a LIVE lease
// (lib/operation-run.ts:707), so an expired lease is taken over by the next
// caller and a retry after a crash recovers. The five tests in
// `lib/operation-run.test.ts` that guard that half are untouched by this row.
//
// WHAT WAS ACTUALLY BROKEN is that the row never reached a state a human or a
// status query can tell apart from work in progress. `abandoned` is the state
// that means "the owner is gone"; without this sweeper nothing ever wrote it.
// So a `GET`-side read, any count of non-terminal operations, and any audit of
// "what is this platform doing" read a permanently `running` row, and one such
// row accumulated per killed scheduler with nothing reclaiming them.
//
// THE ROWS ARE NOT DELETED, AND DELIBERATELY SO. `schema.sqlite.prisma:564-565`
// states that a run record is "retained through a fleet reset, which is the
// point: the run record is deliberately NOT cascaded away by the deletion it
// describes". Turning a stuck row into a terminal one is what makes it
// countable; removing it is a retention decision this row did not file, and no
// route in this repository reads OperationRun yet (see "THE READERS" below), so
// deleting rows would remove evidence rather than noise.
//
// WHY A WORKER AND NOT A CALL FROM AN EXISTING SWEEPER. Four workers create
// OperationRun rows: `scan-scheduler.ts` (scan_dispatch),
// `modules/inventory/routes.ts` (inventory_ingest, auto_remediate),
// `lifecycle-sync.ts` (lifecycle_sync). Letting each producer sweep its own
// abandoned rows would be four answers to "when is a run abandoned", one per
// kind, each on that producer's own cadence - which is the restated-expression
// defect this repository has been bitten by four times. The two sweepers whose
// cadences are already about staleness sweep OTHER tables
// (`task-timeouts` at 60 s over `remediationTask`, `scan-watchdog` at 5 min
// over `Scan`/`Agent`), and their periods are set by those tables' action and
// scan budgets; hanging the run sweep on either would make "how long until a
// dead run is reported" a function of a table this sweeper never reads. So this
// is ONE sweeper with ONE named cadence, which is also what the primitive's own
// docstring asks for ("Called by whatever owns the recovery sweep" - singular).
//
// THE GRACE, AND WHY AN EXPIRED LEASE IS NOT PROOF. `claimRun` sets
// `leaseExpiresAt = at + leaseMs` ONCE and nothing ever extends it, so a
// lease is a claim about how long the work was expected to take, not a
// heartbeat. A run whose owner is alive and slow therefore also presents an
// expired lease. The production leases in this tree are 60 s
// (`auto_remediate`, modules/inventory/routes.ts:488), 120 s
// (`SCAN_DISPATCH_LEASE_MS`, worker/scan-scheduler.ts:134) and 15 min
// (`inventory_ingest`, modules/inventory/routes.ts:1156); the default is
// `DEFAULT_LEASE_MS` = 5 min (lib/operation-run.ts:251). The grace below is the
// LONGEST of them, so a run must be past its own declared lease plus a further
// full lease window before this sweep calls it abandoned.
//
// IT IS A BOUND, NOT A CLOSURE, and the honest way to say so is that the
// alternative is a lease heartbeat in a shared primitive with six callers, and
// "cannot be expressed without changing files this row does not own" is the
// correct answer, not a reason to pretend the bound is exact. WHAT MAKES A
// MISFIRE SURVIVABLE is that `markRunSucceeded` (lib/operation-run.ts:506/521)
// and `markRunFailed` (:734) write the row UNCONDITIONALLY by id: a live owner
// that finishes overwrites this sweeper's `abandoned` with its real terminal
// state. So a misfire costs one spurious audit record, never a wrong outcome -
// and `be-059.test.ts` pins that ordering rather than assuming it.
//
// ONE CLOCK. The sweep takes its INSTANT as a parameter and derives ONE
// `cutoff` from it, and that single value is what both the detail read and
// `abandonExpiredRuns` are given. Two instants would be a race with a live
// holder: a sweep reading "expired" at T while the write evaluated "expired" at
// T+delta can abandon a run that was executing. There is no `new Date()` in the
// CUTOFF derivation for exactly that reason.
//
// A DURATION IS A DIFFERENT QUESTION AND IS NOT THAT CLOCK. The audit loop is
// bounded in wall-clock time as well as in row count (see
// `ABANDONED_RUN_AUDIT_BUDGET_MS`), and that budget reads a monotonic-ish tick
// through an INJECTED `clock`, defaulting to `Date.now`. It cannot affect which
// rows are reclaimed: by the time the loop starts, `abandonExpiredRuns` has
// already committed, so a budget overrun can only ever shorten the NARRATION.
// Confusing the two clocks would be the actual bug - a deadline that fed the
// cutoff would make "how long until a dead run is reported" a function of how
// busy the audit chain is.
import { prisma, isDbAvailable } from '../lib/prisma.js';
import { abandonExpiredRuns } from '../lib/operation-run.js';
import { registerWorker, scheduleWorkerTick } from './worker-registry.js';

/**
 * How far past its own lease a run must be before this sweep will call it
 * abandoned. The longest lease any production caller passes (15 min,
 * `inventory_ingest`) - see the file header for why this is a bound and not a
 * closure, and for the ordering that makes a misfire self-correcting.
 */
export const ABANDONED_RUN_GRACE_MS = 15 * 60 * 1000;

/**
 * The sweep period, 5 min: the same cadence as `scan-watchdog`, which is the
 * closest existing analogue (a sweep whose whole job is a stale state). The
 * predicate is a prefix range scan on `@@index([state, leaseExpiresAt])`
 * (schema.sqlite.prisma:569) and the write touches only matched rows, and the
 * matched set is bounded by the number of operations IN FLIGHT, not by the
 * table's history - so this is a cheap statement on a table that grew to be
 * concurrency-safe, not a scan of it.
 */
export const ABANDONED_RUN_SWEEP_INTERVAL_MS = 5 * 60 * 1000;

/** First pass after boot. Same as `scan-watchdog`, which is the closest peer. */
export const ABANDONED_RUN_FIRST_DELAY_MS = 120 * 1000;

/**
 * Cap on the per-pass detail read that exists ONLY to name the rows in the
 * audit record. The flip itself is `abandonExpiredRuns`, which is a single
 * unconditional `updateMany` and is deliberately not capped: it is one indexed
 * statement over a set bounded by in-flight operations. When a pass flips more
 * rows than this, `unaudited` is non-zero and says so rather than reporting a
 * tidy sample as if it were the whole event.
 */
export const ABANDONED_RUN_AUDIT_SAMPLE = 200;

/**
 * Wall-clock budget for the AUDIT HALF of one pass, and the second of the two
 * bounds that keep a pass from running unbounded. The row cap alone does not
 * bound TIME: each `appendAudit` is its own `prisma.$transaction(..., {
 * timeout: 15000 })`, serialized through the single in-process `appendQueue` in
 * `modules/audit/routes.ts`, and on SQLite every one of them is an acquisition
 * of the one write lock that ingest and remediation writers are also queuing
 * for. `appendDb` retries a lock-shaped failure 3 times with 500 ms / 1500 ms
 * backoff, so a CONTENDED append can spend ~2 s on its own.
 *
 * MEASURED, quiet, uncontended, on the provisioned per-run SQLite test database
 * (`VMR_TEST_DB`), 40 serialized `appendAudit` calls:
 * min 3 ms / median 4 ms / p95 6 ms / max 28 ms. Extrapolated to this
 * sweeper's own 200-row cap that is 800 ms at the median and 1,200 ms at p95 -
 * so a healthy pass never reaches this budget, which is the point of putting
 * it at 5,000 ms. The exposure is not the quiet case: 200 contended appends at
 * the retry ceiling is minutes, and that is a pass holding the write lock
 * against every other writer on the box.
 *
 * WHY IT IS 5 s AND NOT SOMETHING LARGER. `DEFAULT_DRAIN_TIMEOUT_MS` in
 * `worker-registry.ts` is 8,000 ms, and `main.ts` arms a 10 s force-exit on top
 * of that. A budget ABOVE the drain budget would be a comment: the drain would
 * give up and `prisma.$disconnect()` would cut the pass in half, which is the
 * defect `drainAbandonedRunsSweep()` exists to remove. A budget BELOW it means
 * the pass ends ITSELF, honestly and with a `ran` status, before the drain ever
 * has to report it undrained. The two compose in that order, and the drain's own
 * bound is `ABANDONED_RUN_DRAIN_WAIT_MS` - reclaim (uncapped, one indexed
 * statement) plus this budget plus margin - which is itself below 8,000 ms.
 *
 * A BUDGET REACHED IS REPORTED, never silently absorbed: `auditBudgetExhausted`
 * goes on the outcome and onto the log line, and the rows it stopped short of
 * are already counted in `unaudited`. A bound that is hit quietly is the same
 * defect one level down.
 */
export const ABANDONED_RUN_AUDIT_BUDGET_MS = 5_000;

/**
 * How long the registered drain waits for an in-flight pass before reporting it
 * undrained. It is NOT the same bound as the audit budget, and the difference is
 * the whole point: the audit budget ends a long pass HONESTLY (it returns `ran`
 * with a `unaudited` backlog and an `auditBudgetExhausted` flag), while this is
 * the registry's own deadline for a pass that will not settle at all - wedged on
 * a single statement, say. Sized so the audit budget is always reached first:
 * the reclaim is one `updateMany` over a set bounded by in-flight operations, so
 * 6,000 ms leaves it ~1 s on an uncontended file. Kept under the registry's
 * 8,000 ms default so a drain that overruns is REPORTED rather than truncated by
 * `process.exit`.
 */
export const ABANDONED_RUN_DRAIN_WAIT_MS = 6_000;

/**
 * How the pass ended. ONE discriminator rather than a bag of booleans, because
 * booleans can disagree with each other and a report that says both "ran" and
 * "unavailable" is worse than no report. The value that makes the row's
 * requirement checkable is that `abandoned` is only ever a success under
 * `ran`: a pass that did not reach the database says so instead of reporting
 * the zero triple, which is the same fabrication `slaChecker` shipped
 * (see worker-outcome-truthfulness.test.ts).
 */
export type AbandonedRunsSweepStatus =
  /** The pass completed against a reachable database. Every other status below
   *  means the counts on this outcome are not a report of a pass that happened. */
  | 'ran'
  /** `isDbAvailable()` said no. Counts are zero and mean nothing. */
  | 'unavailable'
  /** Shutdown began. Refused before touching the database. */
  | 'skipped-shutdown'
  /** A pass was already in flight; the timer collapsed onto it. */
  | 'skipped-overlap'
  /** The pass threw. `error` carries the message. */
  | 'failed';

export type SweepAbandonedRunsOutcome = {
  status: AbandonedRunsSweepStatus;
  error?: string;
  /** Rows flipped to `abandoned` by THIS pass. The primitive's own count. */
  abandoned: number;
  /**
   * Rows confirmed `abandoned` by the post-write re-read, one audit record
   * written for each. A DIFFERENT number from `abandoned` on purpose: a flip
   * that could not be named is still a flip, and folding the two would either
   * under-report the reclaim or report an audit backlog as an audit success.
   */
  audited: number;
  /** Audit appends that threw after their row was already flipped. */
  auditFailed: number;
  /** `abandoned - (audited + auditFailed)`: flipped rows this pass could not
   *  name, because the set exceeded `ABANDONED_RUN_AUDIT_SAMPLE`. A backlog. */
  unaudited: number;
  /**
   * The audit loop stopped because it ran out of WALL-CLOCK time
   * (`ABANDONED_RUN_AUDIT_BUDGET_MS`), not because it ran out of rows. False
   * whenever the loop ended for any other reason, including ending normally.
   *
   * It exists because `unaudited` alone cannot say WHICH bound bit: the row cap
   * and the time cap both land in the same counter, and a reader told "3 runs
   * were reclaimed with no audit record" cannot tell a 200-row backlog from a
   * 3-second pass that gave up against a contended write lock. Those want
   * different operator responses - the first is a fleet that outgrew the cap,
   * the second is a database that cannot take the writes.
   */
  auditBudgetExhausted: boolean;
  /**
   * `running` runs whose lease HAS expired but which are still inside the
   * grace. Non-zero is a fact, not a skip: it is "an owner is past its own
   * declared lease", which is the precondition for the next counter and the
   * thing an operator wants to know before the grace turns it into a
   * reclamation. Folded into `abandoned` it would report a hold as a reclaim.
   */
  deferredInGrace: number;
  /**
   * `running` runs with NO lease at all, which the sweep's predicate cannot
   * match. No writer in this tree produces one (`claimRun` sets
   * `leaseExpiresAt` on both the create and the take-over), so this is
   * expected to be zero - and it is reported precisely because it is a class
   * of stuck run this sweep provably CANNOT see. A row that appears here is an
   * anomaly, and a zero that is never printed cannot be distinguished from a
   * query that did not run.
   */
  leaseMissing: number;
  /** The ids this pass audited, so a caller can name them without a re-read. */
  abandonedIds: string[];
};

/** P2 Task 24: set by the registry's stop hook, never cleared in production. */
let shuttingDown = false;

/** Test-only: read the latch. Never a setter for production. */
export function abandonedRunsSweepShuttingDown(): boolean {
  return shuttingDown;
}

/**
 * Test-only: drive the latch, named with the `__` prefix the sweep-guard seams
 * in this directory already use (`__setTaskTimeoutsShutdownForTests`). It exists
 * because the stop hook only runs when the module is imported with
 * `NODE_ENV !== 'test'`, so the latch's BEHAVIOUR - does a pass that begins
 * after shutdown report a reclaim it did not perform? - is otherwise untestable
 * without booting a child process against a live database.
 */
export function __setAbandonedRunsSweepShutdownForTests(on: boolean): void {
  shuttingDown = on;
}

/**
 * Overlap guard, the same family as `task-timeouts`/`auto-dispatch`: a slow
 * pass and a timer callback would otherwise both flip and both audit. The
 * second caller is REPORTED as `skipped-overlap` rather than being handed the
 * first caller's outcome, because "another pass is doing it" and "there was
 * nothing to do" are different facts.
 */
let sweepRunning = false;

/**
 * The in-flight pass's PROMISE, which is what a drain has to await.
 *
 * `sweepRunning` above is a boolean and is deliberately not enough: a drain that
 * can only ask "is something running?" and then poll has to invent its own
 * timeout, and the answer it reports is "I stopped looking", not "the pass
 * finished". Holding the promise lets the drain await the REAL outcome and
 * report it, which is the difference between a drain that lets work finish and
 * one that stops watching.
 *
 * `null` whenever no pass is in flight, including after one has ended - the
 * `finally` below clears it, so a drain that runs after a pass completed reports
 * "nothing was in flight" rather than re-reporting a finished pass.
 */
let inFlightPass: Promise<SweepAbandonedRunsOutcome> | null = null;

/** Test-only: read the overlap latch, so a test can assert the reset happened. */
export function abandonedRunsSweepInFlight(): boolean {
  return sweepRunning;
}

function blankOut(status: AbandonedRunsSweepStatus, error?: string): SweepAbandonedRunsOutcome {
  return {
    status,
    ...(error ? { error } : {}),
    abandoned: 0,
    audited: 0,
    auditFailed: 0,
    unaudited: 0,
    auditBudgetExhausted: false,
    deferredInGrace: 0,
    leaseMissing: 0,
    abandonedIds: [],
  };
}

export type AbandonedRunsSweepOptions = {
  /**
   * Operation-run store for this pass. Production defaults to the module client;
   * the PostgreSQL parity test supplies a separately generated client so no
   * global Prisma singleton or DATABASE_URL is swapped.
   */
  db?: Pick<typeof prisma, 'operationRun'>;
  /**
   * Wall-clock budget for the audit half of this pass. `0` means "name nothing",
   * which is a legitimate extreme and is how the suite drives the bound without
   * sleeping. Injectable for the same reason `auditSample` is: a cap whose
   * effect cannot be observed is a comment, and this row has already shipped one
   * of those.
   */
  auditBudgetMs?: number;
  /**
   * The clock the budget is measured against, injected so the bound is
   * REACHABLE in a test without a real wait. Defaults to `Date.now`.
   *
   * THIS IS NOT THE CUTOFF CLOCK and must never be used as one - see the header.
   * It is read only inside the audit loop, which runs after the reclaim has
   * committed, so no value it returns can change which rows were flipped.
   */
  clock?: () => number;
  /**
   * How many reclaimed rows this pass will NAME in an audit record. The flip
   * itself is never capped (it is one statement over a set bounded by in-flight
   * operations), so this bounds the NARRATION, not the reclaim - and a pass that
   * reclaims more than this reports the difference in `unaudited` rather than
   * presenting a sample as the whole event. Injectable so the behaviour is
   * reachable in a test: a cap whose effect cannot be observed is a comment, and
   * the first version of this suite shipped exactly that.
   */
  auditSample?: number;
};

/**
 * One pass.
 *
 * NOT `async`, and that is the whole reason it is split in two. An `async
 * function` cannot hand out its own promise, so the drain would have nothing to
 * await and would be back to polling a boolean. This wrapper takes the two
 * synchronous guards, PUBLISHES the pass's promise on `inFlightPass`, and
 * returns it; the body is an ordinary async function.
 *
 * The guards stay on THIS side of the split deliberately. They are the checks
 * that must run before any `await`, and keeping them here preserves the
 * property `be-059.test.ts` depends on: two passes issued in the same tick are
 * collapsed deterministically, because `sweepRunning = true` is assigned
 * synchronously during the first call rather than at its first suspension point.
 *
 * `now` is the ONLY clock for the CUTOFF: the detail read, the grace cut and the
 * `abandonExpiredRuns` call are all derived from it, so the read that decides
 * what to name and the write that decides what to flip cannot disagree.
 */
export function sweepAbandonedRuns(
  now: number = Date.now(),
  opts: AbandonedRunsSweepOptions = {},
): Promise<SweepAbandonedRunsOutcome> {
  if (shuttingDown) return Promise.resolve(blankOut('skipped-shutdown'));
  if (sweepRunning) return Promise.resolve(blankOut('skipped-overlap'));
  sweepRunning = true;
  // Definite assignment rather than `| null`: the executor runs synchronously,
  // but control-flow analysis cannot see that through the Promise constructor.
  let settled!: Promise<SweepAbandonedRunsOutcome>;
  settled = runAbandonedRunsPass(now, opts).finally(() => {
    sweepRunning = false;
    // Identity-checked, not nulled blindly: a pass that has already ended must
    // not clear a LATER pass's handle. Two passes cannot overlap (that is what
    // `sweepRunning` is for), so this cannot fire in the shipped shape - but a
    // blind null would make the drain able to report a drain of nothing as a
    // drain of the previous pass, which is the fabrication this row is about.
    if (inFlightPass === settled) inFlightPass = null;
  });
  inFlightPass = settled;
  return settled;
}

/** The body of one pass. Only ever reached through `sweepAbandonedRuns`. */
async function runAbandonedRunsPass(
  now: number,
  opts: AbandonedRunsSweepOptions,
): Promise<SweepAbandonedRunsOutcome> {
  // THE RECLAIM IS COUNTED OUTSIDE THE `try`, AND THAT IS THE POINT OF THE
  // SHAPE. Once `abandonExpiredRuns` has returned, those rows ARE `abandoned`,
  // whatever happens next - so every later exit (the latch, a throw, the end)
  // must report THAT number. The first version of this sweeper returned
  // `blankOut(...)` from its post-flip latch check and from its outer catch,
  // which turned a committed reclaim into "abandoned=0, no run was reclaimed"
  // and logged it as such: the exact fabrication this sweeper exists to end,
  // committed by the sweeper, on the two lines a reader would trust most.
  let reclaimed = 0;
  const settle = (
    status: AbandonedRunsSweepStatus,
    patch: Partial<SweepAbandonedRunsOutcome> = {},
    error?: string,
  ): SweepAbandonedRunsOutcome => {
    const out: SweepAbandonedRunsOutcome = { ...blankOut(status, error), ...patch, abandoned: reclaimed };
    // DERIVED, never accumulated, so it is right on every exit path including a
    // pass cut short mid-audit: a reclaim that committed and then failed to be
    // named must be reported as a reclaim with no record, which is what
    // `unaudited` exists for.
    out.unaudited = Math.max(0, reclaimed - (out.audited + out.auditFailed));
    return out;
  };

  try {
    if (!opts.db && !(await isDbAvailable())) return settle('unavailable');
    const db = opts.db ?? prisma;

    // Re-checked per statement, not once at the top: a pass that began before
    // `prisma.$disconnect()` and wrote nothing would otherwise return the zero
    // counters, which is the same fabricated outcome the P2 Task 24 latches
    // exist to prevent.
    const cutoff = new Date(now - ABANDONED_RUN_GRACE_MS);
    const auditSample = Math.max(1, Math.floor(opts.auditSample ?? ABANDONED_RUN_AUDIT_SAMPLE));
    // The budget is read ONCE, at loop entry, and compared against the injected
    // clock. `>=` rather than `>`, so an injected 0 is honoured on the very
    // first iteration instead of costing one append to discover.
    const clock = opts.clock ?? Date.now;
    const auditBudgetMs = Math.max(0, opts.auditBudgetMs ?? ABANDONED_RUN_AUDIT_BUDGET_MS);
    const auditDeadline = clock() + auditBudgetMs;
    const sample: any[] = await db.operationRun.findMany({
      // The SAME predicate `abandonExpiredRuns` will use, with the grace
      // folded into its bound. This read exists to NAME rows, never to decide
      // which rows to flip - the decision stays inside the primitive's
      // `updateMany`, so a run whose owner heart-beat between here and the
      // write is still not abandoned out from under itself.
      where: { state: 'running', leaseExpiresAt: { lt: cutoff } } as any,
      orderBy: [{ leaseExpiresAt: 'asc' }, { id: 'asc' }] as any,
      take: auditSample,
      select: { id: true, kind: true, targetId: true, tenantId: true, owner: true, attempt: true, startedAt: true, leaseExpiresAt: true },
    });

    if (shuttingDown) return settle('skipped-shutdown');

    // THE RECLAIM. One indexed statement, predicate inside, so a holder that
    // renewed between the read above and here is not matched.
    reclaimed = await abandonExpiredRuns(cutoff, db);

    if (shuttingDown) return settle('skipped-shutdown');

    // The two facts the reclaim alone cannot express, both counted rather than
    // inferred. `deferredInGrace` is a HOLD (an owner past its lease, not yet
    // reclaimed) and `leaseMissing` is a row this predicate can never see;
    // neither is part of `abandoned` and neither may be folded into it.
    //
    // `lte`, not `lt`, on the upper bound. A lease expiring at exactly the sweep
    // instant is past the grace by the definition the reclaim itself uses, and
    // with `lt` here it landed in NEITHER counter for that pass - a row no
    // reader of this outcome could account for.
    const [deferredInGrace, leaseMissing] = await Promise.all([
      db.operationRun.count({
        where: { state: 'running', leaseExpiresAt: { gte: cutoff, lte: new Date(now) } } as any,
      }),
      db.operationRun.count({ where: { state: 'running', leaseExpiresAt: null } as any }),
    ]);

    // Re-read to CONFIRM before writing an audit record per row. A flip is not
    // a fact until the row says `abandoned`; auditing the intent instead would
    // put "operation X was abandoned" in a permanent hash-chained trail on the
    // strength of a read, which is the one thing an audit row must never be.
    const ids = sample.map((r: any) => String(r.id));
    const confirmed: any[] = ids.length
      ? await db.operationRun.findMany({
          where: { id: { in: ids }, state: 'abandoned' } as any,
          select: { id: true },
        })
      : [];
    const confirmedIds = new Set(confirmed.map((r: any) => String(r.id)));
    const byId = new Map(sample.map((r: any) => [String(r.id), r] as const));

    // ONE module resolution for the whole pass. The dynamic import is what every
    // worker in this directory does (the audit module is heavy and this sweeper
    // must not pull it into the boot graph), but doing it inside the per-row
    // loop meant 200 resolutions AFTER the reclaim had already committed. A
    // failure to resolve is remembered and charged to every row it would have
    // named, which is the honest accounting: one unavailable module is N missing
    // records, not one.
    let appendAuditFn: ((event: any) => Promise<any>) | null = null;
    let auditImportError = '';
    if (reclaimed > 0 && confirmedIds.size > 0) {
      try {
        const mod: any = await import('../modules/audit/routes.js');
        appendAuditFn = mod.appendAudit;
      } catch (e) {
        auditImportError = String((e as any)?.message || e).slice(0, 200);
      }
    }

    const out: SweepAbandonedRunsOutcome = {
      status: 'ran',
      abandoned: reclaimed,
      audited: 0,
      auditFailed: 0,
      unaudited: 0,
      auditBudgetExhausted: false,
      deferredInGrace,
      leaseMissing,
      abandonedIds: [],
    };

    // The loop is BUDGETED BY THE RECLAIM, not by the sample. The confirmation
    // re-read above proves a row is `abandoned`; it does NOT prove THIS pass
    // flipped it. With two backend processes against the postgres twin, A's
    // sample read and B's `updateMany` interleave: B matches 0, and B's re-read
    // then finds every row A flipped - so without this budget B would report
    // `abandoned=0 audited=N`, an arithmetically impossible set printed as a
    // clean success, and would append a SECOND audit row per run into a
    // permanent hash chain, crediting itself with an abandonment it did not
    // perform. Budgeting by `reclaimed` makes `audited <= abandoned` a
    // structural property rather than a hope about deployment topology.
    // TWO INDEPENDENT BOUNDS, and the pair is the point. `budget` counts ROWS
    // this pass actually flipped, so `audited <= abandoned` is structural
    // whatever the database does (see the two-backend note below). `auditDeadline`
    // counts TIME, so a pass cannot hold SQLite's single write lock for minutes
    // while it narrates a backlog. Either can end the loop; which one did is
    // reported, because they mean different things to whoever has to act on it.
    let budget = reclaimed;
    for (const id of confirmedIds) {
      // The latch is checked per row, and the counters go out with the pass
      // rather than being reset: what the pass DID is a fact even when it did
      // not finish, and a pass that reclaimed rows is not a pass that was
      // skipped - so this returns `ran` with the shortfall in `unaudited`.
      if (shuttingDown) return settle('ran', out);
      if (budget <= 0) break;
      // THE TIME BOUND. Reported, never absorbed: the rows it stops short of
      // are already in `unaudited` (derived in `settle`), and the flag says
      // which of the two bounds bit. Checked BEFORE the row is named, so a pass
      // that is already over budget writes nothing rather than one more.
      if (clock() >= auditDeadline) {
        out.auditBudgetExhausted = true;
        console.warn(
          `[abandoned-runs-sweep] audit budget of ${auditBudgetMs}ms reached after ${out.audited} audited / ` +
          `${out.auditFailed} failed of ${reclaimed} reclaimed; the remaining confirmed runs are reported as unaudited`,
        );
        break;
      }
      const row = byId.get(id);
      if (!appendAuditFn) {
        out.auditFailed += 1;
        console.warn(`[abandoned-runs-sweep] run ${id} was abandoned but its audit record could not be written`, auditImportError || 'the audit module did not export appendAudit');
        continue;
      }
      budget -= 1;
      try {
        // No `tenantId`: this is a platform-level statement about an operation
        // run, and `appendAudit` files it in the system tenant, which is what
        // every other sweeper's audit does. Inventing a tenant link here would
        // be a second, wrong answer - `OperationRun.tenantId` is nullable and
        // is null for every `scan_dispatch` run, so the run's own value is
        // carried in the payload rather than asserted as the audit's.
        await appendAuditFn({
          action: 'operation_run.abandoned',
          targetType: 'operation_run',
          targetId: id,
          afterJson: {
            kind: String(row?.kind ?? ''),
            targetId: String(row?.targetId ?? ''),
            runTenantId: row?.tenantId == null ? null : String(row.tenantId),
            owner: String(row?.owner ?? ''),
            attempt: Number(row?.attempt ?? 0),
            startedAt: row?.startedAt ? new Date(row.startedAt).toISOString() : null,
            leaseExpiresAt: row?.leaseExpiresAt ? new Date(row.leaseExpiresAt).toISOString() : null,
            sweptAt: new Date(now).toISOString(),
            graceMs: ABANDONED_RUN_GRACE_MS,
            note: 'the owner stopped heart-beating and its lease plus the abandonment grace has passed; the run is not complete and the next caller may take it over',
          },
        });
        out.audited += 1;
        out.abandonedIds.push(id);
      } catch (e) {
        // The flip COMMITTED; only the record of it failed. Counted as its own
        // outcome rather than swallowed and never folded into `audited`: a
        // durable-chain refusal here is fail-closed by design, and a reclaimed
        // run with no operator-readable record is exactly the absence this row
        // is about, one level down.
        out.auditFailed += 1;
        console.warn(`[abandoned-runs-sweep] run ${id} was abandoned but its audit record could not be written`, String((e as any)?.message || e).slice(0, 200));
      }
    }
    return settle('ran', out);
  } catch (e) {
    // A pass that throws reports `failed` - and still reports the reclaim that
    // had already committed, because the rows are `abandoned` whether or not a
    // later count or re-read finished. Anything throwing after the flip is the
    // likeliest on a busy SQLite file (`SQLITE_BUSY`), which is routine rather
    // than exceptional here, so this path is not a formality.
    return settle('failed', {}, String((e as any)?.message || e).slice(0, 200));
  }
  // NO `finally` HERE. The overlap latch is released by the `finally` on the
  // wrapper's promise, not by this body, because a body-level release would run
  // BEFORE the caller's promise settles - leaving a window in which a new pass
  // could be admitted while the previous caller's `await` had not yet resumed.
  // It is a narrow window, but it is exactly the window `drain` runs in.
}

/**
 * The one line this worker emits per pass, and the only way anyone learns what
 * a sweep did - `offline-bundle-gc`'s `sweepOutcomeLine` is the precedent, and
 * the reason it exists is the reason this exists: every counter on the outcome
 * would otherwise be read only by tests, because the scheduled `run` discards
 * the returned object on the floor.
 *
 * NEVER NULL FOR A PASS THAT DID NOT RUN. Every non-`ran` status prints,
 * because "swept 0 because there was nothing to sweep" and "swept 0 because the
 * sweep was never wired up" are the same line, and the second is the defect
 * this row was filed for.
 *
 * AND A NON-`ran` PASS IS NOT ASSUMED TO HAVE RECLAIMED NOTHING. See the body:
 * the verdict follows `abandoned`, because a pass cut short after the flip has
 * already changed rows and must say so.
 *
 * QUIET ON A CLEAN `ran` IS DELIBERATE, as it is in `offline-bundle-gc`: a pass
 * that reclaimed nothing is the expected outcome of a healthy platform, and
 * logging it every five minutes would train an operator to ignore the line.
 * `deferredInGrace` and `leaseMissing` are the exceptions - a hold and an
 * invisible row are both things the operator has never been shown.
 */
export function abandonedRunsOutcomeLine(out: SweepAbandonedRunsOutcome): string | null {
  // A PASS THAT DID NOT COMPLETE MAY STILL HAVE RECLAIMED. The first version of
  // this function printed "no run was reclaimed" for every non-`ran` status,
  // which is only true for a pass that stopped BEFORE the flip. A pass cut short
  // afterwards is the case an operator most needs to read and the one the old
  // wording erased, so the wording now follows the number rather than the
  // status.
  if (out.status !== 'ran') {
    const verdict = out.abandoned
      ? `${out.abandoned} row(s) WERE reclaimed before the pass stopped and ${out.unaudited} of them have NO audit record`
      : 'no run was reclaimed and none is reported';
    return `[abandoned-runs-sweep] pass ${out.status.toUpperCase()}: ${verdict} ` +
      `(reclaimed=${out.abandoned} audited=${out.audited} auditFailed=${out.auditFailed} unaudited=${out.unaudited} ` +
      // Named as NOT READ rather than printed as 0. `blankOut` zeroes them, and a
      // reader cannot otherwise tell a measured zero from a counter that was
      // never asked - which is the whole distinction the counter exists to make.
      `deferredInGrace=notRead leaseMissing=notRead${out.error ? ` error="${out.error}"` : ''})`;
  }
  if (out.abandoned || out.deferredInGrace || out.leaseMissing || out.auditFailed || out.unaudited) {
    return `[abandoned-runs-sweep] abandoned=${out.abandoned} audited=${out.audited} auditFailed=${out.auditFailed} unaudited=${out.unaudited} deferredInGrace=${out.deferredInGrace} leaseMissing=${out.leaseMissing} graceMs=${ABANDONED_RUN_GRACE_MS}` +
      // WHICH BOUND BIT, named. `unaudited` is the sum of two very different
      // shortfalls - a fleet that outgrew the 200-row sample, and a write lock
      // that would not take the writes - and they call for different responses
      // from whoever reads this. Only printed when it actually bit, so it costs
      // nothing on a clean pass and cannot be mistaken for a standing condition.
      (out.auditBudgetExhausted ? ` auditBudgetExhausted=yes auditBudgetMs=${ABANDONED_RUN_AUDIT_BUDGET_MS}` : '') +
      (out.abandonedIds.length ? ` ids=${out.abandonedIds.slice(0, 10).join(',')}${out.abandonedIds.length > 10 ? `,+${out.abandonedIds.length - 10} more` : ''}` : '');
  }
  return null;
}

/**
 * P2 Task 24 PHASE 2: let an in-flight pass FINISH, so `main.ts`'s step-4
 * `prisma.$disconnect()` cannot cut it in half.
 *
 * WHY IT HAD TO BE WRITTEN. This worker registered `stop` but not `drain`, which
 * is why `worker-registry.ts`'s `undrained` report could stay green while a pass
 * was being interrupted: a worker with no `drain` is not "drained quickly", it is
 * simply not a participant in the sequence, and nothing in the report distinguishes
 * the two. The author's note that this is "the same as scan-watchdog /
 * task-timeouts" is true and is exactly the problem - those two are the workers
 * that leave in-flight work to the next boot, and for THIS one the in-flight work
 * is a committed reclaim whose audit records are half written, which is the
 * absence this sweeper exists to end.
 *
 * WHAT IT DOES NOT DO. It does not start a pass, and it does not extend the
 * shutdown latch - `stop` already set that, and re-setting it would be a second
 * source of truth for the same fact. It waits for the pass that is ALREADY
 * running, and nothing else.
 *
 * WHY IT BOUNDS ITSELF. `drainIngestWorker` is the shape this copies, deliberately
 * and not by accident: a `Promise.race` against a real timer, a boolean answer,
 * and a leftover that the CALLER reports. `drainAbandonedRunsSweep` resolving
 * with `drained: false` is not the registry saying "drained" - the registry only
 * sees that the promise settled, so the registration below logs the undrained
 * case itself, exactly as `ingest-queue` does. Inventing a second drain shape
 * (throwing on timeout, say) would make `undrained` unreachable for this worker
 * and the report would under-count precisely the case it exists to name.
 *
 * THE TWO BOUNDS COMPOSE, and the order is the point. The pass's own audit budget
 * (`ABANDONED_RUN_AUDIT_BUDGET_MS`, 5 s) ends a long pass HONESTLY - it returns
 * `ran`, with `unaudited` counting what it could not name and
 * `auditBudgetExhausted` saying why. This drain's wait (6 s) is longer than that
 * budget and shorter than the registry's own 8 s, so the ordering is always:
 * budget first (a real outcome), then this wait (a `drained: false` report), then
 * the registry's race. A pass that reaches this drain's deadline is one that
 * would not settle at all - wedged on a single statement - and the reclaim it had
 * already committed is recoverable by the next boot's own pass, which is the
 * recovery path `worker-registry.ts` documents for every undrained worker.
 */
/**
 * What a drain did, in three facts rather than two booleans.
 *
 * `awaitedPass` and `drained` are NOT complements and must not be read as one.
 * The first version of this report said `inFlight: !drained`, which reads as
 * "a pass was in flight" and actually means "a pass is STILL in flight after the
 * wait expired" - so a drain that successfully waited for a pass reported
 * `inFlight: false`, indistinguishable from a drain that had nothing to do at
 * all. Those are opposite facts and the one a reader most wants: one is a worker
 * that protected a committed reclaim, the other is a quiet shutdown. Hence the
 * pair: `awaitedPass` says there was work, `drained` says it finished, and
 * `outcome` carries the pass's real report for the case where it did.
 */
export interface AbandonedRunsDrainReport {
  /** The in-flight pass settled inside the wait. True when there was no pass. */
  drained: boolean;
  /** A pass was genuinely in flight when this drain began. */
  awaitedPass: boolean;
  /** The pass's own outcome, or null if it did not finish inside the wait. */
  outcome: SweepAbandonedRunsOutcome | null;
}

export async function drainAbandonedRunsSweep(
  timeoutMs: number = ABANDONED_RUN_DRAIN_WAIT_MS,
): Promise<AbandonedRunsDrainReport> {
  // READ ONCE. `inFlightPass` is cleared by the pass's own `finally`, so a drain
  // that re-read it in a loop could pick up a LATER pass and then block on work
  // that started after the shutdown signal. The pass that was in flight when the
  // drain began is the only one this drain owes anybody a wait for.
  const pending = inFlightPass;
  if (!pending) {
    return { drained: true, awaitedPass: false, outcome: null };
  }
  // A HOLDER, not a bare `let`. TypeScript narrows a `let` assigned only inside
  // a callback to `null` at the return, which types `outcome?.abandoned` as
  // `never` - so the drain's own report would not compile while reading a value
  // it genuinely has. A property of an object is not narrowed that way.
  const box: { outcome: SweepAbandonedRunsOutcome | null } = { outcome: null };
  const raced = await Promise.race([
    // A pass that REJECTS still counts as having ended - the wrapper's `finally`
    // has already released the latch by then. Letting the rejection propagate
    // would hand `shutdownWorkers` an exception to record as a drain error, which
    // is a worse description of a pass that finished than "it ended".
    pending.then((o) => { box.outcome = o; return 'done' as const; }, () => 'done' as const),
    new Promise<'timeout'>((r) => {
      const t = setTimeout(() => r('timeout'), Math.max(0, timeoutMs));
      (t as any)?.unref?.();
    }),
  ]);
  return { drained: raced === 'done', awaitedPass: true, outcome: box.outcome };
}

// Armed through the worker registry, like every other worker here, so
// `shutdownWorkers()` clears these timers: a raw `setInterval` would not be
// stopped by a drain and would be reported by name in worker-drain-e2e.test.ts
// as a callback that fired after shutdown.
if (process.env.NODE_ENV !== 'test') {
  const run = () =>
    sweepAbandonedRuns()
      .then((out) => {
        const line = abandonedRunsOutcomeLine(out);
        if (line) console.warn(line);
      })
      .catch((e) => console.warn('[abandoned-runs-sweep] sweep failed', String(e).slice(0, 200)));
  registerWorker({
    name: 'abandoned-runs-sweep',
    stop: () => {
      shuttingDown = true;
    },
    // THE DRAIN, and it is the reason this worker's `undrained` report can be
    // trusted. The shape is `ingest-queue`'s, deliberately: the drain function
    // returns a report, and THIS registration is what turns a `drained: false`
    // into a line an operator reads. The registry's `drained`/`undrained` split
    // only ever says whether the promise settled within its own budget, so a
    // worker that resolved quietly on timeout would be counted as drained while
    // its pass was being cut in half by `prisma.$disconnect()`.
    drain: () =>
      drainAbandonedRunsSweep().then((r) => {
        if (!r.awaitedPass) return;
        if (r.drained) {
          // Something WAS in flight and the drain let it finish. The pass already
          // logged its own outcome line, so this does not repeat those counters -
          // it records the one fact the pass's own line cannot: that a pass was
          // cut short by shutdown and still completed rather than being killed.
          console.warn(
            `[abandoned-runs-sweep] drain waited for a pass in flight and it finished ` +
            `(status=${r.outcome?.status ?? 'unknown'} reclaimed=${r.outcome?.abandoned ?? 'unknown'} unaudited=${r.outcome?.unaudited ?? 'unknown'})`,
          );
        } else {
          console.warn(
            `[abandoned-runs-sweep] drain timed out with a pass still in flight; its reclaim, if any, is recorded by the next boot's own sweep`,
          );
        }
      }),
    timers: scheduleWorkerTick('abandoned-runs-sweep', run, {
      firstDelayMs: ABANDONED_RUN_FIRST_DELAY_MS,
      intervalMs: ABANDONED_RUN_SWEEP_INTERVAL_MS,
    }),
  });
}
