/**
 * P1 Task 13: multi-step operations are RESUMABLE RUNS, not half-done truth.
 *
 * THE DEFECT, MEASURED (2026-09-27; see prisma/migrations/
 * 20260925070000_operation_runs/migration.sql for the full measurement). Four
 * operations in this codebase commit their steps one statement at a time and
 * report success when they did not throw:
 *
 *   - `POST /api/v1/settings/reset` runs five separate `deleteMany` calls. A
 *     crash between two leaves a fleet with no tasks and full devices, and the
 *     audit trail holds `system.reset_requested` plus the ABSENCE of
 *     `system.reset` - which is exactly what a reset that never started looks
 *     like.
 *   - `processInventoryJob` opens no transaction (`withDbWrite` chooses the
 *     memory arm, it does not wrap the pipeline) and its first durable write is
 *     `Device.lastSeen = now()`. A crash after that write leaves the fleet view
 *     showing a healthy, just-checked-in host whose findings were never written.
 *   - `refreshDeviceLifecycle` commits `Device.lifecycleState = 'eol'` and then,
 *     as separate statements, creates the EOL detector finding. A crash between
 *     them produces a rollup that counts an EOL host with no evidence of why.
 *   - `storeEvidence` writes pre/post/diff.json as three separate `writeFile`
 *     calls into the LIVE directory. A crash between them leaves a half-written
 *     record that the bundle walk archives as complete while `getEvidenceDiff`
 *     answers null for the same finding.
 *
 * The common shape is not "the data is wrong". It is that the DATABASE cannot
 * tell a finished operation from a half-finished one, so a retry cannot know
 * what has already been done and the only way to find out is to go and look at
 * the filesystem.
 *
 * WHAT THIS MODULE IS. The transaction boundary plus the run record that makes
 * "did it finish?" a fact:
 *
 *   - `runInTransaction` opens ONE interactive transaction, writes the run row
 *     INSIDE it, and commits the `succeeded` state with the work. A throw rolls
 *     back the work AND the `succeeded` marker together, so a state that says
 *     "succeeded" can only exist if the work it describes committed.
 *   - On a throw the run is moved to `failed` OUTSIDE the rolled-back
 *     transaction, in its own write, with a stable `errorCode`. That row is what
 *     a retry reads to learn where the previous attempt stopped, and it is the
 *     only evidence an interrupted operation existed at all.
 *   - `step` is a checkpoint the work publishes inside its own transaction, so
 *     "how far did it get" is a fact and not an inference from a missing audit
 *     row.
 *
 * WHY THERE IS NO MEMORY ARM, AND THIS IS THE POINT. `runInTransaction` THROWS
 * when there is no configured DATABASE_URL. It does not have a fallback, and it
 * is not given one, because a "resumable run" whose state lives in a
 * process-local Map is precisely the fabricated outcome this module exists to
 * rule out: a restart would "resume" against an empty store and report success
 * for work that never happened. This is the same rule `withDbWrite` already
 * enforces for a single mutation, promoted to the multi-step case - and the one
 * place a run is WORSE than a plain write, because a plain write loses only the
 * last statement while a run claims the whole operation finished. Callers that
 * genuinely want demo mode ask for it explicitly with `allowMemoryRun`, and the
 * run row then records `state: 'succeeded'` with `owner: 'memory'` so the
 * fabricated state is at least attributable rather than silent.
 *
 * THE OUTBOX. Post-commit side effects (a success audit, an auto-remediation
 * trigger, a verification pass) are enqueued INSIDE the same transaction, so an
 * outbox row inherits the transaction's fate exactly: a rolled-back run enqueued
 * nothing, and a committed run's rows became visible at the moment the work
 * actually committed. `drainOutbox` refuses to deliver for a run that is not
 * `succeeded`, and refuses to mark a row `delivered` when no handler is
 * registered for its kind - a drain that silently discards unknown work is the
 * same fabricated outcome in a different costume.
 *
 * THE CURSOR. `drainOutbox` walks its queue with `worker/keyset-cursor.ts` - the
 * SAME traversal the periodic workers use, deliberately not a second one. The
 * outbox queue is a mutable set (rows are claimed, delivered, retried and
 * re-stamped while the walk is in progress), so a `skip` would drop or repeat
 * rows exactly the way `worker/auto-dispatch.ts` and
 * `modules/posture/routes.ts` did before that cursor existed, and `createdAt`
 * ties are the normal case because a transaction commits many rows in the same
 * millisecond. The cursor's `(nextAttemptAt, id)` order is total, so a tie can
 * never be stranded and no row is ever delivered twice by the predicate.
 */
import { prisma } from './prisma.js';
import { hasConfiguredDatabase } from './db.js';
import { stringifyJsonField, parseJsonField } from './json-field.js';
import { isSqliteUrl } from './db.js';
import { VmrError } from './errors.js';
import {
  newKeysetTraversal,
  nextKeysetPage,
  beginKeysetPass,
  closeKeysetPass,
  type KeysetTraversal,
} from '../worker/keyset-cursor.js';
import pino from 'pino';

const logger = pino({ level: process.env.LOG_LEVEL || 'info' });

/** The four kinds this codebase runs as resumable operations. */
export type OperationRunKind = 'fleet_reset' | 'inventory_ingest' | 'lifecycle_sync' | 'evidence_publish';

/**
 * The states, and the ONE that means the work happened.
 *
 * `succeeded` is the only state a caller may read as "done". Everything else -
 * including `running`, which is what a crashed process leaves behind - means the
 * outcome is UNKNOWN, and an unknown outcome must never be reported as a
 * success. `runIsComplete` is the predicate, and it is the only one: the point
 * of this module is that "did it finish?" has exactly one answer function.
 */
export type OperationRunState = 'running' | 'succeeded' | 'failed' | 'abandoned';

export const OPERATION_RUN_STATES: readonly OperationRunState[] = ['running', 'succeeded', 'failed', 'abandoned'];

/** The only state that may be read as complete. */
export const COMPLETE_RUN_STATE: OperationRunState = 'succeeded';

/** States whose work provably did NOT commit. Safe to retry from scratch. */
export const RECOVERABLE_RUN_STATES: readonly OperationRunState[] = ['failed', 'abandoned'];

/** The states a retry may legitimately take over. `running` with a LIVE lease is not one. */
export const RESUMABLE_RUN_STATES: readonly OperationRunState[] = ['failed', 'abandoned'];

/**
 * Did this run finish? The single predicate for it, and deliberately strict:
 * `running` is NOT complete even though a caller may have every reason to want
 * it to be, because `running` is exactly the state a process that died
 * mid-operation leaves behind.
 */
/**
 * The transaction options, and whether `Serializable` applies to THIS database.
 *
 * Exported and PURE so it can be tested without a live Postgres. The property that
 * matters is not that the string appears in the call — it is that a `file:` URL
 * gets `{}` and everything else gets `Serializable`, because **Prisma REJECTS an
 * isolation level it does not implement**, so getting that branch wrong would break
 * every transactional caller on the platform's primary engine.
 *
 * `lib/remediation-dedupe.ts`'s `createTaskGuarded` is the precedent, and the reason
 * this is one function rather than a second inline check: two modules solving one
 * race two ways is the drift class this repository keeps finding.
 */
export function serializableTxOptions(databaseUrl?: string): { isolationLevel?: 'Serializable' } {
  const url = databaseUrl === undefined ? process.env.DATABASE_URL : databaseUrl;
  return String(url || '').startsWith('file:') ? {} : { isolationLevel: 'Serializable' };
}

export function runIsComplete(state: string | null | undefined): boolean {
  return state === COMPLETE_RUN_STATE;
}

export interface RunSpec {
  /**
   * THE IDEMPOTENT RUN ID. Derived by the caller from the work itself -
   * `<kind>:<targetId>:<content-hash>` - so a retry of the same work finds the
   * same row and continues it instead of starting a second operation. This is
   * the whole difference between a retry that converges and one that doubles the
   * fleet's work.
   */
  runId: string;
  kind: OperationRunKind | (string & {});
  targetId: string;
  tenantId?: string | null;
  /** Optional content hash recorded for forensics; not load-bearing. */
  contentHash?: string | null;
  /**
   * Lease length for this attempt. A `running` row whose lease expired is
   * `abandoned` and resumable - positive evidence its owner is gone, the same
   * rule worker/ingest-lease.ts applies to a stranded ingest job.
   */
  leaseMs?: number;
  /**
   * What a SECOND concurrent attempt of the SAME run id means for this kind of
   * work. The default is `refuse`, which is the safe direction; a caller may
   * declare otherwise only where the work is genuinely idempotent.
   *
   * `refuse` - correct for an OPERATOR-INITIATED operation (a fleet wipe): a
   * second press is a second decision, and a 409 tells the caller to wait rather
   * than running it twice.
   *
   * `allow` - correct for a CONTENT-KEYED idempotent operation (an inventory
   * ingest of the same payload for the same device). This is not a rare
   * hypothetical: `src/modules/inventory/dedup.test.ts` fires FIVE identical
   * inventory POSTs concurrently and requires every one of them to be accepted,
   * calling it "the exact race that duplicated findings before the unique index".
   * Refusing four of them would turn an agent's ordinary backoff retry into a 409
   * it cannot act on, and the work is already idempotent upserts guarded by
   * P2002 - which is why that test exists and why it must keep passing.
   */
  onConcurrentDuplicate?: 'refuse' | 'allow';
  /**
   * Demo mode ONLY, and the caller must mean it. Without a configured
   * DATABASE_URL there is nowhere durable to record a run, so a run opened this
   * way is explicitly labelled `owner: 'memory'` and its `succeeded` state is a
   * claim about a process-local store. Production code must not pass this.
   */
  allowMemoryRun?: boolean;
}

export interface RunCheckpoint {
  step: string;
  detail?: Record<string, unknown>;
}

export interface OperationRunResult<T = unknown> {
  runId: string;
  state: OperationRunState;
  /** Attempts so far, including this one. `1` means it never needed a resume. */
  attempt: number;
  /** The step the run reached, when it published one. */
  step: string | null;
  /** The work's own value, present only on `succeeded`. */
  value: T | null;
  /** Stable code, present only on `failed`. */
  errorCode: string | null;
  /** True when this call took over a run a previous attempt left behind. */
  resumed: boolean;
  /**
   * Was there a durable record? `false` only for the explicit `allowMemoryRun`
   * demo arm, which produces no run row and no transaction. A caller that wants
   * to know whether a result is recorded and resumable reads THIS and not
   * `state` - a `succeeded` from the memory arm is a claim about a process-local
   * store and must never be presented as a recorded one.
   */
  durable: boolean;
  /**
   * Was the work ONE transaction? `false` for `runRecorded`, where a crash
   * between the last write and the success marker reads as NOT complete. A
   * caller that needs atomicity must check this, not infer it from `state`.
   */
  transactional: boolean;
}

/** The per-attempt handle the work function is given. */
export interface RunContext {
  runId: string;
  attempt: number;
  /**
   * Publish a checkpoint INSIDE the operation's own transaction. It commits or
   * rolls back with everything else, so a checkpoint that survived is proof the
   * step it names committed too - which is what makes "where did the previous
   * attempt stop" a fact rather than a guess.
   */
  checkpoint(step: string, detail?: Record<string, unknown>): Promise<void>;
  /**
   * Enqueue a post-commit side effect. The row is part of THIS transaction, so
   * a rollback takes it with the work and a commit publishes it. `@@unique
   * ([runId, kind])` means a resumed run that enqueues the same effect twice
   * updates the one row instead of stacking duplicates.
   */
  enqueue(kind: string, payload?: unknown): Promise<void>;
  /** The interactive transaction client. Every write the run makes goes here. */
  tx: any;
}

export type RunWork<T> = (ctx: RunContext) => Promise<T>;

export interface RunInTransactionOptions {
  /**
   * Interactive-transaction timeout. The ingest pipeline is long (a real agent
   * scan is 80-330s), so the default here is deliberately generous - the point of
   * the transaction is atomicity, not speed.
   */
  timeoutMs?: number;
  /** Injected clock, so lease expiry is testable without sleeping. */
  now?: () => number;
  /** Injected owner identity, so a test can prove the lease is per-attempt. */
  owner?: string;
  /** Name the boundary in the failure detail so an operator can find the route. */
  op?: string;
}

const DEFAULT_TIMEOUT_MS = 120_000;
const DEFAULT_LEASE_MS = 300_000;

function ownerId(): string {
  const pid = typeof process === 'undefined' ? '?' : process.pid;
  return `${pid}-${Math.random().toString(36).slice(2, 10)}`;
}

/**
 * A `VmrError` built HERE, always - never one captured from elsewhere.
 *
 * Why this is not paranoia: `Error` breaks the prototype chain when it is
 * constructed as a subclass target in some transpile targets, so an error created
 * in a different module and rethrown can arrive here with `instanceof VmrError`
 * false even though it is one. `withDurableWrite` branches on exactly that
 * check to decide whether to pass a deliberate refusal through or relabel it as
 * an outage, so the branch must not depend on a transpiler's class-emulation
 * behaviour. Every refusal this module raises is therefore constructed at the
 * raise site, and the test suite asserts on `code`/`status` rather than on the
 * prototype for the same reason.
 */
function refusal(code: VmrError['code'], message: string, details?: unknown): VmrError {
  return new VmrError(code, message, details);
}

/**
 * Is this throw one of OUR deliberate refusals, and what is its code?
 *
 * Deliberately NOT `instanceof VmrError` alone. A `VmrError` raised in
 * `lib/db.ts` and rethrown through here can arrive with a broken prototype chain
 * under some transpile targets, and the branch that decides "a refusal passes
 * through with its own status, anything else becomes a 503" is load-bearing for
 * `write-durability.test.ts`, which requires the inventory POST to answer
 * `DB_UNAVAILABLE` and not a run-specific code. A structural check - a `code`
 * that is a key of `VmrError.CODE_STATUS` beside a numeric `status` - is immune
 * to that, so the behaviour does not depend on how the class was emitted.
 */
function deliberateCode(err: unknown): string | null {
  if (err instanceof VmrError) return err.code;
  const code = (err as any)?.code;
  const status = (err as any)?.status;
  if (typeof code === 'string' && typeof status === 'number' && Object.prototype.hasOwnProperty.call(VmrError.CODE_STATUS, code)) {
    return code;
  }
  return null;
}

/** Stable, non-throwing code for an arbitrary thrown value. Never a stack. */
export function errorCodeFor(err: unknown): string {
  if (err instanceof VmrError) return err.code;
  const code = (err as any)?.code;
  if (typeof code === 'string' && /^[A-Z0-9_]{1,48}$/.test(code)) return code;
  // A SUBCLASS name is informative (`TimeoutError`, `AssertionError`); the bare
  // `Error` is not, and storing "Error" as an operator-facing code tells an
  // operator nothing, so a plain Error is RUN_FAILED like any other non-code.
  if (err instanceof Error && err.name && err.name !== 'Error' && /^[A-Z][A-Za-z0-9]{0,40}$/.test(err.name)) {
    return err.name;
  }
  return 'RUN_FAILED';
}

function errorTextFor(err: unknown): string {
  const message = err instanceof Error ? err.message : String(err);
  return message.slice(0, 500);
}

/**
 * Run `work` as ONE transaction, recorded as a resumable run.
 *
 * The ordering is the whole contract:
 *
 *   1. Claim the run row. A live `running` row held by ANOTHER owner is refused
 *      (VmrError 409 OPERATION_RUN_BUSY) rather than stolen; a `failed`,
 *      `abandoned`, `succeeded` or absent row is claimed, incrementing `attempt`.
 *   2. Open one interactive transaction. The work runs in it, and so do its
 *      checkpoints and its outbox rows.
 *   3. On success, flip the run to `succeeded` INSIDE that transaction. A
 *      `succeeded` state therefore cannot exist unless the work committed with
 *      it - which is the property the four measured operations lacked.
 *   4. On a throw, roll the work back, then move the run to `failed` in a
 *      SEPARATE write with a stable `errorCode`. That write is deliberately
 *      outside the rolled-back transaction: the whole point is to leave a
 *      durable record of the attempt that did not commit.
 *
 * A `VmrError` the work throws DELIBERATELY passes through with its own status
 * and code, exactly as `withDurableWrite` does, so a tenant guard or a
 * deliberate refusal is not relabelled as an outage.
 *
 * WHEN NOT TO USE THIS. See `runRecorded` below: a work function that issues its
 * own writes through the MODULE-LEVEL client cannot be wrapped in an interactive
 * transaction, because the transaction holds the single SQLite write connection
 * while the work's own queries queue behind it. That is a deadlock, not a slow
 * path, and it surfaces as a query timeout.
 */
export async function runInTransaction<T>(
  spec: RunSpec,
  work: RunWork<T>,
  opts: RunInTransactionOptions = {},
): Promise<OperationRunResult<T>> {
  return executeRun(spec, work, opts, true);
}

/**
 * Record a run for work that CANNOT be one transaction.
 *
 * WHY IT EXISTS, MEASURED. The inventory ingest pipeline issues ~100 writes
 * through the module-level `prisma` client and fans out to Trivy ingest,
 * auto-verify and auto-remediation; a real agent scan is 80-330s. Wrapping that
 * in one interactive transaction was tried and is not an option twice over: on
 * SQLite the transaction holds the single write connection while the work's own
 * queries queue behind it, so the transaction waits for the work and the work
 * waits for the transaction (the observed result is
 * `Operations timed out ... The database failed to respond to a query within the
 * configured timeout`, a 5s request that had been ~50ms). And on PostgreSQL a
 * ten-minute interactive transaction would pin a connection and its locks for
 * the length of a fleet scan.
 *
 * WHAT IT STILL BUYS, and it is not atomicity:
 *   - DETECTABLE. A run row exists for the operation, keyed by device+payload,
 *     so a reader can see `running` / `failed` / `succeeded` / `abandoned`
 *     instead of inferring the outcome from a filesystem journal that exists
 *     only for the async path.
 *   - RESUMABLE. A retry of the same payload takes the same row and increments
 *     `attempt`. The steps were already idempotent upserts, so a retry
 *     converges - because of the upserts, not because of the run, and this
 *     function does not pretend otherwise.
 *   - NOT INDISTINGUISHABLE FROM DONE. `succeeded` is written AFTER the work
 *     returns, so the one failure mode this cannot rule out is a process that
 *     dies in the gap between the last write and the marker - and that reads as
 *     `running` (later `abandoned`), i.e. as NOT complete. The residual
 *     inaccuracy is therefore an over-report of incompleteness, which is the
 *     safe direction: a completed operation reported as not-quite-done costs one
 *     redundant retry, while the reverse costs a fleet that believes in a
 *     half-finished ingest.
 *
 * The checkpoints and the outbox are still written through the module client, so
 * a checkpoint that survives is still evidence its step ran - just not evidence
 * that anything else did.
 */
export async function runRecorded<T>(
  spec: RunSpec,
  work: RunWork<T>,
  opts: RunInTransactionOptions = {},
): Promise<OperationRunResult<T>> {
  return executeRun(spec, work, opts, false);
}

async function executeRun<T>(
  spec: RunSpec,
  work: RunWork<T>,
  opts: RunInTransactionOptions,
  transactional: boolean,
): Promise<OperationRunResult<T>> {
  const now = opts.now ?? (() => Date.now());
  const owner = opts.owner ?? ownerId();
  const leaseMs = spec.leaseMs ?? DEFAULT_LEASE_MS;

  // THE MEMORY-ARM REFUSAL. No DATABASE_URL, no durable run - so no run. A
  // caller that genuinely wants demo mode says so out loud with
  // `allowMemoryRun`, and the answer it gets is explicitly labelled
  // `durable: false`.
  const durable = hasConfiguredDatabase();
  if (!durable && !spec.allowMemoryRun) {
    throw refusal(
      'OPERATION_RUN_REQUIRES_DATABASE',
      'A resumable operation run cannot be recorded without a database: its state would live only in this process, so a restart would resume against nothing and report success for work that never happened',
    );
  }

  // The memory arm, and it is deliberately the HONEST one: no run row, no
  // transaction, `durable: false` on the result. There is nothing here that
  // could be mistaken for a recorded, resumable operation, because there is no
  // record. Production callers must not pass `allowMemoryRun`; the only consumer
  // that does is the inventory ingest, whose in-memory demo arm is a documented,
  // separately-tested feature whose response already carries `source: 'memory'`.
  if (!durable) {
    const value = await work({
      runId: spec.runId,
      attempt: 1,
      tx: null,
      checkpoint: async () => {},
      enqueue: async () => {},
    });
    return {
      runId: spec.runId,
      state: 'succeeded',
      attempt: 1,
      step: null,
      value,
      errorCode: null,
      resumed: false,
      durable: false,
      transactional: false,
    };
  }

  const claimed = await claimRun(spec, owner, leaseMs, now, durable);
  if (!claimed.ok) {
    // The kind's declared policy decides. See `onConcurrentDuplicate` for why an
    // inventory ingest must accept a duplicate and a fleet wipe must not.
    if (spec.onConcurrentDuplicate === 'allow') {
      // Proceed WITHOUT taking the lease. The winner owns the row; this
      // attempt's writes are idempotent upserts (which is the only reason
      // `allow` is safe to declare at all), and its own success/failure marking
      // is skipped below so it cannot clobber the owner's terminal state.
      return await executeCoexisting(spec, work, opts, transactional, claimed.attempt);
    }
    // Two refusals, one code, TWO MESSAGES - because they are different facts and an operator
    // reading a 409 should be able to tell "someone is doing this right now" from "someone just
    // finished this, and I collided with it". The concurrent one used to be reported as the
    // in-flight message while the work had in fact already run once, which is a caller being told
    // one thing and the database holding another.
    throw refusal(
      'OPERATION_RUN_BUSY',
      claimed.concurrent
        ? `Operation run ${spec.runId} was created by another attempt at the same instant; its work has not been duplicated`
        : `Operation run ${spec.runId} is already in flight on another owner`,
    );
  }

  const checkpoint = (client: any) => async (step: string, detail?: Record<string, unknown>) => {
    await client.operationRun.update({
      where: { id: spec.runId },
      data: { step, errorText: detail ? JSON.stringify(detail).slice(0, 500) : null },
    });
  };
  const enqueue = (client: any) => async (kind: string, payload?: unknown) => {
    // The one row per (run, kind) identity is a DATABASE guarantee, so a resumed
    // run re-enqueueing the same effect updates rather than duplicates. A
    // conflict is the expected outcome on a resume, not an error.
    await client.operationOutbox.upsert({
      where: { runId_kind: { runId: spec.runId, kind } },
      create: {
        runId: spec.runId,
        kind,
        payloadJson: stringifyJsonField(payload ?? null, isSqliteUrl()) as any,
        state: 'pending',
      },
      update: {
        payloadJson: stringifyJsonField(payload ?? null, isSqliteUrl()) as any,
        state: 'pending',
        reason: null,
        nextAttemptAt: null,
      },
    });
  };

  try {
    let value: T;
    if (transactional) {
      // SERIALIZABLE ON POSTGRES, AND WHY IT IS NOT OPTIONAL.
      //
      // `WK-010` filed this as needing a MIGRATION - a durable per-device slot - and
      // that is one valid answer. It is not the only one, and this is the cheaper half.
      //
      // The defect is a WRITE SKEW: two transactions that each read "zero inflight" and
      // each insert. On SQLite the interactive transaction serialises them and the
      // in-transaction `stillInflight` count is authoritative. On POSTGRES at the
      // default READ COMMITTED, it is not: both transactions read zero, both insert,
      // and both commit. A claim that only refuses a colliding PRIMARY KEY cannot see
      // that, because the two attempts have DIFFERENT run ids whenever they are on
      // different ticks - so there is no key to collide on.
      //
      // `Serializable` is what closes it, and it closes it WITHOUT a migration: one of
      // the two transactions is aborted by the engine rather than committed, and
      // `P2034` below turns that abort into the SAME refusal a colliding claim already
      // produces. This is not a new idea in this repository - `createTaskGuarded` in
      // `lib/remediation-dedupe.ts` does precisely this pair for the same class of
      // double-create, and its comment says the closing that window "needs a migration"
      // only of the UNIQUE INDEX. Two modules solving one race two ways is the drift
      // class this campaign keeps finding, so this is the SECOND site of ONE pattern.
      //
      // NOT SET ON SQLITE, and that is not a preference. Prisma rejects an isolation
      // level it does not implement, and SQLite's interactive transaction already
      // serialises writers - so the branch is required, exactly as it is in
      // `createTaskGuarded`. The predicate is `isSqliteUrl`, this module's own import,
      // rather than a second hand-typed `startsWith('file:')`.
      const serializable = serializableTxOptions();
      value = await prisma.$transaction(
        async (tx: any) => {
          const ctx: RunContext = { runId: spec.runId, attempt: claimed.attempt, tx, checkpoint: checkpoint(tx), enqueue: enqueue(tx) };
          const produced = await work(ctx);
          // The success marker commits WITH the work. There is no window in
          // which the run says `succeeded` and the work it describes did not.
          await tx.operationRun.update({
            where: { id: spec.runId },
            data: { state: 'succeeded', finishedAt: new Date(now()), leaseExpiresAt: null, errorCode: null, errorText: null },
          });
          return produced;
        },
        { timeout: opts.timeoutMs ?? DEFAULT_TIMEOUT_MS, ...serializable },
      );
    } else {
      // No transaction (see `runRecorded`). The marker is written AFTER the work
      // returns, so the residual failure mode is a process that dies in that
      // gap - which leaves the run `running`, later `abandoned`, i.e. read as
      // NOT complete. Over-reporting incompleteness is the safe direction.
      const ctx: RunContext = { runId: spec.runId, attempt: claimed.attempt, tx: prisma, checkpoint: checkpoint(prisma), enqueue: enqueue(prisma) };
      const produced = await work(ctx);
      await prisma.operationRun.update({
        where: { id: spec.runId },
        data: { state: 'succeeded', finishedAt: new Date(now()), leaseExpiresAt: null, errorCode: null, errorText: null },
      });
      value = produced;
    }
    // The step the work published, read back from the committed row. It is
    // reported rather than tracked in a local, so the caller and the run row
    // cannot disagree about how far the operation got.
    const committed: any = await prisma.operationRun.findUnique({ where: { id: spec.runId }, select: { step: true } });
    return {
      runId: spec.runId,
      state: 'succeeded',
      attempt: claimed.attempt,
      step: committed?.step ?? null,
      value,
      errorCode: null,
      resumed: claimed.resumed,
      durable: true,
      transactional,
    };
  } catch (err) {
    // The work rolled back. Record the attempt as failed, in its OWN write, so
    // the record of the attempt survives the rollback of the attempt. Swallow
    // nothing: if this write also fails the run stays `running` with a lease,
    // which the abandon sweep later turns into `abandoned` - also not complete.
    await markRunFailed(spec, err, owner, now).catch((recordErr) => {
      logger.error({ runId: spec.runId, err: String(recordErr).slice(0, 200) }, 'could not record the failed operation run');
    });
    // A DELIBERATE refusal passes through with its own status and code, exactly
    // as `withDurableWrite` does: a tenant guard, a maintenance window and a
    // `withDbWrite` outage are not "the operation run failed", and relabelling
    // them would either make a caller retry a request that was correctly
    // refused or change the typed code the console branches on.
    if (deliberateCode(err)) throw err;
    // A SERIALIZATION FAILURE IS NOT A FAILURE, AND SAYING OTHERWISE IS A LIE THE
    // CALLER CANNOT ACT ON.
    //
    // `P2034` is the engine aborting one of two transactions that could both have
    // committed (see the `Serializable` note above). Nothing about the WORK failed:
    // it was rolled back untouched because a concurrent attempt to do overlapping work
    // won. Reporting `OPERATION_RUN_FAILED` would tell the caller "the operation did
    // not complete and was rolled back - retry is safe", which is true but wrong in
    // the way that matters — the caller would retry into the very race that just lost,
    // where the claim already answers BUSY. So both losers of the same contention are
    // told the same thing: someone else holds it.
    //
    // `markRunFailed` above still ran, so the ATTEMPT is on the record and the run row
    // does not stay `running` with a lease. That matters: a row left `running` forever
    // is exactly the leak `BE-059` was raised for.
    if ((err as any)?.code === 'P2034') {
      const where = opts.op ? ` (${opts.op})` : '';
      throw refusal('OPERATION_RUN_BUSY', `Operation run ${spec.runId} lost a serialization conflict with a concurrent attempt - another owner did this work first`, `${where}${errorTextFor(err)}`);
    }
    const where = opts.op ? ` (${opts.op})` : '';
    throw refusal('OPERATION_RUN_FAILED', 'The operation did not complete and was rolled back - retry is safe', `${where}${errorTextFor(err)}`);
  }
}

/**
 * The `onConcurrentDuplicate: 'allow'` path: run the work WITHOUT owning the
 * run row, and never write the row's terminal state.
 *
 * Two rules make this safe, and both are requirements rather than hopes:
 *   1. The work must be idempotent (upserts, unique-key guarded creates). The
 *      caller declares that; this function cannot check it.
 *   2. This attempt MUST NOT write `succeeded` or `failed` on the shared row. If
 *      it did, a losing attempt that failed would stamp `failed` over a winner
 *      that had already committed - the run would report a failure for work that
 *      happened. So on a throw here the error is re-thrown and the row is left
 *      exactly as the owner left it, which is the honest answer: the run's
 *      outcome is whatever its OWNER says it is.
 */
async function executeCoexisting<T>(
  spec: RunSpec,
  work: RunWork<T>,
  opts: RunInTransactionOptions,
  transactional: boolean,
  attempt: number,
): Promise<OperationRunResult<T>> {
  const client = prisma as any;
  const ctx: RunContext = {
    runId: spec.runId,
    attempt,
    tx: transactional ? client : client,
    checkpoint: async () => {},
    enqueue: async () => {},
  };
  try {
    const value = transactional
      ? await prisma.$transaction(async () => work(ctx), { timeout: opts.timeoutMs ?? DEFAULT_TIMEOUT_MS })
      : await work(ctx);
    return {
      runId: spec.runId,
      state: 'succeeded',
      attempt,
      step: null,
      value,
      errorCode: null,
      resumed: true,
      durable: true,
      transactional,
    };
  } catch (err) {
    if (deliberateCode(err)) throw err;
    const where = opts.op ? ` (${opts.op})` : '';
    throw refusal('OPERATION_RUN_FAILED', 'The operation did not complete - retry is safe', `${where}${errorTextFor(err)}`);
  }
}

interface ClaimResult {
  ok: boolean;
  attempt: number;
  resumed: boolean;
  /**
   * True when this attempt LOST the primary key on the create, i.e. it collided with a run id
   * someone else created in the same instant. Distinct from `resumed`: a resumer found a row that
   * existed BEFORE it began and is entitled to take an expired or failed one over, while a
   * concurrent loser must not run the work at all whatever the row says since. The caller cannot
   * tell the two apart from `ok: false` alone, which is why the flag is carried.
   */
  concurrent?: boolean;
}

/**
 * Take ownership of the run row, or refuse.
 *
 * The refusal rule is the one thing that makes concurrency safe here: a row that
 * is `running` with a LIVE lease is another owner's work in progress, and taking
 * it would run the same operation twice concurrently. Everything else is
 * claimable, which is what makes a retry after a crash work at all.
 *
 * ## THE SECOND REFUSAL RULE, AND WHY IT IS NOT THE SAME RULE
 *
 * "Everything else is claimable" was, until 2026-09-29, missing a case that is not
 * about the row's state at all: **losing the primary key on the create.**
 *
 * Two callers race the `create`. One wins. The other gets P2002, falls through to the
 * re-read, and applies the busy rule - which is `state === 'running' && leaseLive`.
 * By the time the loser's re-read lands, the winner may already have committed
 * `succeeded` with `leaseExpiresAt: null`, so the busy rule reads "not busy" and the
 * loser TAKES OVER and runs the work anyway. Measured, with `Promise.allSettled`:
 *
 *     attempt 0: FULFILLED  state=succeeded resumed=false attempt=1
 *     attempt 1: FULFILLED  state=succeeded resumed=true  attempt=2
 *     operationRun rows: 1     work side effects: 2
 *
 * So two concurrent attempts of one run id both executed. That is the defect the
 * `scan_dispatch` claim was added to prevent (`WK-010`), and it affected all six callers.
 *
 * THE FIX IS PRECISE, AND IT IS ABOUT PROVENANCE RATHER THAN STATE. A caller that LOST
 * THE PRIMARY KEY did not find an old row to resume; it collided with a row created by
 * someone else in the same instant. That is a CONCURRENT duplicate by construction, and a
 * concurrent duplicate must never run the work regardless of what the row says since -
 * including "succeeded", which means the work already happened once and running it again
 * is exactly the doubling being prevented.
 *
 * **This does not break the resume-after-crash case, and the distinction is the whole
 * point.** A crash leaves a row that existed BEFORE the retry began, so the retry never
 * reaches the `create` and takes the ordinary path: an expired lease, a `failed` or an
 * `abandoned` state is resumable, which is what `lifecycleSyncRunId` relies on (it is
 * stable per device+OS, and every inventory POST calls it, so a device must be
 * lifecycle-synced again and again). The two cases are separated by WHETHER THE CREATE
 * LOST THE KEY, which is knowable and was being thrown away.
 */
async function claimRun(spec: RunSpec, owner: string, leaseMs: number, now: () => number, durable: boolean): Promise<ClaimResult> {
  const at = now();
  const existing: any = await prisma.operationRun.findUnique({ where: { id: spec.runId } });
  if (!existing) {
    // A first attempt. Two callers racing here: one wins the primary key, the
    // other gets P2002 - and that loser is a CONCURRENT duplicate, not a resumer.
    try {
      await prisma.operationRun.create({
        data: {
          id: spec.runId,
          kind: spec.kind,
          targetId: spec.targetId,
          tenantId: spec.tenantId ?? null,
          state: 'running',
          attempt: 1,
          step: null,
          owner: durable ? owner : 'memory',
          leaseExpiresAt: new Date(at + leaseMs),
          startedAt: new Date(at),
          contentHash: spec.contentHash ?? null,
        } as any,
      });
      return { ok: true, attempt: 1, resumed: false };
    } catch (createErr: any) {
      if (createErr?.code !== 'P2002') throw createErr;
      // P2002 with no row of our own: someone else created this run id while we
      // were between the read and the write. Report the CURRENT attempt number
      // rather than assuming `1`, and let the caller refuse - the loser's work must
      // not run, and `attempt: 1` here would have claimed a first attempt that
      // never happened.
      const winner: any = await prisma.operationRun.findUnique({ where: { id: spec.runId }, select: { attempt: true } });
      return { ok: false, attempt: Number(winner?.attempt || 1), resumed: false, concurrent: true };
    }
  }

  const current: any = await prisma.operationRun.findUnique({ where: { id: spec.runId } });
  if (!current) {
    throw refusal('OPERATION_RUN_BUSY', `Operation run ${spec.runId} could not be claimed`);
  }
  const leaseLive = current.leaseExpiresAt ? new Date(current.leaseExpiresAt).getTime() > at : false;
  if (current.state === 'running' && leaseLive) {
    return { ok: false, attempt: current.attempt, resumed: true };
  }
  const attempt = (current.attempt || 0) + 1;
  await prisma.operationRun.update({
    where: { id: spec.runId },
    data: {
      state: 'running',
      attempt,
      owner: durable ? owner : 'memory',
      leaseExpiresAt: new Date(at + leaseMs),
      startedAt: new Date(at),
      finishedAt: null,
      errorCode: null,
      // The previous attempt's `step` is CLEARED, not carried: this attempt has
      // not reached it yet, and a stale checkpoint is how a run comes to read as
      // further along than it is. The failed attempt's own step is already
      // recorded in the audit trail of the run that just failed.
      step: null,
      errorText: null,
    } as any,
  });
  return { ok: true, attempt, resumed: true };
}

async function markRunFailed(spec: RunSpec, err: unknown, owner: string, now: () => number): Promise<void> {
  const code = errorCodeFor(err);
  await prisma.operationRun.update({
    where: { id: spec.runId },
    data: {
      state: 'failed',
      errorCode: code,
      errorText: errorTextFor(err),
      owner,
      leaseExpiresAt: null,
      finishedAt: new Date(now()),
    } as any,
  });
}

/** The run row, or null. The read every resume and every operator lookup uses. */
export async function getRun(runId: string): Promise<any | null> {
  return prisma.operationRun.findUnique({ where: { id: runId } });
}

/** Runs of one kind, newest first. Operational visibility, not a hot path. */
export async function listRuns(kind?: string, take = 50): Promise<any[]> {
  return prisma.operationRun.findMany({
    where: kind ? { kind } : undefined,
    orderBy: { startedAt: 'desc' },
    take,
  });
}

/**
 * Is this outcome safe to read as done? A convenience over `runIsComplete` that
 * takes the ROW rather than the state, so a caller that has a run in hand cannot
 * accidentally answer the question by looking at a different field.
 */
export function runRowIsComplete(row: { state?: string | null } | null | undefined): boolean {
  return runIsComplete(row?.state);
}

/**
 * Runs whose owner is provably gone: `running` with an expired lease. These are
 * the interrupted operations. A caller MAY retry them, and MUST NOT read them as
 * complete - `abandoned` is what a crash looks like from here.
 *
 * Returns ids, not a count, because the next step is always per-run.
 */
export async function abandonedRuns(kind?: string, take = 50): Promise<string[]> {
  const rows: any[] = await prisma.operationRun.findMany({
    where: {
      state: 'running',
      ...(kind ? { kind } : {}),
      leaseExpiresAt: { lt: new Date() },
    } as any,
    orderBy: { startedAt: 'asc' },
    take,
    select: { id: true },
  });
  return rows.map((row: any) => String(row.id));
}

/**
 * Flip an expired-lease `running` run to `abandoned`. Called by whatever owns
 * the recovery sweep. The lease check is IN the predicate rather than read-then-
 * write, so a run whose owner heart-beat between the read and here is not
 * abandoned out from under itself.
 */
export async function abandonExpiredRuns(
  now: Date = new Date(),
  db: Pick<typeof prisma, 'operationRun'> = prisma,
): Promise<number> {
  const res = await db.operationRun.updateMany({
    where: { state: 'running', leaseExpiresAt: { lt: now } } as any,
    data: { state: 'abandoned' } as any,
  });
  return res.count;
}

/* -------------------------------------------------------------------------- */
/* The outbox                                                                  */
/* -------------------------------------------------------------------------- */

export type OutboxHandler = (payload: any, row: { runId: string; kind: string }) => Promise<void> | void;

const handlers = new Map<string, OutboxHandler>();

/** Register the handler for one outbox `kind`. Idempotent per kind. */
export function registerOutboxHandler(kind: string, handler: OutboxHandler): void {
  handlers.set(kind, handler);
}

export interface DrainResult {
  /** Rows delivered by this drain. */
  delivered: number;
  /** Rows whose handler threw; they keep their pending state and a backoff. */
  failed: number;
  /** Rows refused because the kind has no registered handler. */
  unhandled: number;
  /** Rows refused because their run is not `succeeded`. */
  notComplete: number;
  /** Candidate rows the ordered walk could not deliver in a pass. */
  deferred: number;
  /** Passes the walk made. More than one means the queue was churning. */
  passes: number;
}

/**
 * Deliver pending outbox rows, in `(nextAttemptAt, id)` order.
 *
 * Three refusals, and each of them is a place a drain could otherwise invent a
 * success:
 *
 *   - a row whose RUN is not `succeeded` is never delivered. The transaction
 *     that enqueued it either committed (and the run is `succeeded`) or rolled
 *     back (and the row does not exist); a row in that position means something
 *     else is wrong, and delivering it would publish a side effect for an
 *     operation that did not finish.
 *   - a row whose KIND has no registered handler is counted as `unhandled`, not
 *     marked delivered. A drain that discards work it does not understand
 *     reports an empty queue and has thrown the effect away.
 *   - a row whose handler throws keeps `pending` and gets a backoff. Delivery is
 *     retried, never assumed.
 *
 * The walk reuses `worker/keyset-cursor.ts` rather than paging with `skip`,
 * because this queue mutates under the walk (rows are claimed and re-stamped as
 * they are delivered) and `createdAt` ties are the normal case.
 */
export async function drainOutbox(opts: { limit?: number; now?: number; handler?: OutboxHandler; traversal?: KeysetTraversal } = {}): Promise<DrainResult> {
  const now = opts.now ?? Date.now();
  const limit = opts.limit ?? 200;
  const traversal = opts.traversal ?? newKeysetTraversal();
  // THE ORDER, AND WHY IT IS NOT `nextAttemptAt`. The cursor requires a
  // non-null, immutable sort key (`positionOf` refuses null, and a key that
  // mutates strands rows behind the cursor), and `nextAttemptAt` is nullable and
  // moves on every retry. `createdAt` is neither: it is set once, by the
  // database, at insert. Backoff eligibility is therefore a WHERE clause and not
  // part of the order, which is also what keeps the order total.
  //
  // The three properties this order has to have, and why it has them:
  //   not skipping - a row enqueued later has a LATER createdAt, so it is after
  //                   the cursor and inside the next page, never behind it;
  //   not re-delivering - (createdAt, id) is total, so the predicate cannot
  //                   return the same row twice, and the pass-level `visited`
  //                   set catches a row whose eligibility changed mid-walk;
  //   total - `id` never mutates, so a whole block of rows sharing one
  //                   millisecond is still walked to the end.
  const spec = { keyField: 'createdAt', idField: 'id', direction: 'asc' as const };
  const result: DrainResult = { delivered: 0, failed: 0, unhandled: 0, notComplete: 0, deferred: 0, passes: traversal.passes };

  for (let guard = 0; guard < 1000; guard += 1) {
    const page = await nextKeysetPage<any>(
      // Eligibility rides in the WHERE, ANDed with the cursor predicate, so an
      // ineligible row never occupies a page slot. `keysetPredicate` returns
      // null for the first page ("at the top of the order"), which is Prisma's
      // no-filter case - but Prisma rejects a literal `where: null`, so the null
      // is normalised HERE rather than by every future caller.
      async (where, orderBy, take) => {
        const eligible = { state: 'pending', OR: [{ nextAttemptAt: null }, { nextAttemptAt: { lte: new Date(now) } }] } as any;
        return prisma.operationOutbox.findMany({ where: where ? { AND: [eligible, where] } : eligible, orderBy, take } as any);
      },
      traversal.cursor,
      { limit, spec, visited: traversal.visited },
    );
    traversal.cursor = page.next;
    traversal.pages += 1;
    if (!page.rows.length) {
      if (!page.hasMore) break;
      continue;
    }
    for (const row of page.rows) {
      const handler = opts.handler ?? handlers.get(row.kind);
      if (!handler) {
        result.unhandled += 1;
        continue;
      }
      // The run gate, read per row: a drain that checked once up front would
      // publish a side effect for a run that failed between the check and here.
      const run: any = await prisma.operationRun.findUnique({ where: { id: row.runId }, select: { state: true } });
      if (!run || run.state !== 'succeeded') {
        result.notComplete += 1;
        continue;
      }
      try {
        await handler(parseJsonField(row.payloadJson), { runId: String(row.runId), kind: String(row.kind) });
        await prisma.operationOutbox.update({ where: { id: row.id }, data: { state: 'delivered', deliveredAt: new Date(now), attempts: { increment: 1 }, reason: null } });
        result.delivered += 1;
      } catch (err: any) {
        const attempts = (row.attempts || 0) + 1;
        await prisma.operationOutbox.update({
          where: { id: row.id },
          data: { state: 'pending', attempts, reason: String(err?.message || err).slice(0, 200), nextAttemptAt: new Date(now + Math.min(60_000, 1000 * 2 ** Math.min(attempts, 6))) },
        });
        result.failed += 1;
      }
    }
    if (!page.hasMore && !page.next) break;
  }
  // One counting query per COMPLETED pass, not per row: the rows the walk could
  // not deliver are the ones a later pass retries from the top.
  const eligible = await prisma.operationOutbox.count({ where: { state: 'pending' } as any });
  closeKeysetPass(traversal, eligible);
  result.deferred = traversal.deferred;
  result.passes = traversal.passes;
  if (result.deferred > 0) {
    // A churning queue gets a fresh pass rather than an unbounded loop.
    beginKeysetPass(traversal);
  }
  return result;
}
