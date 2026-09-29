/**
 * AG-022: the durable command-ATTEMPT lease, and the ONE derivation of
 * "this task's outcome is still uncertain".
 *
 * WHAT THE DEFECT WAS. `CommandNonce` has been an append-only row per delivery
 * attempt all along (`attempt`, `state`, `consumedAt`, `expiresAt`), and
 * NOTHING read it as a lease. `collectCommands` selected every
 * `status: 'dispatched'` row on every heartbeat and re-signed it, so the same
 * task went back on the wire roughly every 30 seconds for as long as it stayed
 * `dispatched`. The only thing standing between that and a duplicated reboot /
 * uninstall / package removal was the AGENT's own process-local `seenSet`
 * (`agent/supervisor/main.go`), which dies with the process - so an agent
 * restart mid-task re-executed work the platform had already handed it, and the
 * platform had no way to know it had.
 *
 * THE FIX IS A LEASE, NOT A FLAG. An attempt row is OPEN (the work is out
 * there and its result has not been accepted) when all three hold:
 *
 *   1. its state is one the store considers a live delivery (`reserved` or
 *      `ready` - never `expired`),
 *   2. no result receipt consumed it (`consumedAt IS NULL`), and
 *   3. it is still inside its own validity window (`expiresAt > now`).
 *
 * Clause 3 is what keeps this from being a permanent freeze: an attempt the
 * platform is no longer willing to accept a result for cannot be "in flight",
 * so its lease is over and the task may be handed out again as attempt N+1.
 * The window is the same `expiresAt` the store already enforces when it
 * accepts a result, so the lease can never outlive the acceptance it protects.
 *
 * WHY THE SWEEPER NEEDS A DIFFERENT PREDICATE, AND IT IS NOT `attemptIsUnresolved`.
 * `worker/task-timeouts.ts` acts at `updatedAt + actionTimeoutMs(action)`
 * (10-75 minutes) while an attempt's window is minutes long, so by the time
 * the sweeper looks, every lease has already expired and asking about leases
 * there would be a predicate that can never be true - a guard that guards
 * nothing. What the sweeper needs is the durable fact that an attempt was
 * issued and no result was EVER accepted for it, paired with the liveness of
 * the device. That is `unresolvedAttemptCounts()` plus
 * `deviceInContactAt()` below, and it is a different question on purpose: "is a
 * second copy still forbidden?" rather than "is the first one still in its
 * window?".
 *
 * ONE DERIVATION, THREE CALLERS. This module exists because the answer is
 * needed by two files that must not disagree (the heartbeat's command
 * collection and the timeout sweeper). A restated predicate in either of them
 * is a second answer to the same question, which is the defect class this
 * repository keeps paying for.
 */
import { prisma as defaultPrisma } from '../../lib/prisma.js';

/**
 * The states in which a `CommandNonce` row is a DELIVERY that may still produce
 * a result. `expired` is deliberately excluded: the store refuses a result
 * against it, so it is not work in flight, it is a dead attempt.
 */
export const ATTEMPT_OPEN_STATES: ReadonlyArray<string> = ['reserved', 'ready'];

/** The projection every caller needs. Scalar columns only - no JSON text. */
export interface AttemptLease {
  taskId: string;
  deviceId: string;
  action: string;
  attempt: number;
  state: string;
  issuedAt: string;
  expiresAt: string;
}

export interface UnresolvedAttemptReport extends AttemptLease {
  /** Always `'attempt_open'`; present so the wire/log copy is self-describing. */
  reason: string;
}

type LeaseRow = {
  taskId: string;
  deviceId: string;
  action: string;
  attempt: number;
  state: string;
  issuedAt: Date | string;
  expiresAt: Date | string;
  consumedAt: Date | string | null;
};

function instant(value: Date | string | null | undefined): number {
  if (value instanceof Date) return value.getTime();
  if (typeof value === 'string' && value) return new Date(value).getTime();
  return NaN;
}

/**
 * THE predicate. Three clauses, all necessary:
 *
 *  - an open state, so an expired/burned attempt is not treated as in flight;
 *  - `consumedAt` empty, so a receipt that already landed does not freeze the
 *    task forever;
 *  - `expiresAt` in the future, so the lease ends exactly when the store stops
 *    accepting a result for it.
 */
export function attemptIsUnresolved(row: LeaseRow | null | undefined, nowMs: number): boolean {
  if (!row) return false;
  if (!ATTEMPT_OPEN_STATES.includes(String(row.state))) return false;
  if (row.consumedAt !== null && row.consumedAt !== undefined && row.consumedAt !== '') return false;
  const expires = instant(row.expiresAt);
  return Number.isFinite(expires) && expires > nowMs;
}

function toLease(row: LeaseRow): AttemptLease {
  return {
    taskId: String(row.taskId),
    deviceId: String(row.deviceId),
    action: String(row.action),
    attempt: Number(row.attempt),
    state: String(row.state),
    issuedAt: new Date(instant(row.issuedAt) || 0).toISOString(),
    expiresAt: new Date(instant(row.expiresAt) || 0).toISOString(),
  };
}

export type AttemptLeaseDb = any;

function dbFor(options?: { db?: AttemptLeaseDb } | AttemptLeaseDb): AttemptLeaseDb {
  const opts: any = options;
  if (opts && typeof opts === 'object' && 'db' in opts && opts.db) return opts.db;
  if (opts && typeof opts === 'object' && typeof opts.commandNonce === 'object') return opts;
  return defaultPrisma;
}

const LEASE_SELECT = {
  taskId: true,
  deviceId: true,
  action: true,
  attempt: true,
  state: true,
  issuedAt: true,
  expiresAt: true,
  consumedAt: true,
} as const;

/**
 * The open lease per task, for a batch of tasks, in ONE query.
 *
 * Indexed columns only (`taskId` is the leading column of
 * `CommandNonce @@index([taskId, deviceId, action])`); there is deliberately no
 * `contains` against `envelopeJson` anywhere here, which `lib/pg-parity.test.ts`
 * fails the build on and which matches nothing on a JSON text column anyway.
 *
 * When a task somehow carries more than one open attempt (only reachable if a
 * caller delivered twice inside one window) the LOWEST attempt wins: that is
 * the one whose outcome is genuinely uncertain, and it is the one a retry must
 * not race.
 */
export async function openAttemptLeases(
  taskIds: readonly string[],
  options: { db?: AttemptLeaseDb; now?: number } = {},
): Promise<Map<string, AttemptLease>> {
  const ids = Array.from(new Set(taskIds.map((id) => String(id || '')).filter((id) => id.length > 0)));
  const out = new Map<string, AttemptLease>();
  if (ids.length === 0) return out;
  const db = dbFor(options as any);
  const nowMs = Number.isFinite(options.now) ? Number(options.now) : Date.now();
  const rows: LeaseRow[] = await db.commandNonce.findMany({
    where: { taskId: { in: ids }, state: { in: [...ATTEMPT_OPEN_STATES] } },
    orderBy: [{ attempt: 'asc' }, { createdAt: 'asc' }],
    select: LEASE_SELECT,
  });
  for (const row of rows) {
    if (!attemptIsUnresolved(row, nowMs)) continue;
    const key = String(row.taskId);
    if (out.has(key)) continue; // ordered by attempt asc: the first one IS the oldest
    out.set(key, toLease(row));
  }
  return out;
}

/** The single-task form. Same predicate, same derivation - never a second copy. */
export async function openAttemptLease(
  taskId: string,
  options: { db?: AttemptLeaseDb; now?: number } = {},
): Promise<AttemptLease | null> {
  const map = await openAttemptLeases([taskId], options);
  return map.get(String(taskId)) ?? null;
}

/**
 * How many attempts a task ever burned whose result was NEVER accepted.
 *
 * This is the sweeper's half of AG-022 and it is deliberately WIDER than
 * `attemptIsUnresolved`: no state filter, no expiry filter. The question it
 * answers is "did this platform put work on the wire for this task and never
 * get an answer?", and that stays true after every lease has expired. A task
 * with a non-zero count here is a task whose outcome is UNCERTAIN, which is a
 * statement about history rather than about a window - and it is the thing the
 * timeout sweeper must not answer with a second, concurrent attempt.
 */
export async function unresolvedAttemptCounts(
  taskIds: readonly string[],
  options: { db?: AttemptLeaseDb } = {},
): Promise<Map<string, number>> {
  const ids = Array.from(new Set(taskIds.map((id) => String(id || '')).filter((id) => id.length > 0)));
  const out = new Map<string, number>();
  if (ids.length === 0) return out;
  const db = dbFor(options as any);
  const rows: Array<{ taskId: string; _count: { _all: number } }> = await db.commandNonce.groupBy({
    by: ['taskId'],
    where: { taskId: { in: ids }, consumedAt: null },
    _count: { _all: true },
  });
  for (const row of rows) {
    const n = Number(row?._count?._all || 0);
    if (n > 0) out.set(String(row.taskId), n);
  }
  return out;
}

/**
 * Whether a device was still in contact at `nowMs`.
 *
 * The sweeper needs a SECOND piece of evidence before it withholds a retry,
 * and liveness is it: "no result was ever accepted" is equally true of a device
 * that is mid-install and of one that was powered off an hour ago, and only one
 * of those is harmed by a concurrent retry. The window is the same 15 minutes
 * the auto-dispatch health gate uses (`modules/inventory/routes.ts`), so "in
 * contact" is one definition in this repository rather than two.
 */
export const DEVICE_CONTACT_WINDOW_MS = 15 * 60 * 1000;

export function deviceInContactAt(lastHeartbeat: Date | string | null | undefined, nowMs: number): boolean {
  const beat = instant(lastHeartbeat ?? null);
  if (!Number.isFinite(beat)) return false;
  const age = nowMs - beat;
  return age >= 0 && age <= DEVICE_CONTACT_WINDOW_MS;
}

/** Wire/log copy of a lease, self-describing so a reader never has to guess. */
export function describeLease(lease: AttemptLease): UnresolvedAttemptReport {
  return { ...lease, reason: 'attempt_open' };
}
