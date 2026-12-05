/**
 * THE WORKER REGISTRY — one place every background worker registers into, and
 * the one place `main.ts` drains.
 *
 * WHY THIS EXISTS. Workers self-schedule on import (main.ts side-effect
 * imports), and until now nothing owned their lifetime. `main.ts`'s shutdown
 * closed the HTTP server and called `prisma.$disconnect()` while every
 * worker's interval was still armed, so during the drain window (up to the 10s
 * force-exit timer, and longer when a long-polling agent socket holds
 * `server.close()` open) the pollers kept claiming and starting work that
 * `process.exit(0)` then killed mid-flight. Measured, in a real process with the
 * shipped workers and shortened intervals: 21 armed worker timer handles across
 * 11 self-scheduling workers, and 15 worker timer callbacks firing AFTER the
 * shutdown signal.
 *
 * NINE HAND-EDITED `clearInterval` CALLS IS NOT A FIX. It is nine chances to
 * forget one, and the omission is invisible until it bites in production at
 * 02:00. So the ownership is structural: a worker that wants a timer asks this
 * module for it, and a worker that wants to be drained registers here. The
 * enforcement is `worker-drain-e2e.test.ts`, which boots the real worker set in
 * a child process and requires that ZERO worker timer callbacks fire after
 * `shutdownWorkers()` — a new worker that reaches for a raw `setInterval`
 * instead of this module is caught by that assertion, not by a review.
 *
 * WHAT A REGISTRATION IS. Four separable concerns, deliberately not one
 * callback, because they happen in a fixed order and a single function cannot
 * express "before" and "after":
 *
 *   stop     — synchronous, first. Refuse NEW work. Nothing here may await:
 *              a worker's claim decision is a boolean it checks at the top of
 *              its tick, and a stop that took a round trip would leave a window
 *              where a tick has already decided to claim.
 *   drain    — awaited, bounded. Let in-flight work FINISH so its outcome is
 *              real. A drain that runs out of time is reported as undrained
 *              (never as drained); the process still shuts down, and the
 *              worker's own recovery path (the ingest lease, the stranded-job
 *              sweep) is what makes the abandoned work safe to redo.
 *   release  — synchronous, after the drain. Drop cross-process claims so
 *              another owner can take the work over IMMEDIATELY instead of
 *              waiting out a lease TTL. See worker/ingest-lease.ts.
 *   timers   — cleared at the very end of the stop phase, so a tick that was
 *              already inside its body still reaches the drain phase instead of
 *              being orphaned by a `clearInterval` that never cancels it.
 *
 * ORDER. Drain runs in REVERSE registration order. Registration order is
 * import order in main.ts, which is dependency order (slaChecker, then the
 * ingest queue, then the sweepers, then the release watchers), so reverse order
 * stops the producers before the consumers.
 *
 * IDEMPOTENCE. `shutdownWorkers()` called twice returns the SAME promise and
 * re-runs nothing. `process.on('SIGTERM')` and `process.on('SIGINT')` can both
 * fire (a terminal sends SIGINT after SIGTERM; a container runtime sends
 * SIGTERM twice), and a second pass over a half-drained registry would
 * double-release leases and re-report workers that already drained.
 */
import { setTimeout as delay } from 'node:timers/promises';
import { recordWorkerTick, workerLagSeconds } from '../lib/metrics.js';

/** Timers a worker armed through this module. `clear()` is idempotent. */
export interface WorkerTimerHandle {
  clear(): void;
  /** Live handles still armed. Non-zero after `clear()` is a leak, not a style. */
  armed(): number;
}

export interface WorkerRegistration {
  /** Unique. A duplicate or empty name THROWS: a shadowed registration is
   *  a worker that silently escapes the drain sequence. */
  name: string;
  /** Synchronous. Refuse new work. Must not throw; a throw is recorded. */
  stop?: () => void;
  /** Awaited, bounded by `shutdownWorkers({ timeoutMs })`. */
  drain?: () => Promise<void>;
  /** Drop cross-process claims after the drain. */
  release?: () => void;
  /** Timers obtained from `scheduleWorkerTick`. */
  timers?: WorkerTimerHandle;
  /** Expected repeat cadence, when the worker owns a raw timer instead of `scheduleWorkerTick`. */
  intervalMs?: number;
}

export interface WorkerSnapshot {
  name: string;
  runs: number;
  failures: number;
  intervalMs: number | null;
  lastTickAt: string | null;
  lastSuccessAt: string | null;
  lastDurationSeconds: number | null;
  lagSeconds: number | null;
  freshness: 'fresh' | 'stale' | 'never';
}

interface WorkerTelemetry {
  runs: number;
  failures: number;
  intervalMs: number | null;
  lastTickMs: number | null;
  lastSuccessMs: number | null;
  lastDurationMs: number | null;
}

export interface ShutdownReport {
  /** Names whose `stop()` ran, in the order it ran. */
  stopped: string[];
  /** Names whose `drain()` resolved. */
  drained: string[];
  /**
   * Names whose `drain()` did NOT resolve inside the budget. Reported, never
   * folded into `drained`: a worker that never finished is not a worker that
   * finished, and the whole point is that a report of completed work means the
   * work happened.
   */
  undrained: string[];
  /** Names whose timers were cleared. */
  clearedTimers: string[];
  /** `stop()`/`release()` threw, or a duplicate/unknown name was hit. */
  errors: string[];
}

interface Entry {
  name: string;
  reg: WorkerRegistration;
  stopFailed: boolean;
}

const entries: Entry[] = [];
const byName = new Map<string, Entry>();
const telemetry = new Map<string, WorkerTelemetry>();

function statsFor(name: string): WorkerTelemetry {
  let stats = telemetry.get(name);
  if (!stats) {
    stats = { runs: 0, failures: 0, intervalMs: null, lastTickMs: null, lastSuccessMs: null, lastDurationMs: null };
    telemetry.set(name, stats);
  }
  return stats;
}

let stopping = false;
let shutdownPromise: Promise<ShutdownReport> | null = null;

/** True from the first moment of shutdown, for the rest of the process. */
export function isShuttingDown(): boolean {
  return stopping;
}

/** Registration order — the dependency order main.ts imports in. */
export function registeredWorkers(): string[] {
  return entries.map((e) => e.name);
}

/**
 * Register a worker. Throws on a duplicate or empty name: two registrations
 * under one name means one of them never gets drained, and a silent shadow is
 * exactly the failure this module exists to make impossible.
 */
export function registerWorker(reg: WorkerRegistration): void {
  const name = String(reg?.name || '').trim();
  if (!name) throw new Error('registerWorker: a worker must name itself');
  if (byName.has(name)) {
    throw new Error(`registerWorker: "${name}" is already registered — a shadowed registration never drains`);
  }
  const entry: Entry = { name, reg: { ...reg, name }, stopFailed: false };
  entries.push(entry);
  byName.set(name, entry);
  if (reg.intervalMs != null && Number.isFinite(reg.intervalMs) && reg.intervalMs > 0) {
    statsFor(name).intervalMs = reg.intervalMs;
  }
}

/** Test-only: forget every registration so a suite can start clean. */
export function __resetWorkerRegistryForTests(): void {
  entries.length = 0;
  byName.clear();
  telemetry.clear();
  stopping = false;
  shutdownPromise = null;
}

export interface ScheduleOptions {
  /** Delay before the FIRST tick. `0`/omitted means no first-run timer. */
  firstDelayMs?: number;
  /** Repeat period. Omit for a one-shot. */
  intervalMs?: number;
  /** `unref()` the handles (a shutdown timer must never hold the process open). */
  unref?: boolean;
}

/**
 * Arm a worker's timers THROUGH the registry, so they are cleared by
 * `shutdownWorkers()` and are visible to the drain test.
 *
 * A worker that calls the global `setInterval` is not stopped by shutdown and
 * is reported by name in `worker-drain-e2e.test.ts` as a callback that fired
 * after shutdown. That is the mechanism by which "adding a worker cannot
 * silently escape the sequence" is enforced rather than merely intended.
 */
export function scheduleWorkerTick(
  name: string,
  fn: () => unknown,
  opts: ScheduleOptions,
): WorkerTimerHandle {
  if (opts.intervalMs != null && Number.isFinite(opts.intervalMs) && opts.intervalMs > 0) {
    statsFor(name).intervalMs = opts.intervalMs;
  }
  const handles: any[] = [];
  if (opts.firstDelayMs != null) {
    const t = setTimeout(() => { void runSafely(name, fn); }, opts.firstDelayMs);
    if (opts.unref && typeof (t as any).unref === 'function') (t as any).unref();
    handles.push(t);
  }
  if (opts.intervalMs != null) {
    const iv = setInterval(() => { void runSafely(name, fn); }, opts.intervalMs);
    if (opts.unref && typeof (iv as any).unref === 'function') (iv as any).unref();
    handles.push(iv);
  }
  let cleared = false;
  return {
    clear() {
      if (cleared) return;
      cleared = true;
      for (const h of handles.splice(0)) {
        try { clearTimeout(h); } catch {}
        try { clearInterval(h); } catch {}
      }
    },
    armed() {
      return cleared ? 0 : handles.length;
    },
  };
}

/**
 * A tick must never take the process down. A worker whose body rejects gets
 * its own log line and the interval keeps running; an unhandled rejection here
 * would be caught by the process-level handler in main.ts, which after P1
 * Task 15 only exits for named boot/trust refusals — so a rejected tick would
 * otherwise be a silent stall.
 */
async function runSafely(name: string, fn: () => unknown): Promise<void> {
  try {
    await runWorkerTick(name, fn);
  } catch (e) {
    console.warn(`[worker:${name}] tick failed`, String((e as any)?.message || e).slice(0, 200));
  }
}

/** One observed execution. The original rejection is re-thrown for the caller's existing safety boundary. */
export async function runWorkerTick<T>(name: string, fn: () => T | Promise<T>): Promise<T> {
  const startedAt = performance.now();
  try {
    const result = await fn();
    const durationMs = Math.max(0, performance.now() - startedAt);
    const finishedAt = Date.now();
    const stats = statsFor(name);
    stats.runs++;
    stats.lastTickMs = finishedAt;
    stats.lastSuccessMs = finishedAt;
    stats.lastDurationMs = durationMs;
    recordWorkerTick(name, durationMs, true, finishedAt);
    return result;
  } catch (error) {
    const durationMs = Math.max(0, performance.now() - startedAt);
    const finishedAt = Date.now();
    const stats = statsFor(name);
    stats.runs++;
    stats.failures++;
    stats.lastTickMs = finishedAt;
    stats.lastDurationMs = durationMs;
    recordWorkerTick(name, durationMs, false, finishedAt);
    throw error;
  }
}

/** Registered-worker truth only. Hidden timers are reported separately by the status surface. */
export function workerSnapshots(now: number = Date.now()): WorkerSnapshot[] {
  const names = new Set([...entries.map((entry) => entry.name), ...telemetry.keys()]);
  return [...names].sort().map((name) => {
    const stats = statsFor(name);
    const lagMs = stats.lastTickMs == null ? null : Math.max(0, now - stats.lastTickMs);
    const lagSeconds = lagMs == null ? null : lagMs / 1000;
    const freshness = stats.lastTickMs == null ? 'never'
      : lagMs !== null && lagMs > Math.max(1_000, (stats.intervalMs ?? 15 * 60_000) * 2) ? 'stale' : 'fresh';
    if (lagSeconds != null) workerLagSeconds.set(lagSeconds, { worker: name });
    return {
      name,
      runs: stats.runs,
      failures: stats.failures,
      intervalMs: stats.intervalMs,
      lastTickAt: stats.lastTickMs == null ? null : new Date(stats.lastTickMs).toISOString(),
      lastSuccessAt: stats.lastSuccessMs == null ? null : new Date(stats.lastSuccessMs).toISOString(),
      lastDurationSeconds: stats.lastDurationMs == null ? null : stats.lastDurationMs / 1000,
      lagSeconds,
      freshness,
    };
  });
}

/** The default drain budget. Below the 10s force-exit timer in main.ts, so a
 *  drain that overruns is reported rather than truncated by a process exit. */
export const DEFAULT_DRAIN_TIMEOUT_MS = 8000;

export interface ShutdownOptions {
  timeoutMs?: number;
}

/**
 * Stop claiming, clear timers, drain in reverse registration order, then drop
 * cross-process claims. Idempotent: a second call returns the first call's
 * promise and runs nothing again.
 *
 * The returned report is the ONLY thing a caller may read as "the work
 * finished". `undrained` is a first-class outcome.
 */
export function shutdownWorkers(opts: ShutdownOptions = {}): Promise<ShutdownReport> {
  if (shutdownPromise) return shutdownPromise;
  stopping = true;
  const timeoutMs = Math.max(0, opts.timeoutMs ?? DEFAULT_DRAIN_TIMEOUT_MS);
  shutdownPromise = runShutdown(timeoutMs);
  return shutdownPromise;
}

async function runShutdown(timeoutMs: number): Promise<ShutdownReport> {
  const report: ShutdownReport = { stopped: [], drained: [], undrained: [], clearedTimers: [], errors: [] };
  const reverse = [...entries].reverse();

  // Phase 1 — stop, then clear timers. Both synchronous and both in reverse
  // order. Timers are cleared AFTER the stop hooks so a tick already inside
  // its body is not orphaned: it still reaches phase 2 and is drained.
  for (const e of reverse) {
    if (e.reg.stop) {
      try { e.reg.stop(); report.stopped.push(e.name); }
      catch (err) {
        e.stopFailed = true;
        report.errors.push(`stop ${e.name}: ${String((err as any)?.message || err).slice(0, 160)}`);
      }
    } else {
      report.stopped.push(e.name);
    }
  }
  for (const e of reverse) {
    if (!e.reg.timers) continue;
    try {
      e.reg.timers.clear();
      report.clearedTimers.push(e.name);
    } catch (err) {
      report.errors.push(`timers ${e.name}: ${String((err as any)?.message || err).slice(0, 160)}`);
    }
  }

  // Phase 2 — drain, bounded. `Promise.race` against a real timer rather than a
  // count of microtasks: a drain that awaits I/O is exactly the case the bound
  // exists for, and a drain that never settles must not hang shutdown.
  const drains = reverse.filter((e) => typeof e.reg.drain === 'function');
  for (const e of drains) {
    const p: Promise<boolean> = (async () => {
      try { await e.reg.drain!(); return true; }
      catch (err) {
        report.errors.push(`drain ${e.name}: ${String((err as any)?.message || err).slice(0, 160)}`);
        return false;
      }
    })();
    // A zero budget must not leave a rejection unobserved.
    if (timeoutMs <= 0) { void p.catch(() => {}); report.undrained.push(e.name); continue; }
    let settled: boolean | null = null;
    try {
      settled = await Promise.race<boolean | null>([p, delay(timeoutMs).then(() => null)]);
    } catch {
      settled = false;
    }
    // `null` is the timeout: the drain did not settle in budget, which is a
    // distinct outcome from "drained" and is never reported as drained.
    if (settled === true) report.drained.push(e.name);
    else report.undrained.push(e.name);
  }

  // Phase 3 — release cross-process claims. After the drain, so a lease is
  // never dropped while its owner is still writing a terminal outcome.
  for (const e of reverse) {
    if (!e.reg.release) continue;
    try { e.reg.release(); }
    catch (err) { report.errors.push(`release ${e.name}: ${String((err as any)?.message || err).slice(0, 160)}`); }
  }
  return report;
}
