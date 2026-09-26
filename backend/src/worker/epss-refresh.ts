import { prisma, isDbAvailable } from '../lib/prisma.js';
import {
  epssUpstreamStatus,
  isEpssUpstreamError,
  openEpssSession,
  type EpssSession,
  type EpssUpstreamStatus,
} from '../modules/intel/epss.js';
import { epssConfigFromEnv, parseEpssConfig, type EpssConfig } from './epss-config.js';
import pino from 'pino';
const logger = pino({ level: process.env.LOG_LEVEL || 'info' });

// Daily EPSS backfill: scores vulnerabilities that have never been scored or
// whose score is older than 24h. Bounded per run (oldest-first) so a 40k-row
// vuln table refreshes incrementally without hammering api.first.org.
//
// P2 Task 19 (WK-017) changed four things here, each of which used to be
// invisible from outside a log line:
//
//   1. `EPSS_REFRESH=off` is honoured everywhere - the exported refresh does
//      nothing when it is set, and no timer is armed. Before, the scheduling
//      condition was `EPSS_REFRESH_INTERVAL_MS || EPSS_REFRESH !== 'off'`, so a
//      set interval armed the timers over the top of the switch.
//   2. Every knob is parsed and bounded (worker/epss-config.ts). A batch of `0`
//      used to select nothing and still report success; an unbounded value went
//      straight into `take`.
//   3. A row that cannot be written is stamped with its RETRY SCHEDULE, not with
//      "now". Before, a failed row was left exactly as it was, so it was still
//      the oldest row and every later CVE waited behind it, forever.
//   4. An outage is not a score. A stale cached score used to be written back
//      and stamped as a fresh reading, so a FIRST.org outage pinned a stale
//      exploit probability in place for another 24h while the counter said
//      `scored`.
//
// A row is eligible when it has never been stamped or its stamp is older than
// the refresh window; a row whose stamp is in the FUTURE is in backoff and is
// skipped. Round-5 C4: rows with epss set but epssUpdatedAt NULL (legacy/frozen
// state - 1,895 rows) matched NEITHER old arm (SQLite NULL<date is UNKNOWN),
// pinning stale exploit probability into finding risk forever. Any null
// epssUpdatedAt is selectable.
const REFRESH_WINDOW_MS = 24 * 3600 * 1000;

// P3: overlap guard. The daily interval makes overlap unlikely, but a slow
// run (500 sequential network+write iterations) overlapping the next tick
// would double-score rows and double-audit — same guard family as the other
// workers.
let epssRunning = false;

/* ------------------------------------------------------------------------- *
 * Observable run state
 *
 * The pre-fix worker reported `{"scored":1,"failed":1}` at info level and
 * nothing else, which is how a partial failure survived in production unnoticed.
 * This is the same information a status surface can read, so "silent" stops
 * being the default.
 * ------------------------------------------------------------------------- */

export interface EpssRefreshStatus {
  enabled: boolean;
  lastRunAt: string | null;
  lastScored: number;
  lastMisses: number;
  lastErrors: number;
  lastDeferred: number;
  lastAttempts: number;
  /** Runs in a row that ended with at least one row error. */
  consecutiveFailedRuns: number;
  lastError: string | null;
  lastErrorAt: string | null;
  /** True when the last run could not be trusted to have refreshed what it selected. */
  degraded: boolean;
  configError: string | null;
  upstream: EpssUpstreamStatus;
}

const runState = {
  enabled: true,
  lastRunAt: null as string | null,
  lastScored: 0,
  lastMisses: 0,
  lastErrors: 0,
  lastDeferred: 0,
  lastAttempts: 0,
  consecutiveFailedRuns: 0,
  lastError: null as string | null,
  lastErrorAt: null as string | null,
  configError: null as string | null,
};

export function epssRefreshStatus(): EpssRefreshStatus {
  const upstream = epssUpstreamStatus();
  const lastRunFailed = runState.lastErrors > 0 || runState.consecutiveFailedRuns > 0;
  return {
    enabled: runState.enabled,
    lastRunAt: runState.lastRunAt,
    lastScored: runState.lastScored,
    lastMisses: runState.lastMisses,
    lastErrors: runState.lastErrors,
    lastDeferred: runState.lastDeferred,
    lastAttempts: runState.lastAttempts,
    consecutiveFailedRuns: runState.consecutiveFailedRuns,
    lastError: runState.lastError,
    lastErrorAt: runState.lastErrorAt,
    degraded: lastRunFailed || runState.configError !== null || upstream.knownDown,
    configError: runState.configError,
    upstream,
  };
}

/** Test/ops hook: forget the last run so a status assertion starts clean. */
export function __resetEpssRefreshForTests(): void {
  runState.enabled = true;
  runState.lastRunAt = null;
  runState.lastScored = 0;
  runState.lastMisses = 0;
  runState.lastErrors = 0;
  runState.lastDeferred = 0;
  runState.lastAttempts = 0;
  runState.consecutiveFailedRuns = 0;
  runState.lastError = null;
  runState.lastErrorAt = null;
  runState.configError = null;
}

function shortError(e: unknown): string {
  const text = e instanceof Error ? e.message : String(e);
  return text.slice(0, 200);
}

function recordConfigError(e: unknown): void {
  runState.configError = shortError(e);
  runState.enabled = false;
  logger.error({ err: runState.configError }, 'EPSS refresh refused to run: invalid configuration');
}

/* ------------------------------------------------------------------------- *
 * The batch seam
 * ------------------------------------------------------------------------- */

/** One row of work. State is updated in place; the caller persists it. */
export interface EpssRefreshRow {
  cve: string;
  /** Epoch ms before which this row must not be attempted. 0 = eligible now. */
  nextAttemptAt: number;
  backoffMs: number;
  failures: number;
}

export type EpssRowStatus = 'scored' | 'missed' | 'error';

export interface EpssRefreshOutcome {
  cve: string;
  status: EpssRowStatus;
  score: number | null;
  percentile: number | null;
  failures: number;
  backoffMs: number;
  nextAttemptAt: number;
  /** True when the failure was the dependency being down, not the row. */
  upstream: boolean;
  error: string | null;
}

export interface EpssRefreshSummary {
  scored: number;
  /** Rows that produced no score: misses + errors. Kept for existing callers. */
  failed: number;
  misses: number;
  errors: number;
  /** Rows skipped because their next attempt is still in the future. */
  deferred: number;
  attempts: number;
  selected: number;
  outcomes: EpssRefreshOutcome[];
  skipped?: 'disabled';
  configError?: string;
}

export interface RunEpssRefreshOptions {
  rows: EpssRefreshRow[];
  batch: number;
  cachePath: string;
  now?: () => Date;
  /**
   * Resolve a score for one CVE. Return a number (or `{score, percentile}`) for a
   * fresh reading, `null` when the API has no score published for it, and THROW
   * when the lookup could not be made - a throw is a failure that earns a backoff,
   * a `null` is an answer that does not.
   */
  fetchScore: (cve: string, session: EpssSession | null) => Promise<number | { score: number; percentile: number } | null>;
  /** Called once per attempted row, before the next row is attempted. */
  onProcessed?: (cve: string, outcome: EpssRefreshOutcome) => void | Promise<void>;
  backoffBaseMs?: number;
  backoffMaxMs?: number;
  /** Reuse an open session so a caller can read retry state from the same read. */
  session?: EpssSession | null;
}

function emptySummary(extra: Partial<EpssRefreshSummary> = {}): EpssRefreshSummary {
  return { scored: 0, failed: 0, misses: 0, errors: 0, deferred: 0, attempts: 0, selected: 0, outcomes: [], ...extra };
}

/** Exponential, capped, and measured from the LATEST failure. */
function backoffFor(failures: number, baseMs: number, maxMs: number): number {
  const exponent = Math.min(Math.max(failures - 1, 0), 30);
  return Math.min(maxMs, baseMs * 2 ** exponent);
}

function asScore(value: number | { score: number; percentile: number }): { score: number; percentile: number } {
  if (typeof value === 'number') return { score: value, percentile: value };
  return { score: value.score, percentile: value.percentile };
}

/**
 * Run one bounded EPSS pass.
 *
 * Selection is `nextAttemptAt <= now`, oldest retry schedule first, capped at
 * `batch` - so a row that keeps failing moves out of the way instead of
 * consuming the front of every future pass. The score cache is read once and
 * written once for the whole batch, never once per row.
 */
export async function runEpssRefresh(opts: RunEpssRefreshOptions): Promise<EpssRefreshSummary> {
  const { rows, fetchScore } = opts;
  // The same validation the scheduler uses: a batch that cannot be bounded is
  // refused here too, so no caller can reach the loop with zero or unbounded
  // work. `EPSS_REFRESH=off` does NOT apply at this level - this is the pass
  // itself, and the caller's decision to run it is not this function's to make.
  const limits = parseEpssConfig({
    enabled: true,
    batch: opts.batch,
    backoffBaseMs: opts.backoffBaseMs,
    backoffMaxMs: opts.backoffMaxMs,
  });
  const backoffBaseMs = limits.backoffBaseMs;
  const backoffMaxMs = limits.backoffMaxMs;
  const at = (opts.now ?? (() => new Date()))().getTime();

  const session = opts.session !== undefined ? opts.session : opts.cachePath ? await openEpssSession({ cachePath: opts.cachePath }) : null;
  const ownsSession = opts.session === undefined;

  const summary = emptySummary();
  const eligible = rows.filter((row) => (Number(row.nextAttemptAt) || 0) <= at);
  summary.deferred = rows.length - eligible.length;
  eligible.sort((a, b) => (Number(a.nextAttemptAt) || 0) - (Number(b.nextAttemptAt) || 0) || (a.cve < b.cve ? -1 : a.cve > b.cve ? 1 : 0));
  const selected = eligible.slice(0, limits.batch);
  summary.selected = selected.length;

  try {
    for (const row of selected) {
      summary.attempts += 1;
      let status: EpssRowStatus;
      let score: number | null = null;
      let percentile: number | null = null;
      let upstream = false;
      let error: string | null = null;
      try {
        const raw = await fetchScore(row.cve, session);
        if (raw === null || raw === undefined) {
          status = 'missed';
        } else {
          const parsed = asScore(raw);
          score = parsed.score;
          percentile = parsed.percentile;
          status = 'scored';
        }
      } catch (e) {
        status = 'error';
        upstream = isEpssUpstreamError(e);
        error = shortError(e);
      }

      if (status === 'scored') {
        row.failures = 0;
        row.backoffMs = 0;
        row.nextAttemptAt = 0;
        session?.record(row.cve, { score: score as number, percentile: percentile as number }, at);
      } else if (status === 'error') {
        row.failures = (Number(row.failures) || 0) + 1;
        row.backoffMs = backoffFor(row.failures, backoffBaseMs, backoffMaxMs);
        row.nextAttemptAt = at + row.backoffMs;
        session?.noteFailure(row.cve, row);
      }
      // A miss leaves the retry schedule alone: the API answered, the CVE simply
      // has no published score. The caller spaces the next attempt by stamping
      // the row, so a permanently unknown CVE is retried daily, not constantly.

      const outcome: EpssRefreshOutcome = {
        cve: row.cve,
        status,
        score,
        percentile,
        failures: Number(row.failures) || 0,
        backoffMs: Number(row.backoffMs) || 0,
        nextAttemptAt: Number(row.nextAttemptAt) || 0,
        upstream,
        error,
      };
      if (opts.onProcessed) {
        try {
          await opts.onProcessed(row.cve, outcome);
        } catch (e) {
          // A failed write is the row failing. Before this, a row whose database
          // update threw was recorded nowhere at all and came straight back
          // around on the next tick.
          outcome.status = 'error';
          outcome.upstream = false;
          outcome.error = shortError(e);
          outcome.failures = (Number(row.failures) || 0) + 1;
          outcome.backoffMs = backoffFor(outcome.failures, backoffBaseMs, backoffMaxMs);
          outcome.nextAttemptAt = at + outcome.backoffMs;
          row.failures = outcome.failures;
          row.backoffMs = outcome.backoffMs;
          row.nextAttemptAt = outcome.nextAttemptAt;
          session?.noteFailure(row.cve, row);
        }
      }
      if (outcome.status === 'scored') summary.scored += 1;
      else if (outcome.status === 'missed') summary.misses += 1;
      else summary.errors += 1;
      summary.outcomes.push(outcome);
    }
  } finally {
    if (ownsSession) {
      try {
        await session?.close();
      } catch (e) {
        logger.warn({ err: shortError(e) }, 'EPSS score cache write failed');
      }
    }
  }
  summary.failed = summary.misses + summary.errors;
  return summary;
}

/* ------------------------------------------------------------------------- *
 * The production worker
 * ------------------------------------------------------------------------- */

export async function refreshEpssScores(): Promise<EpssRefreshSummary> {
  if (epssRunning) return emptySummary();
  epssRunning = true;
  try {
    return await refreshEpssScoresInner();
  } finally {
    epssRunning = false;
  }
}

function recordRun(summary: EpssRefreshSummary): void {
  runState.lastRunAt = new Date().toISOString();
  runState.lastScored = summary.scored;
  runState.lastMisses = summary.misses;
  runState.lastErrors = summary.errors;
  runState.lastDeferred = summary.deferred;
  runState.lastAttempts = summary.attempts;
  if (summary.configError) {
    recordConfigError(summary.configError);
    return;
  }
  if (summary.errors > 0) {
    runState.consecutiveFailedRuns += 1;
    const failure = summary.outcomes.find((o) => o.status === 'error');
    runState.lastError = failure?.error ?? 'unknown EPSS refresh failure';
    runState.lastErrorAt = new Date().toISOString();
  } else {
    runState.consecutiveFailedRuns = 0;
    runState.lastError = null;
    runState.lastErrorAt = null;
  }
}

async function refreshEpssScoresInner(): Promise<EpssRefreshSummary> {
  let config: EpssConfig;
  try {
    config = epssConfigFromEnv(process.env);
    runState.configError = null;
    runState.enabled = config.enabled;
  } catch (e) {
    // Fail closed: an operator value we cannot bound means we do not know how
    // much work a tick is allowed to do, so the tick does not run.
    recordConfigError(e);
    return emptySummary({ configError: shortError(e) });
  }
  if (!config.enabled) {
    return emptySummary({ skipped: 'disabled' });
  }
  if (!(await isDbAvailable())) return emptySummary();

  const cutoff = new Date(Date.now() - REFRESH_WINDOW_MS);
  const rows: any[] = await prisma.vulnerability.findMany({
    where: { OR: [{ epssUpdatedAt: null }, { epssUpdatedAt: { lt: cutoff } }] },
    select: { id: true, cveId: true, epss: true, epssUpdatedAt: true },
    orderBy: [{ epssUpdatedAt: 'asc' }, { publishedAt: 'asc' }],
    take: config.batch,
  });

  const session = await openEpssSession({
    cachePath: config.cachePath,
    fetchTimeoutMs: config.fetchTimeoutMs,
    upstreamCooldownMs: config.upstreamCooldownMs,
    upstreamFailureThreshold: config.upstreamFailureThreshold,
    maxCacheEntries: config.maxCacheEntries,
  });
  const byCve = new Map(rows.map((row) => [row.cveId, row]));
  // Restore the durable retry schedule. The stamp below is the scheduling gate;
  // this is the fast gate, so a row whose write failed last time is not even
  // dialled for the rest of its backoff.
  const work: EpssRefreshRow[] = rows.map((row) => {
    const retry = session.retryState(row.cveId);
    return {
      cve: row.cveId,
      nextAttemptAt: retry.nextAttemptAt || 0,
      backoffMs: retry.backoffMs,
      failures: retry.failures,
    };
  });

  const changedIds: string[] = [];
  let summary: EpssRefreshSummary;
  try {
    summary = await runEpssRefresh({
      rows: work,
      batch: config.batch,
      cachePath: config.cachePath,
      backoffBaseMs: config.backoffBaseMs,
      backoffMaxMs: config.backoffMaxMs,
      session,
      fetchScore: async (cve) => {
        // Explicit on purpose: a stale cached score must come back as an
        // outage, not as a reading, or the outage is stamped as a fresh score.
        const answer = await session.getForRefresh(cve);
        return answer.kind === 'score' ? answer.value : null;
      },
      onProcessed: async (cve, outcome) => {
        const row = byCve.get(cve);
        if (!row) return;
        if (outcome.status === 'scored') {
          const next = Math.max(0, Math.min(1, outcome.score ?? 0));
          await prisma.vulnerability.update({ where: { id: row.id }, data: { epss: next, epssUpdatedAt: new Date() } });
          if (row.epss !== next) changedIds.push(row.id);
          return;
        }
        if (outcome.status === 'missed') {
          // Stamp misses too: retry in 24h instead of hammering unscorable CVEs every run.
          await prisma.vulnerability.update({ where: { id: row.id }, data: { epssUpdatedAt: new Date() } });
          return;
        }
        // Failure: stamp the RETRY SCHEDULE. The old row was left with whatever
        // stamp it had (nothing, on a thrown update), so it stayed the oldest
        // row in the table and every later CVE waited behind it.
        await prisma.vulnerability.update({
          where: { id: row.id },
          data: { epssUpdatedAt: new Date(outcome.nextAttemptAt || Date.now()) },
        });
      },
    });
  } finally {
    // One write for the whole batch, whether it scored, missed or failed.
    try {
      await session.close();
    } catch (e) {
      logger.warn({ err: shortError(e) }, 'EPSS score cache write failed');
    }
  }

  // EPSS moved -> refresh the mutable findings that scored from it (mirrors the
  // KEV-flip recompute; risk feeds SLA math, so stale exploit probability
  // silently mis-buckets deadlines).
  if (changedIds.length) {
    try {
      const { findingRiskFor, isDetectorVuln, RISK_RECOMPUTABLE_STATUSES } = await import('../lib/finding-risk.js');
      // Paged (no 3000-row cap): keyset walk id-asc (`id > lastId`, no
      // skip/take offsets for concurrent inserts to shift). Order is
      // cosmetic here; coverage is what matters.
      let lastId = '';
      let rc = 0;
      for (;;) {
        const affected: any[] = await prisma.finding.findMany({
          where: { vulnerabilityId: { in: changedIds }, status: { in: [...RISK_RECOMPUTABLE_STATUSES] }, ...(lastId ? { id: { gt: lastId } } : {}) },
          include: { vulnerability: true, device: true },
          take: 500,
          orderBy: { id: 'asc' },
        });
        if (!affected.length) break;
        for (const f of affected as any[]) {
          lastId = (f as any).id;
          if (isDetectorVuln(f.vulnerability)) continue;
          const { riskScore, slaDue } = findingRiskFor(f.vulnerability, f.device);
          if (f.riskScore === riskScore) continue;
          await prisma.finding.update({ where: { id: f.id }, data: { riskScore, slaDue } }).catch(() => {});
          rc++;
        }
        if (affected.length < 500) break;
      }
      if (rc) logger.info({ recomputed: rc }, 'EPSS refresh recompute applied');
    } catch (e) {
      logger.warn({ err: shortError(e) }, 'EPSS refresh recompute failed');
    }
  }

  recordRun(summary);
  const upstream = epssUpstreamStatus();
  const fields = {
    scored: summary.scored,
    misses: summary.misses,
    errors: summary.errors,
    deferred: summary.deferred,
    attempts: summary.attempts,
    batch: config.batch,
    upstreamOpen: upstream.knownDown,
    upstreamSuppressed: upstream.suppressedFetches,
  };
  if (summary.errors) {
    // A partial failure used to be one info line saying "completed". A run that
    // could not refresh what it selected is a fault, and it escalates: the third
    // consecutive one is an error, because at that point it is not a blip.
    const detail = { ...fields, consecutiveFailedRuns: runState.consecutiveFailedRuns, err: runState.lastError };
    if (runState.consecutiveFailedRuns >= 3) logger.error(detail, 'EPSS refresh reported row failures');
    else logger.warn(detail, 'EPSS refresh reported row failures');
  } else if (summary.scored || summary.misses) {
    logger.info(fields, 'EPSS refresh completed');
  }
  return summary;
}

// If run as worker cron, interval from env (default: every 24h, first run after
// 60s). `EPSS_REFRESH=off` wins over an interval: an operator who switches the
// worker off must not have it armed by a stale interval setting.
// Never self-schedules under NODE_ENV=test: importing main.ts in vitest would
// otherwise cause live egress to api.first.org + DB writes from test workers
// (every other worker has this guard; EPSS was the one exception).
if (process.env.NODE_ENV !== 'test') {
  let scheduleConfig: EpssConfig | null = null;
  try {
    scheduleConfig = epssConfigFromEnv(process.env);
  } catch (e) {
    recordConfigError(e);
  }
  if (scheduleConfig?.enabled) {
    const ms = scheduleConfig.intervalMs;
    setTimeout(() => refreshEpssScores().catch((e) => logger.error(e)), 60 * 1000);
    setInterval(() => refreshEpssScores().catch((e) => logger.error(e)), ms);
    logger.info(
      { intervalMs: ms, batch: scheduleConfig.batch, fetchTimeoutMs: scheduleConfig.fetchTimeoutMs },
      `EPSS refresh scheduled every ${ms}ms`,
    );
  } else if (scheduleConfig) {
    logger.info('EPSS refresh disabled (EPSS_REFRESH=off)');
  }
}
