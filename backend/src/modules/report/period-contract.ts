/**
 * The report-period contract (P2 Task 14 / FE-022).
 *
 * ONE derivation of every period question the report module and the console ask:
 * which periods exist, what window a period names, which side of a cutoff a row
 * falls on, and which reported metrics the period is allowed to move. The prose
 * that a reader checks a new period against is
 * `docs/decisions/2026-09-25-report-period-contract.md`; this file is the
 * executable half of it, and the two are changed together.
 *
 * WHY THIS IS A MODULE AND NOT A LINE IN THE ROUTE. The route used to compute
 * a cutoff (`const days = period === '7d' ? 7 : period === '90d' ? 90 : 30`)
 * and then never use it, so `?period=7d` and `?period=90d` returned the same
 * all-time numbers while the console labelled them "Period 7d" and "Period
 * 90d". An unvalidated period was also PERSISTED verbatim, so
 * `POST /compliance/persist {"period":"banana"}` wrote a row labelled "banana"
 * holding 30-day metrics. A period that a caller can spell freely, that no
 * metric obeys, and that the client labels independently is not a period.
 *
 * The two rules that keep the console honest, and that this file exists to
 * make impossible to break in one place:
 *
 *   1. STOCKS DO NOT MOVE WITH THE PERIOD. "Open critical", "overdue", "hosts
 *      online", the CIS score — these describe the population AS OF the
 *      window's upper bound. Scoping them to a shorter window would understate
 *      the risk an operator is accountable for, so they are all-time and the
 *      console says so.
 *   2. FLOWS MOVE WITH THE PERIOD. "Introduced", "still active", "fixed",
 *      "tasks created" are placed in the window by a row timestamp, and they
 *      are the only numbers a period is allowed to change. The burndown is a
 *      third thing: its own fixed 28-day window (S1..S4), stated as such.
 *
 * Boundaries are half-open, `from <= observedAt < to`, in UTC, with `to` the
 * instant the request was served. Half-open matters: a row landing exactly on
 * the cutoff belongs to exactly one of two adjacent windows, never both and
 * never neither.
 */

import { FINDING_VERIFIED } from '../../lib/statuses.js';

/** Every period a report request may name. A new key must appear here. */
export const REPORT_PERIODS = ['7d', '30d', '90d', 'all'] as const;
export type ReportPeriod = (typeof REPORT_PERIODS)[number];

/** What a request with no `?period=` gets. */
export const DEFAULT_REPORT_PERIOD: ReportPeriod = '30d';

/** The only timezone a report window is expressed in. */
export const PERIOD_TIMEZONE = 'UTC';

/** The window's bound rule, stated as data so a response can carry it. */
export const PERIOD_BOUND = 'from<=observedAt<to' as const;

const PERIOD_DAYS: Readonly<Record<ReportPeriod, number | null>> = Object.freeze({
  '7d': 7,
  '30d': 30,
  '90d': 90,
  // `all` is a NAMED absence of a lower bound, not a synonym for the largest
  // finite window: its own `from` is null and no finite one may stand in for it.
  all: null,
});

const MS_PER_DAY = 86400000;

export type PeriodWindow = {
  period: ReportPeriod;
  /** null for `all` — an all-time window has no length. */
  days: number | null;
  /** null for `all`; the inclusive lower bound otherwise (ISO-8601 UTC). */
  from: string | null;
  /** The exclusive upper bound: the instant the request was served. */
  to: string;
  bound: typeof PERIOD_BOUND;
  timezone: typeof PERIOD_TIMEZONE;
  /** The operator-facing one-liner the console prints verbatim. */
  label: string;
};

export type ParsedPeriod =
  | { ok: true; period: ReportPeriod }
  | { ok: false; accepted: readonly ReportPeriod[]; received: string; error: string };

/**
 * The one period parser. `undefined`/`null`/absent means the documented
 * default; anything else must be spelled exactly as one of REPORT_PERIODS.
 * There is no coercion and no prefix matching: a period the client spelled
 * wrongly is refused rather than quietly answered with somebody else's window.
 */
export function parseReportPeriod(raw: unknown): ParsedPeriod {
  if (raw === undefined || raw === null || raw === '') {
    return { ok: true, period: DEFAULT_REPORT_PERIOD };
  }
  // A repeated `?period=a&period=b` arrives as an array, and a caller that sent
  // two different windows has not chosen one: it is refused, never reduced to
  // the first or the last.
  if (Array.isArray(raw)) {
    const received = raw.map((v) => String(v)).join(',');
    return {
      ok: false,
      accepted: REPORT_PERIODS,
      received,
      error: `Report period was given more than once ("${received}"), so no single window was chosen. Accepted periods: ${REPORT_PERIODS.join(', ')}.`,
    };
  }
  // Spelled exactly, with no trimming: a period is a key, and a key with
  // whitespace in it is a caller's bug worth a 400 rather than a guess.
  const value = String(raw);
  const match = REPORT_PERIODS.find((p) => p === value);
  if (match) return { ok: true, period: match };
  return {
    ok: false,
    accepted: REPORT_PERIODS,
    received: value,
    error: `Unknown report period "${value}". Accepted periods: ${REPORT_PERIODS.join(', ')}.`,
  };
}

/** The window a period names at a given instant. */
export function periodWindow(period: ReportPeriod, nowMs: number = Date.now()): PeriodWindow {
  const days = PERIOD_DAYS[period];
  if (days === undefined) {
    // Unreachable through parseReportPeriod; guarded so a direct caller cannot
    // get a window for a period nobody documented.
    throw new Error(`periodWindow: "${String(period)}" is not a documented report period`);
  }
  const toMs = Number.isFinite(nowMs) ? nowMs : Date.now();
  const to = new Date(toMs).toISOString();
  const from = days === null ? null : new Date(toMs - days * MS_PER_DAY).toISOString();
  const label = from === null
    ? `${period} · all time up to ${to} (${PERIOD_TIMEZONE})`
    : `${period} · ${from} → ${to} (${PERIOD_TIMEZONE}, [${PERIOD_BOUND}])`;
  return Object.freeze({ period, days, from, to, bound: PERIOD_BOUND, timezone: PERIOD_TIMEZONE, label });
}

/**
 * The same half-open rule as a Prisma range filter, so a count() and an
 * in-memory filter cannot disagree about the boundary. `null` = no lower bound
 * (`all`); the upper bound is always present, so a future-dated row is never
 * counted.
 */
export function windowPredicate(window: PeriodWindow): { gte?: Date; lt: Date } {
  const lt = new Date(window.to);
  return window.from === null ? { lt } : { gte: new Date(window.from), lt };
}

function toMs(value: unknown): number | null {
  if (value === null || value === undefined || value === '') return null;
  if (value instanceof Date) {
    const ms = value.getTime();
    return Number.isFinite(ms) ? ms : null;
  }
  const ms = new Date(value as string | number).getTime();
  return Number.isFinite(ms) ? ms : null;
}

/** `from <= observedAt < to`, on one instant. Unparseable/absent is NOT in. */
export function withinWindow(observedAt: unknown, window: PeriodWindow): boolean {
  const ms = toMs(observedAt);
  if (ms === null) return false;
  const from = window.from === null ? null : new Date(window.from).getTime();
  if (from !== null && ms < from) return false;
  return ms < new Date(window.to).getTime();
}

/* ------------------------------------------------------------------ *
 * The decidable core: which reported metrics a period may move
 * ------------------------------------------------------------------ */

export type MetricKind =
  /** The population as of `to`. Identical for 7d, 30d, 90d and all. */
  | 'stock'
  /** Placed in the window by a row timestamp. The period changes it. */
  | 'flow'
  /** Neither: a bounded sample of the most recent N rows, period-invariant. */
  | 'bounded';

/**
 * Every metric the report responses expose, classified. A metric that is not
 * in this table is a contract question, not a free choice: `metricKind`
 * answers `unknown` and the test fails, so a new number cannot ship
 * unclassified and quietly inherit a period label.
 */
export const PERIOD_METRIC_KINDS: Readonly<Record<string, MetricKind>> = Object.freeze({
  'devices.total': 'stock',
  'devices.online': 'stock',
  'devices.offline': 'stock',
  'devices.coverage': 'stock',

  // findings.total is the CAPPED slice and findings.fleet.* are the exact
  // population; both describe "what is on the fleet now", not a window.
  'findings.total': 'stock',
  'findings.critical': 'stock',
  'findings.kev': 'stock',
  'findings.overdue': 'stock',
  'findings.criticalOpen': 'stock',
  'findings.criticalFixed': 'stock',
  'findings.nonConformes': 'stock',
  'findings.fleet.total': 'stock',
  'findings.fleet.critical': 'stock',
  'findings.fleet.kev': 'stock',
  'findings.fleet.overdue': 'stock',

  'findings.introduced': 'flow',
  'findings.active': 'flow',
  'findings.fixedInWindow': 'flow',
  // The one flow whose window is NOT the requested one. It keeps its literal
  // 7-day meaning, which is why the period-scoped twin exists beside it.
  'findings.fixed7d': 'flow',

  'remediation.pendingApproval': 'stock',
  'remediation.scheduled': 'stock',
  'remediation.dispatched': 'stock',
  'remediation.success': 'stock',
  'remediation.failed': 'stock',
  'remediation.total': 'stock',
  'remediation.createdInWindow': 'flow',
  // A mean/ratio over every row on record, NOT over the window's rows. A
  // window-scoped MTTR would be a different metric and is deliberately absent
  // rather than silently reinterpreted.
  'remediation.mttrHours': 'stock',
  'remediation.detectionToCorrectionHours': 'stock',
  'remediation.playbookSuccessRate': 'stock',
  'remediation.autoRate': 'stock',
  'remediation.validationRate': 'stock',

  'compliance.cisScore': 'stock',
  'compliance.slaCompliance': 'stock',
  'compliance.conformite': 'stock',
  'compliance.nonConformes': 'stock',

  'riskScore': 'stock',
  'distribution.os': 'stock',
  'distribution.criticality': 'stock',
  'osSeverityMatrix': 'stock',

  // A read of the most recent 200 audit events, so it is a SAMPLE of recent
  // history — never "reappearances in the selected period".
  'findings.reappeared': 'bounded',
  // Its own fixed 28-day window, labelled S1..S4, independent of the period.
  'burndown': 'bounded',
});

export function metricKind(metricPath: string): MetricKind | 'unknown' {
  return PERIOD_METRIC_KINDS[metricPath] ?? 'unknown';
}

/* ------------------------------------------------------------------ *
 * The pure projection both the route and the tests read
 * ------------------------------------------------------------------ */

export type PeriodFindingRow = {
  firstSeen?: unknown;
  lastSeen?: unknown;
  status?: unknown;
};
export type PeriodTaskRow = { createdAt?: unknown };

export type PeriodProjection = {
  period: ReportPeriod;
  window: PeriodWindow;
  findings: {
    /** firstSeen inside the window. */
    introduced: number;
    /** lastSeen inside the window. */
    active: number;
    /** FINDING_VERIFIED with lastSeen inside the window. */
    fixedInWindow: number;
  };
  remediation: {
    /** createdAt inside the window. */
    createdInWindow: number;
  };
};

const VERIFIED = new Set<string>(FINDING_VERIFIED);

/**
 * `projectSummary(period, findings, { tasks, nowMs })` — the window arithmetic,
 * in one place, over rows already in memory.
 *
 * The route uses it for its in-memory fallback population, and the tests use
 * it directly on rows seeded on BOTH sides of each cutoff. The database path
 * asks the same question with `count()` + `windowPredicate()` instead of by
 * loading rows, because the loaded slice is capped and risk-ordered; both are
 * pinned to the same boundary behaviour by `period-contract.test.ts`.
 */
export function projectSummary(
  period: ReportPeriod,
  findings: readonly PeriodFindingRow[],
  options: { tasks?: readonly PeriodTaskRow[]; nowMs?: number } = {},
): PeriodProjection {
  const window = periodWindow(period, options.nowMs ?? Date.now());
  const introduced = findings.filter((f) => withinWindow(f?.firstSeen, window)).length;
  const active = findings.filter((f) => withinWindow(f?.lastSeen, window)).length;
  const fixedInWindow = findings.filter(
    (f) => typeof f?.status === 'string' && VERIFIED.has(f.status) && withinWindow(f.lastSeen, window),
  ).length;
  const createdInWindow = (options.tasks ?? []).filter((t) => withinWindow(t?.createdAt, window)).length;
  return { period, window, findings: { introduced, active, fixedInWindow }, remediation: { createdInWindow } };
}
