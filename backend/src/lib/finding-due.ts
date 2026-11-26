/**
 * ONE derivation for "when is this finding actually due?".
 *
 * A finding carries TWO clocks once it is on the CISA KEV list:
 *
 *   - `slaDue`         - the platform's own remediation window, derived from
 *                        `firstSeen` + the tenant's SLA policy.
 *   - `kevDueDate`     - the CISA-mandated remediation deadline, which is a
 *                        statement about the vulnerability, not about when we
 *                        happened to observe it.
 *
 * The two are independent, and the EARLIER one is the deadline that matters.
 * Before this module only `slaDue` drove overdue counts and the SLA sweep, so a
 * KEV whose CISA deadline had already passed was reported on-time for as long
 * as the internal window lasted (measured 2026-11-25: 250 KEV findings, several
 * with `kevDueDate` on 2026-11-10/12, `stats.overdue = 0` until 2026-12-01).
 * That is the one number an operator uses to decide what to patch first, and it
 * was answering a different question.
 *
 * Kept as a pure module (no prisma, no clock capture) so the backend, the SLA
 * worker and a test share one rule. SQL counts cannot call it, so the query
 * paths express the same union in `OR` form; those two expressions are kept
 * adjacent in `modules/vuln/routes.ts` and `modules/report/routes.ts` and are
 * covered by `finding-due.test.ts` plus the route suites.
 */

import { FINDING_SETTLED } from './statuses.js';

/** Which clock (or both) made a finding overdue. */
export type DueSource = 'sla' | 'kev' | 'both';

export interface DueBearingFinding {
  status?: string | null;
  slaDue?: Date | string | null;
  vulnerability?: {
    kev?: boolean | null;
    kevDueDate?: Date | string | null;
  } | null;
}

function toMs(value: Date | string | null | undefined): number | null {
  if (value == null || value === '') return null;
  const ms = value instanceof Date ? value.getTime() : new Date(value).getTime();
  return Number.isFinite(ms) ? ms : null;
}

/** The platform SLA instant, or null when the row has no SLA clock. */
export function slaDueMs(f: DueBearingFinding): number | null {
  return toMs(f?.slaDue);
}

/**
 * The CISA KEV instant, or null.
 *
 * Guarded on `kev: true` on purpose: `kevDueDate` is a vulnerability column, and
 * a stale date on a row whose KEV flag was withdrawn must not keep the finding
 * overdue after CISA removed it from the catalog.
 */
export function kevDueMs(f: DueBearingFinding): number | null {
  if (f?.vulnerability?.kev !== true) return null;
  return toMs(f.vulnerability.kevDueDate);
}

/** The earlier of the two clocks, or null when neither exists. */
export function effectiveDueMs(f: DueBearingFinding): number | null {
  const sla = slaDueMs(f);
  const kev = kevDueMs(f);
  if (sla === null) return kev;
  if (kev === null) return sla;
  return Math.min(sla, kev);
}

/** The earlier deadline as a Date (null when neither clock exists). */
export function effectiveDue(f: DueBearingFinding): Date | null {
  const ms = effectiveDueMs(f);
  return ms === null ? null : new Date(ms);
}

/**
 * Which deadline has passed, or null. Settled findings are never overdue, even
 * if their historical `slaDue`/`kevDueDate` is in the past - a fixed finding
 * cannot breach an SLA it already met.
 */
export function overdueSource(f: DueBearingFinding, now: number = Date.now()): DueSource | null {
  const status = String(f?.status ?? '');
  if (status && FINDING_SETTLED.includes(status)) return null;
  const sla = slaDueMs(f);
  const kev = kevDueMs(f);
  const slaPast = sla !== null && sla < now;
  const kevPast = kev !== null && kev < now;
  if (slaPast && kevPast) return 'both';
  if (kevPast) return 'kev';
  if (slaPast) return 'sla';
  return null;
}

/** True when either deadline has passed and the finding is not settled. */
export function findingOverdue(f: DueBearingFinding, now: number = Date.now()): boolean {
  return overdueSource(f, now) !== null;
}

/**
 * Prisma form of the SAME union, so a count can ask the question in SQL.
 *
 * Compose it with `AND` (never spread it into a `where` that already has an
 * `OR`, because the second `OR` key would replace the first):
 *
 *   prisma.finding.count({ where: { AND: [scopeWhere, overdueWhere(now)] } })
 *
 * `OR` is a predicate: a row matching both clocks is counted once.
 */
export function overdueWhere(now: Date): any {
  return {
    status: { notIn: [...FINDING_SETTLED] },
    OR: [
      { slaDue: { lt: now } },
      { vulnerability: { kev: true, kevDueDate: { lt: now } } },
    ],
  };
}

/**
 * A short operator-facing reason for the overdue badge, e.g.
 * "CISA KEV deadline 2026-11-10" or "SLA due 2026-12-01".
 */
export function dueLabel(f: DueBearingFinding): string | null {
  const sla = slaDueMs(f);
  const kev = kevDueMs(f);
  if (sla === null && kev === null) return null;
  if (kev !== null && (sla === null || kev <= sla)) {
    return `CISA KEV deadline ${new Date(kev).toISOString().slice(0, 10)}`;
  }
  return `SLA due ${new Date(sla as number).toISOString().slice(0, 10)}`;
}
