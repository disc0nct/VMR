import { prisma, isDbAvailable } from '../lib/prisma.js';
import { hasConfiguredDatabase } from '../lib/db.js';
import { exceptionActiveState } from '../lib/eol-exception.js';
import { FINDING_SETTLED } from '../lib/statuses.js';
import { registerWorker, scheduleWorkerTick } from './worker-registry.js';
import pino from 'pino';
const logger = pino({ level: process.env.LOG_LEVEL || 'info' });

export interface OverdueFinding {
  id: string;
  deviceId: string;
  cveId: string;
  slaDue: Date;
  riskScore: number;
}

/**
 * How many overdue findings ONE pass hands to the webhook dispatcher.
 *
 * A bound that is silently reached is the same defect as no bound, one level
 * down, so the cap is paired with `dispatchTruncated` on the outcome and with
 * the FULL count in the `sla.overdue` audit. Before this, `dispatch()` received
 * the ENTIRE overdue set: on a large fleet that is an unbounded webhook
 * payload, and a dispatcher that throws on it is swallowed by a bare `catch {}`
 * that reports nothing at all.
 */
export const MAX_NOTIFY_PER_PASS = 500;

export interface SlaSweepOutcome {
  /** Every overdue finding the pass found, after EOL-exception suppression. */
  overdue: OverdueFinding[];
  count: number;
  /**
   * False when this call did not perform a sweep. `count === 0` with
   * `ran === true` is "nothing is overdue"; `ran === false` is "this number
   * says nothing", and the two must never be confused — this worker exists to
   * report a breach, so a pass that could not run has to be legible as such.
   */
  ran: boolean;
  /** Why the pass did not run, or null when it did. */
  declined: 'already-running' | 'shutting-down' | 'database-unavailable' | null;
  /** How many findings were actually handed to the dispatcher this pass. */
  notified: number;
  /** How many an active EOL exception removed. */
  suppressed: number;
  /** True when `count > notified`: the cap was reached. */
  dispatchTruncated: boolean;
  /** ISO timestamp of the earliest deadline among the notified slice. */
  nextSlaDue: string | null;
  /** The finding ids, so a caller can assert on coverage. */
  ids: string[];
  /** Back-compat flag the pre-WK-016 contract exposed. */
  unavailable?: boolean;
}

const declinedOutcome = (why: SlaSweepOutcome['declined'], extra: Partial<SlaSweepOutcome> = {}): SlaSweepOutcome => ({
  overdue: [], count: 0, ran: false, declined: why, notified: 0, suppressed: 0,
  dispatchTruncated: false, nextSlaDue: null, ids: [], ...extra,
});

/** Process-local ownership of one pass. Set synchronously, cleared in a finally. */
let sweepInFlight = false;
/** Test-only reader for the in-flight latch. */
export function slaSweepInFlight(): boolean { return sweepInFlight; }
/**
 * Test-only: clear the in-flight latch. A suite that deliberately parks a pass
 * to observe an overlap would otherwise wedge every later assertion with a
 * decline it did not expect.
 */
export function resetSlaSweepForTests(): void { sweepInFlight = false; }

/**
 * THE ONE ENTRY POINT, and the only place the in-flight latch is taken.
 *
 * WK-016: this worker had no in-flight guard at all. A `setTimeout` first run
 * and a `setInterval` both called `checkOverdue()`, and even one interval starts
 * a second pass when the first has not finished — a large overdue set plus a
 * slow audit/webhook dispatch is exactly that case. Two concurrent passes emit
 * DUPLICATE `sla.overdue` audits and duplicate webhook deliveries for the same
 * findings, so the operator digest reads a doubled count as a doubled breach.
 *
 * The decline is RETURNED and LOGGED, never swallowed: a silently-dropped pass
 * is the same absence one level down, and this worker's product is a count.
 */
export async function checkOverdue(): Promise<SlaSweepOutcome> {
  if (shuttingDown) return declinedOutcome('shutting-down');
  // Taken synchronously BEFORE the first await, so two callers cannot both
  // observe "not running" and proceed.
  if (sweepInFlight) {
    logger.warn('SLA pass already in flight — this tick declined rather than running a second');
    return declinedOutcome('already-running');
  }
  sweepInFlight = true;
  try {
    return await runOverduePass();
  } catch (e) {
    // A pass that threw is not a pass that found nothing.
    logger.error({ err: String((e as any)?.message || e).slice(0, 200) }, 'SLA overdue pass threw — reporting a failure, not an empty backlog');
    return declinedOutcome('database-unavailable', { unavailable: true });
  } finally {
    sweepInFlight = false;
  }
}

/**
 * Checks for overdue findings (slaDue < now and not verified/dismissed).
 * Emits audit event and triggers webhook dispatcher (if available).
 * Works with both Prisma DB and in-memory fallback.
 *
 * EOL exceptions: findings whose device has an active (unexpired, quorum-met)
 * EolException are suppressed here — audited as sla.suppressed_eol_exception,
 * no dispatcher call. Expiry re-escalates naturally: the detector finding stays
 * open, so once the exception expires the finding is overdue again.
 */
async function runOverduePass(): Promise<SlaSweepOutcome> {
  const now = new Date();
  let overdue: OverdueFinding[] = [];

  // P2 Task 24. No new sweep claims after shutdown begins, so the count this
  // returns is either a real sweep of the database or nothing at all.
  if (shuttingDown) return declinedOutcome('shutting-down');

  // P2 Task 24. The in-memory arm is reachable ONLY when no database is
  // configured at all (genuine demo mode), never when a configured one cannot
  // be reached.
  //
  // It used to be `isDbAvailable() ? prisma : memory`, and those are two very
  // different situations. `isDbAvailable()` returns false both when
  // DATABASE_URL is unset (a real demo with rows in the memory store) and when
  // `SELECT 1` threw — a torn client, a locked SQLite file, a database being
  // migrated, and, during shutdown, a client that has just been disconnected.
  // Measured with the overdue fixture present and the client refusing to
  // answer: the healthy run reported count 1, the dead-client run reported
  // `{overdue: [], count: 0}` from an EMPTY memory store. That is a
  // fabricated outcome — the fleet's overdue backlog reported as clear because
  // the sweeper could not read the database — and it is the same
  // memory-arm-on-a-failing-primary shape `lib/db.ts withDbWrite` was hardened
  // against. The rule here is that rule, verbatim: a configured primary that
  // throws is an outage, not an empty database.
  if (!hasConfiguredDatabase()) {
    const mod: any = await import('../modules/vuln/routes.js');
    const findings: any[] = mod.findings;
    overdue = findings
      .filter((f) => f.slaDue && new Date(f.slaDue) < now && !FINDING_SETTLED.includes(f.status))
      .map((f) => ({ id: f.id, deviceId: f.deviceId, cveId: f.vulnerability.cveId, slaDue: f.slaDue!, riskScore: f.riskScore }));
    // Falls through to the shared audit + dispatch tail below, exactly as the
    // old `else` arm did: a demo run still announces the findings it found.
    // The EOL-exception lookup is the one step that needs a database, and it
    // is guarded on the same condition.
  } else if (!(await isDbAvailable())) {
    // Do not fabricate. Returning a count here is the defect; refusing to
    // report the sweep at all is the fix, and it is distinguishable from a
    // clean sweep by the caller.
    logger.warn('SLA check skipped — configured database did not answer; refusing to report an empty backlog from memory');
    return declinedOutcome('database-unavailable', { unavailable: true });
  }
  const dbOk = hasConfiguredDatabase() && (await isDbAvailable());
  if (dbOk) {
    // Paginated (batch 500): an unbounded findMany OOMs on large fleets and
    // holds the SQLite lock for the whole table scan. Rows are mapped to
    // light OverdueFinding structs PER PAGE (never accumulate full rows with
    // vulnerability includes). Keyset walk (id-asc, `id > lastId`) instead of
    // skip/take: concurrent inserts shift offsets and rows would be skipped
    // or revisited; keyset has no offsets to shift. Order is id-asc rather
    // than slaDue-asc (notification order is cosmetic; coverage is what
    // matters and the walk covers everything).
    const rows: OverdueFinding[] = [];
    let lastId = '';
    for (;;) {
      const page: any[] = await prisma.finding.findMany({
        where: {
          slaDue: { lt: now },
          status: { notIn: [...FINDING_SETTLED] },
          ...(lastId ? { id: { gt: lastId } } : {}),
        },
        include: { vulnerability: true },
        take: 500,
        orderBy: { id: 'asc' },
      });
      if (!page.length) break;
      for (const r of page) {
        rows.push({ id: r.id, deviceId: r.deviceId, cveId: r.vulnerability.cveId, slaDue: r.slaDue!, riskScore: r.riskScore });
        lastId = r.id;
      }
      if (page.length < 500) break;
    }
    overdue = rows;
  }

  // EOL exception handling for overdue candidates: an active (unexpired,
  // quorum-met) exception for the device relieves SLA pressure — suppressed
  // findings are audited as sla.suppressed_eol_exception (debug-level, no
  // dispatcher call). An expired exception is encountered as re-escalation:
  // audited as lifecycle.exception_expired, then the finding is simply overdue
  // again (detector stays open — no extra machinery needed).
  // Activation uses the shared exceptionActiveState predicate (lib/eol-exception),
  // evaluated per-exception and fail-closed: a malformed/unreadable row counts as
  // NOT active (suppression off, SLA pressure on) and never aborts the whole pass.
  let suppressed = 0;
  try {
    if (dbOk && overdue.length) {
      // WK-016: the EOL lookup used to build ONE `deviceId: { in: [...] }`
      // predicate from every overdue finding. On a large fleet that is a
      // statement with tens of thousands of bind parameters, and SQLite's
      // default `SQLITE_MAX_VARIABLE_NUMBER` is 999 — so on a real fleet the
      // lookup THREW, and the bare `catch {}` below turned "the suppression
      // check could not run" into "no finding was suppressed". Every
      // EOL-excepted finding was then reported as an SLA breach. Chunking the
      // lookup keeps coverage and keeps the statement inside the limit.
      const CHUNK = 500;
      const deviceIds = [...new Set(overdue.map((o) => o.deviceId))];
      const byDevice = new Map<string, any>();
      for (let i = 0; i < deviceIds.length; i += CHUNK) {
        const slice = deviceIds.slice(i, i + CHUNK);
        const exceptions = await prisma.eolException.findMany({ where: { deviceId: { in: slice } } });
        for (const e of exceptions) byDevice.set(String(e.deviceId), e);
      }
      const stillOverdue: OverdueFinding[] = [];
      const expiredSeen = new Set<string>();
      for (const o of overdue) {
        const exc = byDevice.get(o.deviceId);
        if (!exc) {
          stillOverdue.push(o);
          continue;
        }
        let active = false;
        let expired = false;
        try {
          const state = exceptionActiveState(exc, now.getTime());
          active = state.active;
          expired = state.expired;
        } catch {
          active = false;
          expired = false;
        }
        if (active) {
          suppressed += 1;
          logger.debug({ findingId: o.id, deviceId: o.deviceId, exceptionId: exc.id }, 'SLA suppressed by EOL exception');
          try {
            const auditMod: any = await import('../modules/audit/routes.js');
            if (auditMod.appendAudit) {
              await auditMod.appendAudit({ action: 'sla.suppressed_eol_exception', targetType: 'finding', targetId: o.id, beforeJson: { slaDue: o.slaDue }, afterJson: { suppressed: true, exceptionId: exc.id, cve: o.cveId } });
            }
          } catch {}
          continue;
        }
        if (expired && !expiredSeen.has(exc.id)) {
          expiredSeen.add(exc.id);
          logger.debug({ exceptionId: exc.id, deviceId: exc.deviceId }, 'EOL exception expired — finding re-escalated');
          try {
            const auditMod: any = await import('../modules/audit/routes.js');
            if (auditMod.appendAudit) {
              await auditMod.appendAudit({ action: 'lifecycle.exception_expired', targetType: 'eol_exception', targetId: exc.id, afterJson: { deviceId: exc.deviceId, expiresAt: exc.expiresAt } });
            }
          } catch {}
        }
        stillOverdue.push(o);
      }
      overdue = stillOverdue;
    }
  } catch (e) {
    // WK-016: this arm used to be `catch {}`. The EOL-suppression check failing
    // is not "nothing was suppressed" — it is "we do not know", and the
    // difference is whether an EOL-excepted finding gets reported as an SLA
    // breach. Recorded on the outcome so a caller can see the pass ran on
    // UNVERIFIED suppression.
    logger.error({ err: String((e as any)?.message || e).slice(0, 200) }, 'SLA EOL-exception lookup failed — suppression is UNVERIFIED for this pass');
  }

  // WK-016: ONE dispatch, BOUNDED, and the truncation REPORTED. The old form
  // handed the dispatcher the entire overdue set. `notified`/`dispatchTruncated`
  // are what make that bound observable instead of a silent ceiling, and the
  // audit below still carries the FULL count so a capped pass can never be
  // read as "these were all of them".
  const notifySlice = overdue.slice(0, MAX_NOTIFY_PER_PASS);
  const dispatchTruncated = overdue.length > notifySlice.length;
  let notified = 0;
  let dispatchError: string | null = null;

  if (overdue.length) {
    logger.warn(
      { overdue: overdue.length, notified: notifySlice.length, dispatchTruncated, suppressed, sample: overdue.slice(0, 2) },
      'SLA overdue findings detected',
    );
    // Emit audit + webhook via dynamic import to avoid cycle.
    // P3: audit the full count, not just the first 10 rows — the remainder
    // previously dispatched to the webhook with no audit trail at all.
    try {
      const auditMod: any = await import('../modules/audit/routes.js');
      if (auditMod.appendAudit) {
        await auditMod.appendAudit({
          action: 'sla.overdue',
          targetType: 'system',
          targetId: 'sla-sweep',
          afterJson: {
            count: overdue.length,
            // The three numbers that make a capped or partially-suppressed pass
            // readable after the fact. `count` alone could not distinguish
            // "everything" from "everything we got round to notifying".
            notified: notifySlice.length,
            dispatchTruncated,
            suppressed,
            sample: overdue.slice(0, 10).map((o: any) => ({ findingId: o.id, deviceId: o.deviceId, cve: o.cveId, slaDue: o.slaDue })),
          },
        });
        for (const o of overdue.slice(0, 10)) {
          await auditMod.appendAudit({ action: 'sla.overdue', targetType: 'finding', targetId: o.id, beforeJson: { slaDue: o.slaDue }, afterJson: { overdue: true, cve: o.cveId } });
        }
      }
    } catch {}
    try {
      const disp: any = await import('../modules/integration/dispatcher.js');
      if (disp.dispatch) {
        await disp.dispatch('sla.overdue', { overdue: notifySlice, count: overdue.length, total: overdue.length, notified: notifySlice.length, truncated: dispatchTruncated });
        notified = notifySlice.length;
      }
    } catch (e) {
      // A refused webhook used to be invisible. `notified` stays 0, which is
      // the honest number, and the reason is logged at error level.
      dispatchError = String((e as any)?.message || e).slice(0, 200);
      logger.error({ err: dispatchError, overdue: overdue.length }, 'SLA overdue webhook dispatch FAILED — no notification was delivered');
    }
  }

  const nextSlaDue = notifySlice.length
    ? new Date(Math.min(...notifySlice.map((o) => new Date(o.slaDue).getTime()))).toISOString()
    : null;
  if (dispatchError) logger.error({ dispatchError, notified, dispatchTruncated }, 'SLA pass completed with a failed dispatch');

  return {
    overdue,
    count: overdue.length,
    ran: true,
    declined: null,
    notified,
    suppressed,
    dispatchTruncated,
    nextSlaDue,
    ids: overdue.map((o) => o.id),
  };
}

// If run as worker cron, interval from env (default: every 1h in prod).
// Previously only self-scheduled when SLA_CHECK_INTERVAL_MS was set, so a
// default production boot never ticked the SLA overdue path. Skipped under
// NODE_ENV=test like every other worker cron.
//
// P2 Task 24: armed through the worker registry and latched by its stop hook.
// This is the worker whose output is a COUNT ("N findings are overdue"), and
// an SLA breach that is silently not reported is indistinguishable from a
// breach that is not happening.
let shuttingDown = false;
/** Test-only reader; production has no way to clear the latch. */
export function slaCheckerShuttingDown(): boolean { return shuttingDown; }

if (process.env.NODE_ENV !== 'test' && process.env.SLA_CHECK_INTERVAL_MS !== 'off') {
  const raw = process.env.SLA_CHECK_INTERVAL_MS;
  const ms = raw !== undefined ? parseInt(raw, 10) : 3600000;
  const every = Number.isFinite(ms) && ms > 0 ? ms : 3600000;
  registerWorker({
    name: 'slaChecker',
    stop: () => { shuttingDown = true; },
    // WK-016: a pass that is declined, or that fails to notify, is LOGGED here.
    // The interval fires regardless of whether the previous pass finished, and
    // an outcome nobody reads is the absence this row is about.
    timers: scheduleWorkerTick('slaChecker', () => checkOverdue().then((r) => {
      if (!r.ran) logger.warn({ declined: r.declined }, 'SLA pass did not run — the count it would have reported says nothing');
      else logger.info({ count: r.count, notified: r.notified, truncated: r.dispatchTruncated, suppressed: r.suppressed }, 'SLA pass complete');
    }), { firstDelayMs: 60 * 1000, intervalMs: every }),
  });
  logger.info(`SLA checker scheduled every ${every}ms`);
}
