// Posture stuck-dispatch sweeper + audit retention. Self-scheduled on import
// like the other workers (main.ts side-effect import; another agent wires it).
//
//  1. Stuck dispatch: sweepPostureStuck() (posture module) re-arms
//     'dispatched' remediations older than 24h to 'approved' (fails them at
//     5 unanswered attempts) and expires never-collected audit requests.
//  2. Retention: PostureAudit rows older than 90 days are deleted EXCEPT the
//     latest audit per device and audits referenced by
//     PostureRemediation.verifiedAuditId (verification evidence). Findings
//     cascade via FK (PostureFinding.audit onDelete Cascade); findings are
//     still deleted explicitly first so retention holds on stores without
//     cascade enforcement.
import { prisma, isDbAvailable } from '../lib/prisma.js';
import { sweepPostureStuck } from '../modules/posture/routes.js';
import { registerWorker, scheduleWorkerTick } from './worker-registry.js';

export const POSTURE_RETENTION_DAYS = 90;

/**
 * WK-014. THE OUTCOME IS NO LONGER A BARE COUNT.
 *
 * What this pass used to return was `{ auditsDeleted: 0 }`, produced by four
 * different `catch {}` arms, three of which mean "I did not finish". A retention
 * stage that threw on its first query and a fleet with nothing older than 90
 * days returned the IDENTICAL object, so the caller — `sweepPostureDaily()`, and
 * through it the operator reading the log line — could not tell "no evidence to
 * delete" from "the sweeper is broken". That is the absence class pointed at
 * itself: a verdict derived from something that did not happen.
 *
 * `failed` names the stage that did not complete, and `ok` is `false` whenever
 * one did. The counters keep their old meaning — they count COMMITTED work — so
 * this changes what the pass REPORTS, never what it deletes.
 */
export interface RetentionOutcome {
  auditsDeleted: number;
  /** False whenever any stage below did not complete. */
  ok: boolean;
  /** Stage names that threw, in the order they were reached. */
  failed: string[];
  /** The first failure's message, for the log line. */
  error: string | null;
}

const fail = (out: RetentionOutcome, stage: string, e: unknown) => {
  out.ok = false;
  out.failed.push(stage);
  if (out.error == null) out.error = String((e as any)?.message || e).slice(0, 200);
  console.warn(`[posture-sweep] stage ${stage} FAILED — ${out.error}`);
};

export async function sweepPostureRetention(now: number = Date.now()): Promise<RetentionOutcome> {
  const out: RetentionOutcome = { auditsDeleted: 0, ok: true, failed: [], error: null };
  try {
    if (!(await isDbAvailable())) {
      // A database that cannot be read is an outage, not an empty retention
      // window. Reporting it as "deleted 0" is the fabricated outcome.
      fail(out, 'retention.database', new Error('configured database did not answer'));
      return out;
    }
  } catch (e) { fail(out, 'retention.database', e); return out; }
  try {
    const cutoff = new Date(now - POSTURE_RETENTION_DAYS * 24 * 60 * 60 * 1000);
    // W4: keyset-paged walk ((createdAt, id) strictly increasing) with
    // per-page deletes. The old code accumulated the ENTIRE >90d audit table
    // in RAM before deleting anything (OOM on large fleets); deletes here
    // only remove rows behind the cursor while concurrent inserts land at
    // now() — outside the window — so pages neither skip nor repeat.
    // Exact latest-per-device via ONE grouped max (no 5k newest-window that
    // can miss a device's latest, no per-device fallback N+1): an old row
    // dies only if a STRICTLY newer audit exists for its device. Ties at the
    // max and unknown maxima are kept — never delete a latest.
    // (groupBy overloads reject the narrowed tuple on this generated client;
    // any-cast matches the repo's warn-by-design convention.)
    let referenced = new Set<string>();
    try {
      let lastRefId = '';
      for (;;) {
        const refs: any[] = await prisma.postureRemediation.findMany({
          where: { verifiedAuditId: { not: null }, ...(lastRefId ? { id: { gt: lastRefId } } : {}) },
          orderBy: { id: 'asc' },
          take: 1000,
          select: { id: true, verifiedAuditId: true },
        });
        if (!refs.length) break;
        for (const r of refs) {
          if ((r as any)?.verifiedAuditId != null) referenced.add(String((r as any).verifiedAuditId));
          lastRefId = String((r as any)?.id || lastRefId);
        }
        if (refs.length < 1000) break;
      }
    } catch (e) {
      // An empty reference set is DANGEROUS here, not merely incomplete: the
      // per-row guard below treats "not referenced" as "safe to delete", so a
      // failure to read the references would delete verification evidence. The
      // deletion loop is therefore skipped entirely for this pass.
      fail(out, 'retention.references', e);
      console.warn('[posture-sweep] retention ABORTED — referenced-audit set is unknown, so nothing can be proven safe to delete');
      return out;
    }
    // A completed audit request also names its audit. Those rows are evidence
    // that the request was satisfied; deleting the audit behind the request
    // leaves a dangling `auditId` and loses the only proof it ran.
    try {
      let lastRequestId = '';
      for (;;) {
        const refs: any[] = await prisma.postureAuditRequest.findMany({
          where: { auditId: { not: null }, ...(lastRequestId ? { id: { gt: lastRequestId } } : {}) },
          orderBy: { id: 'asc' },
          take: 1000,
          select: { id: true, auditId: true },
        });
        if (!refs.length) break;
        for (const r of refs) {
          if (r?.auditId != null) referenced.add(String(r.auditId));
          lastRequestId = String(r?.id || lastRequestId);
        }
        if (refs.length < 1000) break;
      }
    } catch (e) {
      fail(out, 'retention.request-references', e);
      console.warn('[posture-sweep] retention ABORTED — request-referenced audits are unknown, so no row can be proven safe to delete');
      return out;
    }
    const maxByDevice = new Map<string, number>();
    try {
      const groups: any[] = await (prisma.postureAudit.groupBy as any)({ by: ['deviceId'], _max: { createdAt: true } });
      for (const g of groups) {
        const t = new Date(g?._max?.createdAt).getTime();
        if (Number.isFinite(t)) maxByDevice.set(String(g?.deviceId), t);
      }
    } catch (e) {
      // No maxima means EVERY row reads as "unknown max", and the guard keeps
      // unknown maxima — so this pass would delete nothing while reporting a
      // clean zero. Same fabricated outcome as a throw, different cause.
      fail(out, 'retention.latest-per-device', e);
      console.warn('[posture-sweep] retention ABORTED — per-device latest audit is unknown, so no row can be proven stale');
      return out;
    }
    let scanned = 0;
    let lastCreatedAt: Date | null = null;
    let lastId = '';
    for (;;) {
      const page: any[] = await prisma.postureAudit.findMany({
        where: {
          createdAt: { lt: cutoff },
          ...(lastCreatedAt
            ? { OR: [{ createdAt: { gt: lastCreatedAt } }, { createdAt: lastCreatedAt, id: { gt: lastId } }] }
            : {}),
        },
        orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
        take: 200,
        select: { id: true, deviceId: true, createdAt: true },
      });
      if (!page.length) break;
      scanned += page.length;
      for (const a of page) {
        try {
          if (referenced.has(String(a.id))) continue;
          const maxT = maxByDevice.get(String(a.deviceId));
          const rowT = new Date(a.createdAt).getTime();
          if (!(Number.isFinite(maxT) && Number.isFinite(rowT)) || rowT >= (maxT as number)) continue; // latest/tie/unknown — keep
          try { await prisma.postureFinding.deleteMany({ where: { auditId: a.id } }); } catch {}
          await prisma.postureAudit.delete({ where: { id: a.id } });
          out.auditsDeleted += 1;
        } catch {}
      }
      const last = page[page.length - 1];
      lastCreatedAt = new Date(last.createdAt);
      lastId = String(last.id);
      if (page.length < 200) break;
    }
    // The per-row `catch {}` above is DELIBERATE and is not a stage failure: it
    // skips one row that could not be deleted and the walk continues, which is
    // a partial result rather than an absent one. A throw that escapes the whole
    // walk is a different thing and is reported as one.
    console.log(`[posture-sweep] retention scanned=${scanned} deleted=${out.auditsDeleted} ok=${out.ok}`);
  } catch (e) {
    fail(out, 'retention.walk', e);
  }
  return out;
}

export interface DailyOutcome {
  redelivered: number;
  exhausted: number;
  expired: number;
  auditsDeleted: number;
  /** False when any stage below did not complete, or the pass was declined. */
  ok: boolean;
  /**
   * Names of the stages that did not complete. `stuck` is the posture module's
   * own sweep, which catches internally, so a `stuck` entry here means it threw
   * past its own handlers; `retention.*` names come from `RetentionOutcome`.
   */
  failed: string[];
  /**
   * Set when this pass REFUSED to start because another one already had it.
   * The old `setInterval` had no in-flight guard at all, so a daily pass that
   * ran longer than its 24h period, or an operator/test calling this while the
   * timer pass was active, ran the stuck-dispatch stage twice concurrently and
   * raced retention against a second pass's deletes.
   */
  declined: 'already-running' | null;
}

/** Process-local ownership of the daily pass. Set synchronously, cleared in a
 *  `finally`, so a pass that throws cannot wedge the worker permanently. */
let dailyRunning = false;
/** Test-only reader for the overlap latch. */
export function postureDailyRunning(): boolean { return dailyRunning; }

export async function sweepPostureDaily(now: number = Date.now()): Promise<DailyOutcome> {
  const out: DailyOutcome = { redelivered: 0, exhausted: 0, expired: 0, auditsDeleted: 0, ok: true, failed: [], declined: null };
  if (shuttingDown) return out;
  // Taken synchronously BEFORE the first await, so two callers cannot both
  // observe "not running" and proceed.
  if (dailyRunning) {
    out.ok = false;
    out.declined = 'already-running';
    out.failed.push('daily.overlap');
    console.warn('[posture-sweep] a daily pass is already in flight — this one declined rather than running a second');
    return out;
  }
  dailyRunning = true;
  try {
    try {
      const s = await sweepPostureStuck(now);
      out.redelivered = s.redelivered;
      out.exhausted = s.exhausted;
      out.expired = s.expired;
    } catch (e) {
      // The old `catch {}` here turned a thrown stage into three zeros, and the
      // caller could not tell that from "nothing was stuck".
      out.ok = false;
      out.failed.push('stuck');
      console.warn('[posture-sweep] stage stuck FAILED —', String((e as any)?.message || e).slice(0, 200));
    }
    if (shuttingDown) return out;
    try {
      const r = await sweepPostureRetention(now);
      out.auditsDeleted = r.auditsDeleted;
      if (!r.ok) {
        out.ok = false;
        for (const stage of r.failed) out.failed.push(stage);
      }
    } catch (e) {
      out.ok = false;
      out.failed.push('retention');
      console.warn('[posture-sweep] stage retention FAILED —', String((e as any)?.message || e).slice(0, 200));
    }
  } finally {
    dailyRunning = false;
  }
  return out;
}

// P2 Task 24: armed through the worker registry. `auditsDeleted` and
// `redelivered` are counts of COMMITTED work here (the counters sit after the
// awaited delete / re-arm, so a torn client leaves them at zero rather than
// inflated) — the latch is what stops the sweep from starting a new retention
// pass at all once the drain has begun, so a shutdown cannot half-delete a
// page of audits and then report nothing.
let shuttingDown = false;
/** Test-only reader; production has no way to clear the latch. */
export function postureSweepShuttingDown(): boolean { return shuttingDown; }

if (process.env.NODE_ENV !== 'test') {
  // WK-014: the interval fires regardless of whether the previous 24h pass
  // finished, so a pass longer than its period (or a manual trigger) used to
  // start a SECOND concurrent pass. `sweepPostureDaily` now owns the run and
  // declines the overlap; the log line below is what makes that decline
  // observable, because a silently-dropped pass is the same absence one level
  // down.
  const run = () => sweepPostureDaily().then(
    (r) => {
      console.log(`[posture-sweep] daily ok=${r.ok} redelivered=${r.redelivered} exhausted=${r.exhausted} expired=${r.expired} auditsDeleted=${r.auditsDeleted} declined=${r.declined ?? 'no'} failed=${r.failed.length ? r.failed.join(',') : 'none'}`);
    },
    (e) => { console.warn('[posture-sweep] sweep failed', String(e).slice(0, 200)); },
  );
  registerWorker({
    name: 'posture-sweep',
    stop: () => { shuttingDown = true; },
    timers: scheduleWorkerTick('posture-sweep', run, { firstDelayMs: 90 * 1000, intervalMs: 24 * 60 * 60 * 1000 }),
  });
}
