import { prisma, isDbAvailable } from '../lib/prisma.js';
import { getEpss } from '../modules/intel/epss.js';
import { registerWorker, scheduleWorkerTick } from './worker-registry.js';
import pino from 'pino';
const logger = pino({ level: process.env.LOG_LEVEL || 'info' });

// Daily EPSS backfill: scores vulnerabilities that have never been scored or
// whose score is older than 24h. Bounded per run (oldest-first) so a 40k-row
// vuln table refreshes incrementally without hammering api.first.org.
// getEpss never throws (stale-cache fallback), so one bad CVE can't stop the run.
const BATCH = Number(process.env.EPSS_REFRESH_BATCH || 500);

// P3: overlap guard. The daily interval makes overlap unlikely, but a slow
// run (500 sequential network+write iterations) overlapping the next tick
// would double-score rows and double-audit — same guard family as the other
// workers.
let epssRunning = false;

/**
 * P2 Task 24. Latched by the registry's stop hook, never cleared. Without it a
 * 24h tick that starts during the drain window keeps scoring and keeps
 * recomputing risk against a client that may already be disconnected.
 */
let shuttingDown = false;
/** Test-only reader; production has no way to clear the latch. */
export function epssRefreshShuttingDown(): boolean { return shuttingDown; }

export async function refreshEpssScores(): Promise<{ scored: number; failed: number; recomputed?: number; recomputeFailed?: number }> {
  if (shuttingDown) return { scored: 0, failed: 0, recomputed: 0, recomputeFailed: 0 };
  if (epssRunning) return { scored: 0, failed: 0 };
  epssRunning = true;
  try {
    return await refreshEpssScoresInner();
  } finally {
    epssRunning = false;
  }
}

async function refreshEpssScoresInner(): Promise<{ scored: number; failed: number; recomputed?: number; recomputeFailed?: number }> {
  let scored = 0, failed = 0;
  if (shuttingDown) return { scored, failed };
  if (!(await isDbAvailable())) return { scored, failed };
  const cutoff = new Date(Date.now() - 24 * 3600 * 1000);
  // Selectable = never stamped OR stamped over 24h ago. Round-5 C4: rows with
  // epss set but epssUpdatedAt NULL (legacy/frozen state - 1,895 rows) matched
  // NEITHER old arm (SQLite NULL<date is UNKNOWN), pinning stale exploit
  // probability into finding risk forever. Any null epssUpdatedAt is selectable.
  const rows: any[] = await prisma.vulnerability.findMany({
    where: { OR: [{ epssUpdatedAt: null }, { epssUpdatedAt: { lt: cutoff } }] },
    select: { id: true, cveId: true, epss: true },
    orderBy: [{ epssUpdatedAt: 'asc' }, { publishedAt: 'asc' }],
    take: BATCH,
  });
  const changedIds: string[] = [];
  for (const row of rows) {
    if (shuttingDown) break;
    try {
      const hit = await getEpss(row.cveId);
      if (hit) {
        const next = Math.max(0, Math.min(1, hit.score));
        await prisma.vulnerability.update({
          where: { id: row.id },
          data: { epss: next, epssUpdatedAt: new Date() },
        });
        if (row.epss !== next) changedIds.push(row.id);
        scored++;
      } else {
        // Stamp misses too: retry in 24h instead of hammering unscorable CVEs every run
        await prisma.vulnerability.update({ where: { id: row.id }, data: { epssUpdatedAt: new Date() } });
        failed++;
      }
    } catch {
      failed++;
    }
  }
  // EPSS moved -> refresh the mutable findings that scored from it (mirrors the
  // KEV-flip recompute; risk feeds SLA math, so stale exploit probability
  // silently mis-buckets deadlines).
  //
  // P2 Task 24: `recomputed` counts COMMITTED writes and `recomputeFailed`
  // counts writes that did not land. Both are returned on every path, because
  // a caller that cannot tell them apart can only trust the number that used to
  // be a lie. The pre-fix shape was
  //   `await prisma.finding.update(...).catch(() => {}); rc++;`
  // which reported every ATTEMPTED write as an applied one: measured against a
  // torn client, the finding's `riskScore` stayed at its old value while the
  // log read `{"recomputed":1,"msg":"EPSS refresh recompute applied"}`.
  let recomputed = 0;
  let recomputeFailed = 0;
  if (changedIds.length) {
    try {
      const { findingRiskFor, isDetectorVuln, RISK_RECOMPUTABLE_STATUSES } = await import('../lib/finding-risk.js');
      // Paged (no 3000-row cap): keyset walk id-asc (`id > lastId`, no
      // skip/take offsets for concurrent inserts to shift). Order is
      // cosmetic here; coverage is what matters.
      let lastId = '';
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
          if (shuttingDown) return { scored, failed, recomputed, recomputeFailed };
          if (isDetectorVuln(f.vulnerability)) continue;
          const { riskScore, slaDue } = findingRiskFor(f.vulnerability, f.device);
          if (f.riskScore === riskScore) continue;
          try {
            await prisma.finding.update({ where: { id: f.id }, data: { riskScore, slaDue } });
            recomputed++;
          } catch {
            recomputeFailed++;
          }
        }
        if (affected.length < 500) break;
      }
      if (recomputed || recomputeFailed) {
        logger.info({ recomputed, recomputeFailed }, 'EPSS refresh recompute applied');
      }
    } catch (e) {
      logger.warn({ err: String(e).slice(0, 150) }, 'EPSS refresh recompute failed');
    }
  }
  if (scored || failed) logger.info({ scored, failed }, 'EPSS refresh completed');
  return { scored, failed, recomputed, recomputeFailed };
}

// If run as worker cron, interval from env (default: every 24h, first run after 60s).
// Never self-schedules under NODE_ENV=test: importing main.ts in vitest would
// otherwise cause live egress to api.first.org + DB writes from test workers
// (every other worker has this guard; EPSS was the one exception).
//
// P2 Task 24: armed through the worker registry. This is the one worker whose
// tick makes live network egress, so it is also the one where a tick that
// starts during the drain window can be cut off mid-`fetch` and land its
// scoring writes against a client that has already been disconnected — the
// state in which the recompute arm used to log work it had not done.
if (process.env.NODE_ENV !== 'test' && (process.env.EPSS_REFRESH_INTERVAL_MS || process.env.EPSS_REFRESH !== 'off')) {
  const ms = parseInt(process.env.EPSS_REFRESH_INTERVAL_MS || '', 10) || 24 * 3600 * 1000;
  registerWorker({
    name: 'epss-refresh',
    stop: () => { shuttingDown = true; },
    timers: scheduleWorkerTick('epss-refresh', () => refreshEpssScores(), {
      firstDelayMs: 60 * 1000,
      intervalMs: ms,
    }),
  });
  logger.info(`EPSS refresh scheduled every ${ms}ms`);
}
