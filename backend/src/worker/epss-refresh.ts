import { prisma, isDbAvailable } from '../lib/prisma.js';
import { getEpss } from '../modules/intel/epss.js';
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

export async function refreshEpssScores(): Promise<{ scored: number; failed: number }> {
  if (epssRunning) return { scored: 0, failed: 0 };
  epssRunning = true;
  try {
    return await refreshEpssScoresInner();
  } finally {
    epssRunning = false;
  }
}

async function refreshEpssScoresInner(): Promise<{ scored: number; failed: number }> {
  let scored = 0, failed = 0;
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
      logger.warn({ err: String(e).slice(0, 150) }, 'EPSS refresh recompute failed');
    }
  }
  if (scored || failed) logger.info({ scored, failed }, 'EPSS refresh completed');
  return { scored, failed };
}

// If run as worker cron, interval from env (default: every 24h, first run after 60s).
// Never self-schedules under NODE_ENV=test: importing main.ts in vitest would
// otherwise cause live egress to api.first.org + DB writes from test workers
// (every other worker has this guard; EPSS was the one exception).
if (process.env.NODE_ENV !== 'test' && (process.env.EPSS_REFRESH_INTERVAL_MS || process.env.EPSS_REFRESH !== 'off')) {
  const ms = parseInt(process.env.EPSS_REFRESH_INTERVAL_MS || '', 10) || 24 * 3600 * 1000;
  setTimeout(() => refreshEpssScores().catch((e) => logger.error(e)), 60 * 1000);
  setInterval(() => refreshEpssScores().catch((e) => logger.error(e)), ms);
  logger.info(`EPSS refresh scheduled every ${ms}ms`);
}
