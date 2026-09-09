import { prisma, isDbAvailable } from '../lib/prisma.js';
import { getEpss } from '../modules/intel/epss.js';
import pino from 'pino';
const logger = pino({ level: process.env.LOG_LEVEL || 'info' });

// Daily EPSS backfill: scores vulnerabilities that have never been scored or
// whose score is older than 24h. Bounded per run (oldest-first) so a 40k-row
// vuln table refreshes incrementally without hammering api.first.org.
// getEpss never throws (stale-cache fallback), so one bad CVE can't stop the run.
const BATCH = Number(process.env.EPSS_REFRESH_BATCH || 500);

export async function refreshEpssScores(): Promise<{ scored: number; failed: number }> {
  let scored = 0, failed = 0;
  if (!(await isDbAvailable())) return { scored, failed };
  const cutoff = new Date(Date.now() - 24 * 3600 * 1000);
  // Selectable = never attempted (both null) OR attempted over 24h ago.
  // (SQLite NULL < cutoff is UNKNOWN, never true — hence the explicit branch.)
  const rows: any[] = await prisma.vulnerability.findMany({
    where: { OR: [{ epss: null, epssUpdatedAt: null }, { epssUpdatedAt: { lt: cutoff } }] },
    select: { id: true, cveId: true },
    orderBy: { epssUpdatedAt: 'asc' },
    take: BATCH,
  });
  for (const row of rows) {
    try {
      const hit = await getEpss(row.cveId);
      if (hit) {
        await prisma.vulnerability.update({
          where: { id: row.id },
          data: { epss: Math.max(0, Math.min(1, hit.score)), epssUpdatedAt: new Date() },
        });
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
  if (scored || failed) logger.info({ scored, failed }, 'EPSS refresh completed');
  return { scored, failed };
}

// If run as worker cron, interval from env (default: every 24h, first run after 60s)
if (process.env.EPSS_REFRESH_INTERVAL_MS || process.env.EPSS_REFRESH !== 'off') {
  const ms = parseInt(process.env.EPSS_REFRESH_INTERVAL_MS || '', 10) || 24 * 3600 * 1000;
  setTimeout(() => refreshEpssScores().catch((e) => logger.error(e)), 60 * 1000);
  setInterval(() => refreshEpssScores().catch((e) => logger.error(e)), ms);
  logger.info(`EPSS refresh scheduled every ${ms}ms`);
}
