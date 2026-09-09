import { describe, it, expect, vi, beforeEach } from 'vitest';

vi.mock('../modules/intel/epss.js', () => ({
  getEpss: vi.fn(async (cve: string) => {
    if (cve === 'CVE-2099-EPSS1') return { score: 0.9, percentile: 0.99 };
    return null;
  }),
}));

import { refreshEpssScores } from './epss-refresh.js';
import { prisma, isDbAvailable } from '../lib/prisma.js';

const CVE_NEW = 'CVE-2099-EPSS1';
const CVE_MISS = 'CVE-2099-EPSS2';

describe('epss-refresh worker', () => {
  beforeEach(async () => {
    if (!(await isDbAvailable())) return;
    await prisma.finding.deleteMany({ where: { vulnerability: { cveId: { in: [CVE_NEW, CVE_MISS] } } } }).catch(() => {});
    await prisma.vulnerability.deleteMany({ where: { cveId: { in: [CVE_NEW, CVE_MISS] } } }).catch(() => {});
    await prisma.vulnerability.create({ data: { cveId: CVE_NEW, cvss: 9.0 } as any });
    await prisma.vulnerability.create({ data: { cveId: CVE_MISS, cvss: 5.0 } as any });
  });

  it('scores stale vulns and stamps epssUpdatedAt; misses stay null', async () => {
    if (!(await isDbAvailable())) return;
    // Quarantine the rest of the table (12k+ stale rows) with a far-future
    // marker so this run only sees our two rows; restored to null afterwards
    // so the production worker scores them naturally.
    const farFuture = new Date(Date.now() + 30 * 86400000);
    await prisma.vulnerability.updateMany({ where: { cveId: { notIn: [CVE_NEW, CVE_MISS] } }, data: { epssUpdatedAt: farFuture } });
    try {
      const r = await refreshEpssScores();
    expect(r.scored).toBeGreaterThanOrEqual(1);
    const hit: any = await prisma.vulnerability.findUnique({ where: { cveId: CVE_NEW } });
    expect(hit.epss).toBeCloseTo(0.9, 5);
    expect(hit.epssUpdatedAt).toBeTruthy();
    const miss: any = await prisma.vulnerability.findUnique({ where: { cveId: CVE_MISS } });
    expect(miss.epss).toBeNull();
    // second run within TTL scores nothing new for the hit row
    const r2 = await refreshEpssScores();
    const hit2: any = await prisma.vulnerability.findUnique({ where: { cveId: CVE_NEW } });
    expect(hit2.epss).toBeCloseTo(0.9, 5);
    expect(r2.scored).toBe(0);
    } finally {
      await prisma.vulnerability.updateMany({ where: { cveId: { notIn: [CVE_NEW, CVE_MISS] }, epssUpdatedAt: { gte: farFuture } }, data: { epssUpdatedAt: null } });
    }
    await prisma.vulnerability.deleteMany({ where: { cveId: { in: [CVE_NEW, CVE_MISS] } } }).catch(() => {});
  });
});
