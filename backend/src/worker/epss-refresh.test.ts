/**
 * P2 Task 19 (WK-017) - EPSS refresh worker: bounded configuration and fair retry.
 *
 * WHAT WAS WRONG, concretely (all of it invisible from outside a log line):
 *
 *  1. `EPSS_REFRESH=off` did not switch the worker off. The scheduling
 *     condition was `EPSS_REFRESH_INTERVAL_MS || EPSS_REFRESH !== 'off'`, so a
 *     set interval armed the timers anyway, and the exported refresh function
 *     never consulted the switch at all.
 *  2. `EPSS_REFRESH_BATCH` went straight into Prisma's `take` - `0` selected no
 *     work, a negative or absurd value was never bounded.
 *  3. A row whose score could not be written was left exactly as it was. The
 *     next tick selected the same oldest rows (the poison row was still the
 *     oldest), so every later CVE behind it waited forever.
 *  4. A FIRST.org outage was indistinguishable from "this CVE has no published
 *     score": `getEpss` returned the stale cached score, the worker counted it
 *     as a fresh success, and stamped `epssUpdatedAt = now` - so an outage
 *     pinned a stale exploit probability in place for another 24h.
 *  5. The score cache file was re-read and re-written in full for every CVE in
 *     the batch, so one tick did `batch` full-file rewrites.
 *
 * These are behaviour tests. They drive the exported seam
 * (`parseEpssConfig`, `epssConfigFromEnv`, `runEpssRefresh`, `refreshEpssScores`,
 * `epssRefreshStatus`) and the real database; none of them assert on source text.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { promises as fsPromises } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  runEpssRefresh,
  refreshEpssScores,
  epssRefreshStatus,
  __resetEpssRefreshForTests,
  type EpssRefreshRow,
  type EpssRefreshSummary,
} from './epss-refresh.js';
import { EPSS_LIMITS, epssConfigFromEnv, parseEpssConfig } from './epss-config.js';
import { resetEpssUpstreamState } from '../modules/intel/epss.js';
import { prisma } from '../lib/prisma.js';
import { requireDb } from '../../tests/require-db.js';

type RefreshRow = EpssRefreshRow;

const originalRefresh = process.env.EPSS_REFRESH;
const originalInterval = process.env.EPSS_REFRESH_INTERVAL_MS;
const originalBatch = process.env.EPSS_REFRESH_BATCH;

let rows: RefreshRow[] = [];
let processed: string[] = [];
let cachePath = '';
let root = '';

function newRows(): RefreshRow[] {
  return [
    { cve: 'CVE-2099-0001', nextAttemptAt: 0, backoffMs: 0, failures: 0 },
    { cve: 'CVE-2099-0002', nextAttemptAt: 0, backoffMs: 0, failures: 0 },
  ];
}

beforeEach(async () => {
  rows = newRows();
  processed = [];
  root = await mkdtemp(join(tmpdir(), 'vmr-epss-test-'));
  cachePath = join(root, 'cache.json');
  delete process.env.EPSS_REFRESH;
  delete process.env.EPSS_REFRESH_INTERVAL_MS;
  delete process.env.EPSS_REFRESH_BATCH;
});

afterEach(async () => {
  if (originalRefresh === undefined) delete process.env.EPSS_REFRESH;
  else process.env.EPSS_REFRESH = originalRefresh;
  if (originalInterval === undefined) delete process.env.EPSS_REFRESH_INTERVAL_MS;
  else process.env.EPSS_REFRESH_INTERVAL_MS = originalInterval;
  if (originalBatch === undefined) delete process.env.EPSS_REFRESH_BATCH;
  else process.env.EPSS_REFRESH_BATCH = originalBatch;
  if (root) await rm(root, { recursive: true, force: true });
});

/** The plan's fixture: the first row's fetch throws, the second resolves. */
async function runWithFailedFirstRow(): Promise<EpssRefreshSummary> {
  return runEpssRefresh({
    rows,
    batch: 2,
    cachePath,
    now: () => new Date('2026-09-25T00:00:00.000Z'),
    fetchScore: async (cve: string) => {
      if (cve === 'CVE-2099-0001') throw new Error('fixture upstream failure');
      return 0.42;
    },
    onProcessed: (cve: string) => {
      processed.push(cve);
    },
  });
}

function processedCves(): string[] {
  return [...processed];
}

function backoffFor(cve: string): number {
  return rows.find((row) => row.cve === cve)?.backoffMs ?? 0;
}

function failuresFor(cve: string): number {
  return rows.find((row) => row.cve === cve)?.failures ?? 0;
}

function nextAttemptFor(cve: string): number {
  return rows.find((row) => row.cve === cve)?.nextAttemptAt ?? 0;
}

describe('EPSS refresh configuration', () => {
  it.each(['0', '-1', '100000', 'abc', '1e999', '2.5', '5000.5'])(
    'rejects or clamps invalid EPSS batch %s',
    (value) => {
      expect(() => parseEpssConfig({ batch: value })).toThrow(/batch/i);
    },
  );

  it('gives the off switch precedence over interval configuration', () => {
    expect(parseEpssConfig({ enabled: false, intervalMs: 1, batch: 1 })).toMatchObject({ enabled: false });
  });

  it('lets off win over a valid interval in the environment too', () => {
    const cfg = epssConfigFromEnv({ EPSS_REFRESH: 'off', EPSS_REFRESH_INTERVAL_MS: '60000' } as NodeJS.ProcessEnv);
    expect(cfg.enabled).toBe(false);
  });

  it('accepts a bounded batch and reports it as a number', () => {
    expect(parseEpssConfig({ batch: '500' }).batch).toBe(500);
    expect(parseEpssConfig({ batch: EPSS_LIMITS.minBatch }).batch).toBe(EPSS_LIMITS.minBatch);
    expect(parseEpssConfig({ batch: EPSS_LIMITS.maxBatch }).batch).toBe(EPSS_LIMITS.maxBatch);
  });

  it('names the variable an operator has to fix', () => {
    expect(() => parseEpssConfig({ batch: '0' })).toThrow(/EPSS_REFRESH_BATCH/);
    expect(() => parseEpssConfig({ intervalMs: '0' })).toThrow(/EPSS_REFRESH_INTERVAL_MS/);
  });

  it.each(['0', '-1', '59', 'abc', '1e999'])('rejects an unusable interval %p', (value) => {
    expect(() => parseEpssConfig({ intervalMs: value })).toThrow(/interval/i);
  });

  it('defaults to enabled, bounded, and daily', () => {
    expect(epssConfigFromEnv({} as NodeJS.ProcessEnv)).toMatchObject({
      enabled: true,
      intervalMs: 24 * 3600 * 1000,
      batch: 500,
    });
  });

  it('refuses to guess at an unrecognised EPSS_REFRESH value', () => {
    expect(() => parseEpssConfig({ enabled: 'sometimes' })).toThrow(/EPSS_REFRESH/);
  });
});

describe('EPSS refresh scheduling', () => {
  it('does not starve a later CVE behind a persistently failing row', async () => {
    await runWithFailedFirstRow();
    expect(processedCves()).toContain('CVE-2099-0002');
    expect(backoffFor('CVE-2099-0001')).toBeGreaterThan(0);
  });

  it('reports the failed row as an error and the other as a score', async () => {
    const summary = await runWithFailedFirstRow();
    expect(summary.errors).toBe(1);
    expect(summary.misses).toBe(0);
    expect(summary.scored).toBe(1);
    expect(summary.failed).toBe(1);
  });

  it('does not spend the following run retrying a row that is already backing off', async () => {
    const attempts: string[] = [];
    const fetchScore = async (cve: string) => {
      attempts.push(cve);
      if (cve === 'CVE-2099-0001') throw new Error('fixture upstream failure');
      return 0.42;
    };
    const base = { rows, cachePath, fetchScore, batch: 1 };
    await runEpssRefresh({ ...base, now: () => new Date('2026-09-25T00:00:00.000Z') });
    expect(attempts).toEqual(['CVE-2099-0001']);
    // Second tick, same instant: the failed row is in backoff, so the run is
    // spent on the row that was stuck behind it.
    await runEpssRefresh({ ...base, now: () => new Date('2026-09-25T00:00:00.000Z') });
    expect(attempts).toEqual(['CVE-2099-0001', 'CVE-2099-0002']);
  });

  it('grows the backoff for a persistent failure and caps it', async () => {
    const fetchScore = async () => {
      throw new Error('fixture upstream failure');
    };
    const backoffBaseMs = 60_000;
    const backoffMaxMs = 300_000;
    let clock = new Date('2026-09-25T00:00:00.000Z').getTime();
    // One row object across every run: the retry schedule is per-CVE state, so
    // resetting it between runs is exactly the bug being locked down.
    rows = [{ cve: 'CVE-2099-0001', nextAttemptAt: 0, backoffMs: 0, failures: 0 }];
    for (let run = 1; run <= 5; run++) {
      await runEpssRefresh({
        rows,
        batch: 1,
        cachePath,
        backoffBaseMs,
        backoffMaxMs,
        now: () => new Date(clock),
        fetchScore,
      });
      const expected = Math.min(backoffMaxMs, backoffBaseMs * 2 ** (run - 1));
      expect(failuresFor('CVE-2099-0001')).toBe(run);
      expect(backoffFor('CVE-2099-0001')).toBe(expected);
      expect(nextAttemptFor('CVE-2099-0001')).toBe(clock + expected);
      // The next tick runs at the scheduled moment, when the row is due again.
      clock = nextAttemptFor('CVE-2099-0001');
    }
  });

  it('forgets the failure history once a CVE scores again', async () => {
    rows = [{ cve: 'CVE-2099-0001', nextAttemptAt: 0, backoffMs: 60_000, failures: 4 }];
    await runEpssRefresh({
      rows,
      batch: 1,
      cachePath,
      now: () => new Date('2026-09-25T00:00:00.000Z'),
      fetchScore: async () => 0.1,
    });
    expect(failuresFor('CVE-2099-0001')).toBe(0);
    expect(backoffFor('CVE-2099-0001')).toBe(0);
    expect(nextAttemptFor('CVE-2099-0001')).toBe(0);
  });

  it('does not attempt a row whose next attempt is in the future', async () => {
    rows = [{ cve: 'CVE-2099-0001', nextAttemptAt: new Date('2026-09-26T00:00:00.000Z').getTime(), backoffMs: 86_400_000, failures: 3 }];
    const fetchScore = vi.fn(async () => 0.5);
    const summary = await runEpssRefresh({
      rows,
      batch: 5,
      cachePath,
      now: () => new Date('2026-09-25T00:00:00.000Z'),
      fetchScore,
    });
    expect(fetchScore).not.toHaveBeenCalled();
    expect(summary.attempts).toBe(0);
    expect(summary.deferred).toBe(1);
  });

  it('takes at most batch rows per run', async () => {
    rows = [
      { cve: 'CVE-2099-0001', nextAttemptAt: 0, backoffMs: 0, failures: 0 },
      { cve: 'CVE-2099-0002', nextAttemptAt: 0, backoffMs: 0, failures: 0 },
      { cve: 'CVE-2099-0003', nextAttemptAt: 0, backoffMs: 0, failures: 0 },
      { cve: 'CVE-2099-0004', nextAttemptAt: 0, backoffMs: 0, failures: 0 },
    ];
    const fetchScore = vi.fn(async () => 0.5);
    const summary = await runEpssRefresh({
      rows,
      batch: 2,
      cachePath,
      now: () => new Date('2026-09-25T00:00:00.000Z'),
      fetchScore,
    });
    expect(fetchScore).toHaveBeenCalledTimes(2);
    expect(summary.selected).toBe(2);
    expect(summary.scored).toBe(2);
  });

  it('refuses an out-of-range batch instead of running it', async () => {
    await expect(
      runEpssRefresh({
        rows,
        batch: 0,
        cachePath,
        now: () => new Date('2026-09-25T00:00:00.000Z'),
        fetchScore: async () => 0.5,
      }),
    ).rejects.toThrow(/batch/i);
    await expect(
      runEpssRefresh({
        rows,
        batch: 1_000_000,
        cachePath,
        now: () => new Date('2026-09-25T00:00:00.000Z'),
        fetchScore: async () => 0.5,
      }),
    ).rejects.toThrow(/batch/i);
  });

  it('keeps a published no-score answer out of the error count and the backoff', async () => {
    rows = [{ cve: 'CVE-2099-0001', nextAttemptAt: 0, backoffMs: 0, failures: 0 }];
    const summary = await runEpssRefresh({
      rows,
      batch: 1,
      cachePath,
      now: () => new Date('2026-09-25T00:00:00.000Z'),
      fetchScore: async () => null,
    });
    expect(summary.misses).toBe(1);
    expect(summary.errors).toBe(0);
    expect(backoffFor('CVE-2099-0001')).toBe(0);
    expect(failuresFor('CVE-2099-0001')).toBe(0);
  });

  it('treats a failing persist as a row error with a backoff', async () => {
    rows = [{ cve: 'CVE-2099-0001', nextAttemptAt: 0, backoffMs: 0, failures: 0 }];
    const summary = await runEpssRefresh({
      rows,
      batch: 1,
      cachePath,
      now: () => new Date('2026-09-25T00:00:00.000Z'),
      fetchScore: async () => 0.5,
      onProcessed: async () => {
        throw new Error('fixture database update failure');
      },
    });
    expect(summary.errors).toBe(1);
    expect(summary.scored).toBe(0);
    expect(backoffFor('CVE-2099-0001')).toBeGreaterThan(0);
  });
});

describe('EPSS refresh cache I/O', () => {
  it('reads and writes the score cache once per run, not once per CVE', async () => {
    rows = [
      { cve: 'CVE-2099-0001', nextAttemptAt: 0, backoffMs: 0, failures: 0 },
      { cve: 'CVE-2099-0002', nextAttemptAt: 0, backoffMs: 0, failures: 0 },
      { cve: 'CVE-2099-0003', nextAttemptAt: 0, backoffMs: 0, failures: 0 },
      { cve: 'CVE-2099-0004', nextAttemptAt: 0, backoffMs: 0, failures: 0 },
      { cve: 'CVE-2099-0005', nextAttemptAt: 0, backoffMs: 0, failures: 0 },
    ];
    const readSpy = vi.spyOn(fsPromises, 'readFile');
    const writeSpy = vi.spyOn(fsPromises, 'writeFile');
    let summary: EpssRefreshSummary;
    let reads = 0;
    let writes = 0;
    try {
      summary = await runEpssRefresh({
        rows,
        batch: 5,
        cachePath,
        now: () => new Date('2026-09-25T00:00:00.000Z'),
        fetchScore: async () => 0.42,
      });
      // Counted BEFORE restoring: mockRestore() also resets the recorded calls,
      // so an assertion made after it would pass with any number of reads.
      reads = readSpy.mock.calls.length;
      writes = writeSpy.mock.calls.length;
    } finally {
      readSpy.mockRestore();
      writeSpy.mockRestore();
    }
    expect(summary!.scored).toBe(5);
    // Before the fix every one of these five lookups re-read and re-wrote the
    // whole JSON file.
    expect(reads).toBeLessThanOrEqual(1);
    expect(writes).toBeLessThanOrEqual(1);
    const cache = JSON.parse(await fsPromises.readFile(cachePath, 'utf8')) as Record<string, { score: number }>;
    expect(Object.keys(cache).sort()).toEqual([
      'CVE-2099-0001',
      'CVE-2099-0002',
      'CVE-2099-0003',
      'CVE-2099-0004',
      'CVE-2099-0005',
    ]);
    expect(cache['CVE-2099-0001'].score).toBeCloseTo(0.42, 5);
  });

  it('leaves the cache alone when nothing scored', async () => {
    rows = [{ cve: 'CVE-2099-0001', nextAttemptAt: 0, backoffMs: 0, failures: 0 }];
    const writeSpy = vi.spyOn(fsPromises, 'writeFile');
    let writes = 0;
    try {
      await runEpssRefresh({
        rows,
        batch: 1,
        cachePath,
        now: () => new Date('2026-09-25T00:00:00.000Z'),
        fetchScore: async () => null,
      });
      // Counted before restoring: mockRestore() clears the recorded calls.
      writes = writeSpy.mock.calls.length;
    } finally {
      writeSpy.mockRestore();
    }
    expect(writes).toBe(0);
  });

  it('persists the retry schedule of a failed row through the cache file', async () => {
    rows = [{ cve: 'CVE-2099-0001', nextAttemptAt: 0, backoffMs: 0, failures: 0 }];
    const at = new Date('2026-09-25T00:00:00.000Z').getTime();
    await runEpssRefresh({
      rows,
      batch: 1,
      cachePath,
      backoffBaseMs: 60_000,
      now: () => new Date(at),
      fetchScore: async () => {
        throw new Error('fixture upstream failure');
      },
    });
    const cache = JSON.parse(await fsPromises.readFile(cachePath, 'utf8')) as Record<
      string,
      { failures: number; backoffMs: number; nextAttemptAt: number }
    >;
    expect(cache['CVE-2099-0001'].failures).toBe(1);
    expect(cache['CVE-2099-0001'].backoffMs).toBe(60_000);
    expect(cache['CVE-2099-0001'].nextAttemptAt).toBe(at + 60_000);
  });
});

/* ------------------------------------------------------------------------- *
 * The production worker against the real catalog.
 * ------------------------------------------------------------------------- */

const CVE_SCORED = 'CVE-2099-8001';
const CVE_MISS = 'CVE-2099-8002';
const CVE_POISON = 'CVE-2099-8003';
const CVE_LATER = 'CVE-2099-8004';
const ALL_FIXTURES = [CVE_SCORED, CVE_MISS, CVE_POISON, CVE_LATER];

function epssResponse(cve: string, score: string, percentile = '0.9') {
  return new Response(JSON.stringify({ status: 'OK', 'status-code': 200, total: 1, offset: 0, limit: 100, data: [{ cve, epss: score, percentile }] }), {
    status: 200,
    headers: { 'Content-Type': 'application/json' },
  });
}

function noScoreResponse(cve: string) {
  return new Response(JSON.stringify({ status: 'OK', 'status-code': 200, total: 0, offset: 0, limit: 100, data: [] }), {
    status: 200,
    headers: { 'Content-Type': 'application/json' },
  });
}

const FAR_FUTURE_OFFSET = 30 * 86400000;

describe('refreshEpssScores against the catalog', () => {
  let dbTmp = '';
  let farFuture = new Date();
  let fetchMock: ReturnType<typeof vi.fn>;

  beforeEach(async () => {
    dbTmp = await mkdtemp(join(tmpdir(), 'vmr-epss-db-'));
    process.env.EPSS_CACHE_PATH = join(dbTmp, 'cache.json');
    resetEpssUpstreamState();
    __resetEpssRefreshForTests();
    farFuture = new Date(Date.now() + FAR_FUTURE_OFFSET);
    fetchMock = vi.fn(async (url: string) => {
      const cve = decodeURIComponent(String(url).split('cve=')[1] || '');
      if (cve === CVE_SCORED) return epssResponse(cve, '0.9', '0.99');
      return noScoreResponse(cve);
    });
    vi.stubGlobal('fetch', fetchMock);
  });

  afterEach(async () => {
    vi.unstubAllGlobals();
    delete process.env.EPSS_CACHE_PATH;
    resetEpssUpstreamState();
    __resetEpssRefreshForTests();
    if (dbTmp) await rm(dbTmp, { recursive: true, force: true });
  });

  // FIXTURE BUILDER, called only from test bodies. It used to hand back a `false`
  // the callers turned into an early return, so a run in which the probe missed
  // reported all seven EPSS cases as passing — including the ones that exist
  // because a degraded state that is only a log line is invisible. requireDb()
  // throws instead; there is no longer a value a caller could skip on.
  async function seedFixtures(): Promise<void> {
    await requireDb('worker/epss-refresh.test.ts');
    await prisma.finding.deleteMany({ where: { vulnerability: { cveId: { in: ALL_FIXTURES } } } }).catch(() => {});
    await prisma.vulnerability.deleteMany({ where: { cveId: { in: ALL_FIXTURES } } }).catch(() => {});
    // Quarantine whatever else is in the table so the run sees only these rows.
    await prisma.vulnerability.updateMany({ where: { cveId: { notIn: ALL_FIXTURES } }, data: { epssUpdatedAt: farFuture } });
    // publishedAt decides the oldest-first order for a batch of 1, so the poison
    // row is deliberately the oldest row in the table and the row behind it is
    // the next one.
    await prisma.vulnerability.create({ data: { cveId: CVE_POISON, cvss: 7.0, publishedAt: new Date('2020-01-01T00:00:00Z') } as any });
    await prisma.vulnerability.create({ data: { cveId: CVE_LATER, cvss: 6.0, publishedAt: new Date('2020-02-01T00:00:00Z') } as any });
    await prisma.vulnerability.create({ data: { cveId: CVE_SCORED, cvss: 9.0, publishedAt: new Date('2020-03-01T00:00:00Z') } as any });
    await prisma.vulnerability.create({ data: { cveId: CVE_MISS, cvss: 5.0, publishedAt: new Date('2020-04-01T00:00:00Z') } as any });
  }

  /** The CVEs the stubbed upstream was actually asked about, in order. */
  function cvesFetched(): string[] {
    return fetchMock.mock.calls.map((call) => decodeURIComponent(String(call[0]).split('cve=')[1] || ''));
  }

  async function dropFixtures(): Promise<void> {
    await prisma.finding.deleteMany({ where: { vulnerability: { cveId: { in: ALL_FIXTURES } } } }).catch(() => {});
    await prisma.vulnerability.deleteMany({ where: { cveId: { in: ALL_FIXTURES } } }).catch(() => {});
    await prisma.vulnerability
      .updateMany({ where: { cveId: { notIn: ALL_FIXTURES }, epssUpdatedAt: { gte: farFuture } }, data: { epssUpdatedAt: null } })
      .catch(() => {});
  }

  it('scores stale vulns and stamps epssUpdatedAt; misses stay null', async () => {
    await seedFixtures();
    try {
      const r = await refreshEpssScores();
      expect(r.scored).toBeGreaterThanOrEqual(1);
      const hit: any = await prisma.vulnerability.findUnique({ where: { cveId: CVE_SCORED } });
      expect(hit.epss).toBeCloseTo(0.9, 5);
      expect(hit.epssUpdatedAt).toBeTruthy();
      const miss: any = await prisma.vulnerability.findUnique({ where: { cveId: CVE_MISS } });
      expect(miss.epss).toBeNull();
      // second run within the window scores nothing new for the hit row
      const r2 = await refreshEpssScores();
      const hit2: any = await prisma.vulnerability.findUnique({ where: { cveId: CVE_SCORED } });
      expect(hit2.epss).toBeCloseTo(0.9, 5);
      expect(r2.scored).toBe(0);
    } finally {
      await dropFixtures();
    }
  });

  it('recomputes changed EPSS findings without pushing an earlier SLA deadline later', async () => {
    await seedFixtures();
    const tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    const device = await prisma.device.create({ data: { id: `dev_epss_deadline_${Date.now()}`, tenantId: tenant!.id, hostname: 'epss-deadline-host', os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2 } });
    const vuln = await prisma.vulnerability.findUnique({ where: { cveId: CVE_SCORED } });
    const earlier = new Date(Date.now() + 86400000);
    const finding = await prisma.finding.create({ data: { tenantId: tenant!.id, deviceId: device.id, vulnerabilityId: vuln!.id, status: 'open', riskScore: 0, slaDue: earlier } });
    try {
      const summary = await refreshEpssScores();
      expect(summary.recomputed).toBe(1);
      const after = await prisma.finding.findUnique({ where: { id: finding.id } });
      expect(after!.riskScore).toBeGreaterThan(0);
      expect(after!.slaDue).toEqual(earlier);
    } finally {
      await prisma.device.delete({ where: { id: device.id } }).catch(() => {});
      await dropFixtures();
    }
  });

  it('does not re-stamp a stale cached score as a fresh success while FIRST is down', async () => {
    await seedFixtures();
    // A row that already carries a score, plus a stale cache entry for it. The
    // outage answer used to be the cached score, which the worker wrote back
    // and stamped as fresh: the outage was recorded as a success.
    await prisma.vulnerability.update({ where: { cveId: CVE_SCORED }, data: { epss: 0.7 } });
    await fsPromises.writeFile(
      join(dbTmp, 'cache.json'),
      JSON.stringify({ [CVE_SCORED]: { score: 0.55, percentile: 0.6, fetchedAt: Date.now() - 48 * 3600 * 1000 } }),
      'utf8',
    );
    fetchMock.mockImplementation(async () => new Response('nope', { status: 503 }));
    try {
      const r = await refreshEpssScores();
      expect(r.scored).toBe(0);
      expect(r.errors).toBeGreaterThanOrEqual(1);
      const row: any = await prisma.vulnerability.findUnique({ where: { cveId: CVE_SCORED } });
      // The score on record is the catalogued one, not the stale cache value.
      expect(row.epss).toBeCloseTo(0.7, 5);
      // ...and the row carries a future retry stamp instead of "now".
      expect(row.epssUpdatedAt.getTime()).toBeGreaterThan(Date.now() + 60_000);
    } finally {
      await dropFixtures();
    }
  });

  it('does not re-attempt a row that failed on the next tick', async () => {
    await seedFixtures();
    process.env.EPSS_REFRESH_BATCH = '1';
    fetchMock.mockImplementation(async (url: string) => {
      const cve = decodeURIComponent(String(url).split('cve=')[1] || '');
      if (cve === CVE_POISON) return new Response('nope', { status: 503 });
      return epssResponse(cve, '0.5', '0.8');
    });
    try {
      const first = await refreshEpssScores();
      expect(first.selected).toBe(1);
      expect(first.errors).toBe(1);
      expect(cvesFetched()).toEqual([CVE_POISON]);
      // The next tick is spent on the row behind the failure, and the row that
      // failed is not dialled again.
      const afterFirst = cvesFetched().length;
      const second = await refreshEpssScores();
      expect(cvesFetched().slice(afterFirst)).toEqual([CVE_LATER]);
      expect(second.errors).toBe(0);
      const poison: any = await prisma.vulnerability.findUnique({ where: { cveId: CVE_POISON } });
      expect(poison.epssUpdatedAt.getTime()).toBeGreaterThan(Date.now() + 60_000);
    } finally {
      await dropFixtures();
    }
  });

  it('spends the next tick on the CVE that was behind the failing row', async () => {
    await seedFixtures();
    process.env.EPSS_REFRESH_BATCH = '1';
    fetchMock.mockImplementation(async (url: string) => {
      const cve = decodeURIComponent(String(url).split('cve=')[1] || '');
      if (cve === CVE_POISON) return new Response('nope', { status: 503 });
      return epssResponse(cve, '0.5', '0.8');
    });
    try {
      await refreshEpssScores();
      const poison: any = await prisma.vulnerability.findUnique({ where: { cveId: CVE_POISON } });
      expect(poison.epss).toBeNull();
      // The tick after the failure is spent on the next oldest row, not on the
      // one that just failed.
      const second = await refreshEpssScores();
      expect(second.selected).toBe(1);
      const later: any = await prisma.vulnerability.findUnique({ where: { cveId: CVE_LATER } });
      expect(later.epss).toBeCloseTo(0.5, 5);
    } finally {
      await dropFixtures();
    }
  });

  it('does nothing at all when EPSS_REFRESH is off', async () => {
    await seedFixtures();
    process.env.EPSS_REFRESH = 'off';
    process.env.EPSS_REFRESH_INTERVAL_MS = '60000';
    try {
      const r = await refreshEpssScores();
      expect(r.scored).toBe(0);
      expect(r.attempts).toBe(0);
      expect(fetchMock).not.toHaveBeenCalled();
      const row: any = await prisma.vulnerability.findUnique({ where: { cveId: CVE_SCORED } });
      expect(row.epss).toBeNull();
      expect(row.epssUpdatedAt).toBeNull();
    } finally {
      await dropFixtures();
    }
  });

  it('refuses to run with an invalid batch instead of taking zero or unbounded work', async () => {
    await seedFixtures();
    process.env.EPSS_REFRESH_BATCH = '0';
    try {
      const r = await refreshEpssScores();
      expect(r.scored).toBe(0);
      expect(r.attempts).toBe(0);
      expect(fetchMock).not.toHaveBeenCalled();
      const status = epssRefreshStatus();
      expect(status.configError).toMatch(/EPSS_REFRESH_BATCH/);
      expect(status.degraded).toBe(true);
    } finally {
      await dropFixtures();
    }
  });

  it('reports a partial failure as degraded state, not only as a log line', async () => {
    await seedFixtures();
    // One row per tick, so the only dial is the failing one and the upstream
    // verdict is not cleared by a neighbouring success.
    process.env.EPSS_REFRESH_BATCH = '1';
    fetchMock.mockImplementation(async (url: string) => {
      const cve = decodeURIComponent(String(url).split('cve=')[1] || '');
      if (cve === CVE_POISON) return new Response('nope', { status: 503 });
      return epssResponse(cve, '0.5', '0.8');
    });
    try {
      const first = await refreshEpssScores();
      expect(first.errors).toBe(1);
      const degraded = epssRefreshStatus();
      expect(degraded.lastErrors).toBeGreaterThanOrEqual(1);
      expect(degraded.consecutiveFailedRuns).toBeGreaterThanOrEqual(1);
      expect(degraded.degraded).toBe(true);
      expect(degraded.lastError).toBeTruthy();
      expect(degraded.upstream.consecutiveFailures).toBeGreaterThanOrEqual(1);
      expect(degraded.upstream.knownDown).toBe(false);
      // A run with no row errors is not degraded: a CVE with no published score
      // is an answer, not a fault.
      await prisma.vulnerability.updateMany({ where: { cveId: { in: ALL_FIXTURES } }, data: { epssUpdatedAt: null } });
      await prisma.vulnerability.update({ where: { cveId: CVE_POISON }, data: { epss: 0.4, epssUpdatedAt: new Date() } });
      resetEpssUpstreamState();
      const clean = await refreshEpssScores();
      expect(clean.errors).toBe(0);
      expect(epssRefreshStatus().degraded).toBe(false);
      expect(epssRefreshStatus().consecutiveFailedRuns).toBe(0);
      expect(epssRefreshStatus().lastError).toBeNull();
    } finally {
      await dropFixtures();
    }
  });
});
