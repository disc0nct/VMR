import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  EpssUpstreamError,
  epssNoteUpstreamFailure,
  epssNoteUpstreamSuccess,
  epssShouldFetch,
  epssUpstreamStatus,
  epssToExploitScore,
  epssToMaturity,
  getEpss,
  isEpssUpstreamError,
  openEpssSession,
  resetEpssUpstreamState,
  type EpssUpstreamState,
} from './epss.js';

function epssPayload(epss: string, percentile: string, cve = 'CVE-2024-1234') {
  return { status: 'OK', 'status-code': 200, version: '1.0', access: 'public', total: 1, offset: 0, limit: 100, data: [{ cve, epss, percentile }] };
}

function okResponse(body: unknown) {
  return new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } });
}

function emptyResponse() {
  return new Response(JSON.stringify({ status: 'OK', 'status-code': 200, total: 0, offset: 0, limit: 100, data: [] }), {
    status: 200,
    headers: { 'Content-Type': 'application/json' },
  });
}

describe('getEpss CVE validation', () => {
  let tmp: string;
  beforeEach(async () => {
    // The upstream negative cache is process-wide state; reset it so each test
    // starts from an unknown verdict instead of inheriting a neighbour's.
    resetEpssUpstreamState();
    tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'epss-'));
    process.env.EPSS_CACHE_PATH = path.join(tmp, 'epss-cache.json');
    vi.stubGlobal('fetch', vi.fn(async () => okResponse(epssPayload('0.5', '0.9'))));
  });
  afterEach(async () => {
    vi.unstubAllGlobals();
    delete process.env.EPSS_CACHE_PATH;
    await fs.rm(tmp, { recursive: true, force: true });
  });

  it.each(['', 'not-a-cve', 'CVE-2024-123', 'CVE-24-1234', 'CVE-2024-ABC', 'XVE-2024-1234'])(
    'returns null for invalid input %p without fetching',
    async (bad) => {
      const res = await getEpss(bad);
      expect(res).toBeNull();
      expect(vi.mocked(fetch)).not.toHaveBeenCalled();
    },
  );

  it('normalizes lowercase input before lookup', async () => {
    const res = await getEpss('cve-2024-1234');
    expect(res).toEqual({ score: 0.5, percentile: 0.9 });
    const url = String(vi.mocked(fetch).mock.calls[0]?.[0] ?? '');
    expect(url).toContain('CVE-2024-1234');
  });
});

describe('getEpss cache hit/miss/stale-fallback', () => {
  let tmp: string;
  let cachePath: string;
  beforeEach(async () => {
    resetEpssUpstreamState();
    tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'epss-'));
    cachePath = path.join(tmp, 'epss-cache.json');
    process.env.EPSS_CACHE_PATH = cachePath;
  });
  afterEach(async () => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
    delete process.env.EPSS_CACHE_PATH;
    await fs.rm(tmp, { recursive: true, force: true });
  });

  it('cache miss fetches live and populates the cache file', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => okResponse(epssPayload('0.12345', '0.77'))));
    const res = await getEpss('CVE-2024-1234');
    expect(res?.score).toBeCloseTo(0.12345, 5);
    expect(res?.percentile).toBeCloseTo(0.77, 5);
    const raw = await fs.readFile(cachePath, 'utf8');
    const cache = JSON.parse(raw) as Record<string, { score: number; fetchedAt: number }>;
    expect(cache['CVE-2024-1234'].score).toBeCloseTo(0.12345, 5);
    expect(cache['CVE-2024-1234'].fetchedAt).toBeLessThanOrEqual(Date.now());
  });

  it('fresh cache hit does not call fetch', async () => {
    await fs.mkdir(path.dirname(cachePath), { recursive: true });
    await fs.writeFile(
      cachePath,
      JSON.stringify({ 'CVE-2099-99999': { score: 0.2, percentile: 0.6, fetchedAt: Date.now() } }),
      'utf8',
    );
    const spy = vi.fn(async () => okResponse(epssPayload('0.9', '0.99', 'CVE-2099-99999')));
    vi.stubGlobal('fetch', spy);
    const res = await getEpss('CVE-2099-99999');
    expect(res).toEqual({ score: 0.2, percentile: 0.6 });
    expect(spy).not.toHaveBeenCalled();
  });

  it('expired entry triggers a refetch', async () => {
    const staleAt = Date.now() - 25 * 60 * 60 * 1000;
    await fs.mkdir(path.dirname(cachePath), { recursive: true });
    await fs.writeFile(
      cachePath,
      JSON.stringify({ 'CVE-2024-1234': { score: 0.01, percentile: 0.1, fetchedAt: staleAt } }),
      'utf8',
    );
    vi.stubGlobal('fetch', vi.fn(async () => okResponse(epssPayload('0.8', '0.95'))));
    const res = await getEpss('CVE-2024-1234');
    expect(res).toEqual({ score: 0.8, percentile: 0.95 });
    expect(vi.mocked(fetch)).toHaveBeenCalledTimes(1);
  });

  it('network failure returns stale cache entry', async () => {
    const staleAt = Date.now() - 48 * 60 * 60 * 1000;
    await fs.mkdir(path.dirname(cachePath), { recursive: true });
    await fs.writeFile(
      cachePath,
      JSON.stringify({ 'CVE-2024-5555': { score: 0.33, percentile: 0.7, fetchedAt: staleAt } }),
      'utf8',
    );
    vi.stubGlobal('fetch', vi.fn(async () => { throw new Error('boom'); }));
    const res = await getEpss('CVE-2024-5555');
    expect(res).toEqual({ score: 0.33, percentile: 0.7 });
  });

  it('network failure with no cache returns null (never throws)', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => { throw new Error('down'); }));
    await expect(getEpss('CVE-2024-7777')).resolves.toBeNull();
  });

  it('HTTP error with no cache returns null', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response('err', { status: 500 })));
    await expect(getEpss('CVE-2024-8888')).resolves.toBeNull();
  });
});

describe('epssToExploitScore boundaries', () => {
  it.each([
    [0, 0],
    [0.1, 1],
    [0.5, 5],
    [1, 10],
  ])('maps %p to %p', (epss, expected) => {
    expect(epssToExploitScore(epss)).toBe(expected);
  });

  it('clamps out-of-range and non-finite inputs', () => {
    expect(epssToExploitScore(-0.5)).toBe(0);
    expect(epssToExploitScore(2)).toBe(10);
    expect(epssToExploitScore(NaN)).toBe(0);
  });
});

describe('epssToMaturity tiers', () => {
  it.each([
    [0, false, 'none'],
    [0.05, false, 'none'],
    [0.1, false, 'poc'],
    [0.25, false, 'poc'],
    [0.5, false, 'active'],
    [0.95, false, 'active'],
  ])('maps epss=%p isKev=%p to %p', (epss, isKev, expected) => {
    expect(epssToMaturity(epss as number, isKev as boolean)).toBe(expected);
  });

  it('KEV overrides every tier including zero epss', () => {
    expect(epssToMaturity(0, true)).toBe('weaponized');
    expect(epssToMaturity(0.05, true)).toBe('weaponized');
    expect(epssToMaturity(0.9, true)).toBe('weaponized');
  });
});

/**
 * P2 Task 19 (WK-017): FIRST.org is a dependency this worker dials on a timer.
 * Before the fix every CVE in the selected batch paid the full dial - with the
 * 10s fetch timeout, an outage turned a 500-row batch into a 5000s stall - and
 * the outcome was a bare `failed` counter in a log line.
 *
 * The rule is asserted directly (a wall-clock assertion cannot be made
 * trustworthy here: every fetch in this file is a stub). The same bounded
 * cooldown shape applies to other unavailable upstream dependencies.
 */
describe('EPSS upstream negative cache', () => {
  let tmp: string;
  let cachePath: string;
  const T0 = 1_800_000_000_000;

  beforeEach(async () => {
    resetEpssUpstreamState();
    tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'epss-'));
    cachePath = path.join(tmp, 'epss-cache.json');
    process.env.EPSS_CACHE_PATH = cachePath;
  });

  afterEach(async () => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
    delete process.env.EPSS_CACHE_PATH;
    await fs.rm(tmp, { recursive: true, force: true });
    resetEpssUpstreamState();
  });

  it('dials a down upstream once per cooldown, not once per call', async () => {
    const failing = vi.fn(async () => { throw new Error('fetch failed'); });
    vi.stubGlobal('fetch', failing);
    // Threshold reached, not a single call: an outage is proven by repetition,
    // because one transport error is not proof the service is gone.
    for (let i = 0; i < 3; i++) {
      await getEpss(`CVE-2024-000${i}`);
      expect(failing).toHaveBeenCalledTimes(i + 1);
    }
    // This is the defect: these 20 lookups used to dial api.first.org and each
    // one waited out the 10s fetch timeout. ~200s of a blocked worker per tick.
    for (let i = 0; i < 20; i++) {
      expect(await getEpss(`CVE-2024-1${String(i).padStart(3, '0')}`)).toBeNull();
    }
    expect(failing).toHaveBeenCalledTimes(3);
    expect(epssUpstreamStatus().suppressedFetches).toBe(20);
  });

  it('opens the negative cache only after the threshold, not on the first error', () => {
    const s: EpssUpstreamState = { consecutiveFailures: 0, openUntil: 0, suppressedFetches: 0, lastError: null, lastErrorAt: 0 };
    expect(epssShouldFetch(s, T0)).toBe(true);
    epssNoteUpstreamFailure(s, T0, 60_000);
    expect(s.consecutiveFailures).toBe(1);
    expect(epssShouldFetch(s, T0)).toBe(true);
    epssNoteUpstreamFailure(s, T0, 60_000);
    epssShouldFetch(s, T0);
    epssNoteUpstreamFailure(s, T0, 60_000);
    // Threshold (3) met: this is the line between "one flaky request" and
    // "the dependency is down", and only the latter suppresses the dial.
    expect(s.consecutiveFailures).toBe(3);
    expect(epssShouldFetch(s, T0)).toBe(false);
  });

  it('measures the cooldown from the latest failure, so repeated failures extend it', () => {
    const s: EpssUpstreamState = { consecutiveFailures: 0, openUntil: 0, suppressedFetches: 0, lastError: null, lastErrorAt: 0 };
    for (let i = 0; i < 3; i++) epssNoteUpstreamFailure(s, T0, 60_000);
    expect(epssShouldFetch(s, T0 + 59_999)).toBe(false);
    expect(epssShouldFetch(s, T0 + 60_000)).toBe(true);
    epssNoteUpstreamFailure(s, T0 + 120_000, 60_000);
    expect(epssShouldFetch(s, T0 + 150_000)).toBe(false);
    expect(epssShouldFetch(s, T0 + 180_000)).toBe(true);
  });

  it('re-dials after the cooldown so a recovered FIRST is picked up', () => {
    const s: EpssUpstreamState = { consecutiveFailures: 0, openUntil: 0, suppressedFetches: 0, lastError: null, lastErrorAt: 0 };
    for (let i = 0; i < 3; i++) epssNoteUpstreamFailure(s, T0, 60_000);
    expect(epssShouldFetch(s, T0 + 59_999)).toBe(false);
    expect(epssShouldFetch(s, T0 + 60_000)).toBe(true);
  });

  it('closes the negative cache on the first success', () => {
    const s: EpssUpstreamState = { consecutiveFailures: 0, openUntil: 0, suppressedFetches: 0, lastError: null, lastErrorAt: 0 };
    for (let i = 0; i < 3; i++) epssNoteUpstreamFailure(s, T0, 60_000);
    expect(epssShouldFetch(s, T0)).toBe(false);
    epssNoteUpstreamSuccess(s);
    expect(s.consecutiveFailures).toBe(0);
    expect(s.openUntil).toBe(0);
    expect(epssShouldFetch(s, T0)).toBe(true);
  });

  it('keeps each upstream verdict independent, so one caller cannot poison another', () => {
    const a: EpssUpstreamState = { consecutiveFailures: 0, openUntil: 0, suppressedFetches: 0, lastError: null, lastErrorAt: 0 };
    const b: EpssUpstreamState = { consecutiveFailures: 0, openUntil: 0, suppressedFetches: 0, lastError: null, lastErrorAt: 0 };
    for (let i = 0; i < 3; i++) epssNoteUpstreamFailure(a, T0, 60_000);
    expect(epssShouldFetch(a, T0)).toBe(false);
    expect(epssShouldFetch(b, T0)).toBe(true);
  });

  it('distinguishes a transport failure from a published no-score answer', async () => {
    const down = vi.fn(async () => { throw new Error('fetch failed'); });
    vi.stubGlobal('fetch', down);
    for (let i = 0; i < 3; i++) await getEpss('CVE-2024-0001');
    expect(down).toHaveBeenCalledTimes(3);
    expect(epssUpstreamStatus().consecutiveFailures).toBe(3);
    // A fresh verdict for the second phase: while the negative cache is open no
    // dial is attempted at all, which is the previous test's subject.
    resetEpssUpstreamState();
    // A 200 with an empty data array is a successful answer ("FIRST has no
    // score for this CVE"). It must not be counted as an outage, or a batch of
    // obscure CVEs would suppress the whole worker.
    const answering = vi.fn(async () => emptyResponse());
    vi.stubGlobal('fetch', answering);
    for (let i = 0; i < 20; i++) expect(await getEpss(`CVE-2024-2${String(i).padStart(3, '0')}`)).toBeNull();
    expect(answering).toHaveBeenCalledTimes(20);
    expect(epssUpstreamStatus().consecutiveFailures).toBe(0);
  });

  it('treats a 5xx as a transport failure but a 404 as an answer', async () => {
    const server = vi.fn(async () => new Response('err', { status: 503 }));
    vi.stubGlobal('fetch', server);
    for (let i = 0; i < 3; i++) expect(await getEpss('CVE-2024-0001')).toBeNull();
    expect(server).toHaveBeenCalledTimes(3);
    resetEpssUpstreamState();
    const notFound = vi.fn(async () => new Response('err', { status: 404 }));
    vi.stubGlobal('fetch', notFound);
    for (let i = 0; i < 5; i++) expect(await getEpss('CVE-2024-0001')).toBeNull();
    expect(notFound).toHaveBeenCalledTimes(5);
    expect(epssUpstreamStatus().consecutiveFailures).toBe(0);
  });

  it('exposes the outage as reportable state instead of swallowing it', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => { throw new Error('fetch failed'); }));
    for (let i = 0; i < 3; i++) await getEpss('CVE-2024-0001');
    const status = epssUpstreamStatus();
    expect(status.knownDown).toBe(true);
    expect(status.consecutiveFailures).toBe(3);
    expect(status.lastError).toBeTruthy();
    expect(status.lastErrorAt).toBeGreaterThan(0);
  });

  it('does not dial while down even when a stale score is available', async () => {
    await fs.mkdir(path.dirname(cachePath), { recursive: true });
    await fs.writeFile(
      cachePath,
      JSON.stringify({ 'CVE-2024-5555': { score: 0.33, percentile: 0.7, fetchedAt: Date.now() - 48 * 3600 * 1000 } }),
      'utf8',
    );
    const failing = vi.fn(async () => { throw new Error('fetch failed'); });
    vi.stubGlobal('fetch', failing);
    // The stale value is still served - a down upstream must not blank the
    // score the UI and the risk math are already using.
    for (let i = 0; i < 3; i++) expect(await getEpss('CVE-2024-5555')).toEqual({ score: 0.33, percentile: 0.7 });
    expect(failing).toHaveBeenCalledTimes(3);
    await getEpss('CVE-2024-6666');
    expect(failing).toHaveBeenCalledTimes(3);
  });

  it('reports the outage as a typed error a worker can distinguish from a miss', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => { throw new Error('fetch failed'); }));
    for (let i = 0; i < 3; i++) await getEpss('CVE-2024-0001');
    const session = await openEpssSession({ cachePath });
    // The fourth lookup cannot be attempted, so it cannot return null (which
    // means "no score published") - it has to say "the dependency is down".
    await expect(session.getForRefresh('CVE-2024-7777')).rejects.toBeInstanceOf(EpssUpstreamError);
    await session.close();
  });
});

describe('EPSS cache I/O bounds', () => {
  let tmp: string;
  let cachePath: string;
  const T0 = 1_800_000_000_000;

  beforeEach(async () => {
    resetEpssUpstreamState();
    tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'epss-'));
    cachePath = path.join(tmp, 'epss-cache.json');
    process.env.EPSS_CACHE_PATH = cachePath;
  });

  afterEach(async () => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
    delete process.env.EPSS_CACHE_PATH;
    await fs.rm(tmp, { recursive: true, force: true });
    resetEpssUpstreamState();
  });

  it('reads and writes the cache file once per batch, not once per CVE', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => okResponse(epssPayload('0.5', '0.9'))));
    const readSpy = vi.spyOn(fs, 'readFile');
    const writeSpy = vi.spyOn(fs, 'writeFile');
    const session = await openEpssSession({ cachePath });
    for (let i = 0; i < 25; i++) await session.get(`CVE-2024-00${String(i).padStart(2, '0')}`);
    await session.close();
    // The pre-fix path re-read and re-wrote the entire file for every lookup:
    // 25 reads and 25 full rewrites of a file that grows with the catalog.
    expect(readSpy.mock.calls.length).toBeLessThanOrEqual(1);
    expect(writeSpy.mock.calls.length).toBeLessThanOrEqual(1);
    const cache = JSON.parse(await fs.readFile(cachePath, 'utf8')) as Record<string, unknown>;
    expect(Object.keys(cache)).toHaveLength(25);
  });

  it('keeps entries it did not touch and bounds the file', async () => {
    await fs.mkdir(path.dirname(cachePath), { recursive: true });
    await fs.writeFile(
      cachePath,
      JSON.stringify({ 'CVE-2024-9001': { score: 0.11, percentile: 0.2, fetchedAt: T0 } }),
      'utf8',
    );
    vi.stubGlobal('fetch', vi.fn(async () => okResponse(epssPayload('0.5', '0.9'))));
    const session = await openEpssSession({ cachePath, now: () => T0 });
    for (let i = 0; i < 10; i++) await session.get(`CVE-2024-8${String(i).padStart(3, '0')}`);
    await session.close();
    const cache = JSON.parse(await fs.readFile(cachePath, 'utf8')) as Record<string, { score: number }>;
    expect(cache['CVE-2024-9001'].score).toBeCloseTo(0.11, 5);
    expect(Object.keys(cache).length).toBeLessThanOrEqual(11);
  });

  it('caps the file at the configured entry bound and keeps the newest entries', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => okResponse(epssPayload('0.5', '0.9'))));
    let clock = T0;
    const session = await openEpssSession({ cachePath, maxCacheEntries: 5, now: () => clock });
    for (let i = 0; i < 12; i++) {
      clock += 1000;
      await session.get(`CVE-2024-1${String(i).padStart(3, '0')}`);
    }
    await session.close();
    const cache = JSON.parse(await fs.readFile(cachePath, 'utf8')) as Record<string, unknown>;
    // An unbounded file is a slow disk leak in a worker that never restarts.
    expect(Object.keys(cache).length).toBe(5);
    expect(cache['CVE-2024-1000']).toBeUndefined();
    expect(cache['CVE-2024-1011']).toBeDefined();
  });

  it('does not write the cache when nothing changed', async () => {
    const session = await openEpssSession({ cachePath });
    await session.get('CVE-2024-1234');
    await session.close();
    const writeSpy = vi.spyOn(fs, 'writeFile');
    try {
      const second = await openEpssSession({ cachePath });
      for (let i = 0; i < 5; i++) await second.get('CVE-2024-1234');
      await second.close();
      expect(writeSpy).not.toHaveBeenCalled();
    } finally {
      writeSpy.mockRestore();
    }
  });

  it('round-trips the per-CVE retry schedule through the file so it survives a restart', async () => {
    const first = await openEpssSession({ cachePath, now: () => T0 });
    first.noteFailure('CVE-2024-0001', { failures: 3, backoffMs: 600_000, nextAttemptAt: T0 + 600_000, lastErrorAt: T0 });
    await first.close();
    // A restarted backend must not re-attempt the row at full cost.
    const second = await openEpssSession({ cachePath, now: () => T0 });
    const state = second.retryState('CVE-2024-0001');
    expect(state.failures).toBe(3);
    expect(state.backoffMs).toBe(600_000);
    expect(state.nextAttemptAt).toBe(T0 + 600_000);
    expect(second.retryState('CVE-2024-0002').failures).toBe(0);
    await second.close();
  });

  it('preserves the retry schedule of a CVE whose score is refreshed', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => okResponse(epssPayload('0.4', '0.6'))));
    const first = await openEpssSession({ cachePath, now: () => T0 });
    first.noteFailure('CVE-2024-0001', { failures: 2, backoffMs: 60_000, nextAttemptAt: T0 + 60_000, lastErrorAt: T0 });
    await first.get('CVE-2024-0001');
    await first.close();
    const cache = JSON.parse(await fs.readFile(cachePath, 'utf8')) as Record<string, { failures: number; score: number }>;
    expect(cache['CVE-2024-0001'].failures).toBe(0);
    expect(cache['CVE-2024-0001'].score).toBeCloseTo(0.4, 5);
  });

  it('never throws at the caller: every failure mode resolves', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => okResponse(epssPayload('not-a-number', 'x'))));
    await expect(getEpss('CVE-2024-1234')).resolves.toBeNull();
    const session = await openEpssSession({ cachePath });
    // An unparseable body is an answer, not a crash.
    expect((await session.get('CVE-2024-1234')).kind).toBe('no-score');
    expect((await session.get('nonsense')).kind).toBe('no-score');
    await session.close();
  });
});
