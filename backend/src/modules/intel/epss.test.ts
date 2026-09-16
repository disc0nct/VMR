import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { epssToExploitScore, epssToMaturity, getEpss } from './epss.js';

function epssPayload(epss: string, percentile: string, cve = 'CVE-2024-1234') {
  return { status: 'OK', 'status-code': 200, version: '1.0', access: 'public', total: 1, offset: 0, limit: 100, data: [{ cve, epss, percentile }] };
}

function okResponse(body: unknown) {
  return new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } });
}

describe('getEpss CVE validation', () => {
  let tmp: string;
  beforeEach(async () => {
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
