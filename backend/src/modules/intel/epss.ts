// EPSS (Exploit Prediction Scoring System) per-CVE lookup with file cache.
// Source: FIRST.org EPSS API (free, no key):
//   GET https://api.first.org/data/v1/epss?cve=CVE-YYYY-NNNN
//   -> { data: [{ cve, epss (0..1 string), percentile }] }
// Intended wiring: feed epssToExploitScore() output into the exploitScore /
// exploitMaturity inputs of computeRiskScore() in ../../lib/risk.js.
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export interface EpssResult {
  score: number;
  percentile: number;
}

// risk.ts has no string maturity type (it uses exploitMaturity 0-10), so we
// define the tier literals here exactly as the contract specifies.
export type EpssMaturity = 'none' | 'poc' | 'active' | 'weaponized';

interface CacheEntry {
  score: number;
  percentile: number;
  fetchedAt: number;
}

type CacheFile = Record<string, CacheEntry>;

const EPSS_API_BASE = 'https://api.first.org/data/v1/epss';
const CACHE_TTL_MS = 24 * 60 * 60 * 1000; // 24h per CVE
const FETCH_TIMEOUT_MS = 10_000;
const CVE_RE = /^CVE-\d{4}-\d{4,}$/;

function resolveCachePath(): string {
  const override = process.env.EPSS_CACHE_PATH;
  if (override && override.trim().length > 0) return path.resolve(override);
  const here = path.dirname(fileURLToPath(import.meta.url));
  return path.resolve(here, '../../../data/epss-cache.json');
}

function isValidEntry(e: unknown): e is CacheEntry {
  if (!e || typeof e !== 'object') return false;
  const v = e as Record<string, unknown>;
  return (
    typeof v.score === 'number' &&
    Number.isFinite(v.score) &&
    typeof v.percentile === 'number' &&
    Number.isFinite(v.percentile) &&
    typeof v.fetchedAt === 'number' &&
    Number.isFinite(v.fetchedAt)
  );
}

async function readCache(cachePath: string): Promise<CacheFile> {
  try {
    const raw = await fs.readFile(cachePath, 'utf8');
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return {};
    return parsed as CacheFile;
  } catch {
    return {};
  }
}

async function writeCacheEntry(cachePath: string, cve: string, entry: CacheEntry): Promise<void> {
  try {
    await fs.mkdir(path.dirname(cachePath), { recursive: true });
    const cache = await readCache(cachePath);
    cache[cve] = entry;
    await fs.writeFile(cachePath, JSON.stringify(cache, null, 2), 'utf8');
  } catch {
    // Cache writes are best-effort; a lookup must never fail because of them.
  }
}

function parseEpssRow(json: unknown): EpssResult | null {
  try {
    const data = (json as { data?: unknown })?.data;
    if (!Array.isArray(data) || data.length === 0) return null;
    const row = data[0] as Record<string, unknown>;
    const score = Number(row.epss);
    let percentile = Number(row.percentile);
    if (!Number.isFinite(score) || !Number.isFinite(percentile)) return null;
    // Clamp score to 0..1. Tolerate percentile in either 0..1 (current API)
    // or 0..100 scale: values above 1 are treated as percentages.
    const clampedScore = Math.max(0, Math.min(1, score));
    if (percentile > 1) percentile = percentile / 100;
    const clampedPercentile = Math.max(0, Math.min(1, percentile));
    return { score: clampedScore, percentile: clampedPercentile };
  } catch {
    return null;
  }
}

async function fetchLive(cve: string): Promise<EpssResult | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
  try {
    const resp = await fetch(`${EPSS_API_BASE}?cve=${encodeURIComponent(cve)}`, {
      headers: { Accept: 'application/json', 'User-Agent': 'VMR-Intel/0.1.0' },
      signal: controller.signal,
    });
    if (!resp.ok) return null;
    const json: unknown = await resp.json();
    return parseEpssRow(json);
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

export async function getEpss(cveId: string): Promise<EpssResult | null> {
  try {
    if (typeof cveId !== 'string') return null;
    const cve = cveId.trim().toUpperCase();
    if (!CVE_RE.test(cve)) return null;
    const cachePath = resolveCachePath();
    const cache = await readCache(cachePath);
    const cached = cache[cve];
    const fresh =
      isValidEntry(cached) && Date.now() - cached.fetchedAt < CACHE_TTL_MS;
    if (fresh) return { score: (cached as CacheEntry).score, percentile: (cached as CacheEntry).percentile };
    const live = await fetchLive(cve);
    if (live) {
      await writeCacheEntry(cachePath, cve, { ...live, fetchedAt: Date.now() });
      return live;
    }
    // Network failure (or bad payload): fall back to stale entry if present.
    if (isValidEntry(cached)) return { score: cached.score, percentile: cached.percentile };
    return null;
  } catch {
    return null;
  }
}

// Map EPSS probability 0..1 onto the same 0..10 scale that risk.ts
// exploitScore() uses (0 = no exploit signal, 10 = certain exploitation;
// compare risk.ts: exploitMaturity 0-10 clamped, KEV = 9, hasExploit = 7).
// Linear mapping score = epss * 10, rounded to one decimal so the tier
// boundaries stay exact (0 -> 0, 0.1 -> 1, 0.5 -> 5, 1 -> 10).
export function epssToExploitScore(epss: number): number {
  if (!Number.isFinite(epss)) return 0;
  const clamped = Math.max(0, Math.min(1, epss));
  return Math.round(clamped * 10 * 10) / 10;
}

export function epssToMaturity(epss: number, isKev: boolean): EpssMaturity {
  if (isKev) return 'weaponized';
  if (!Number.isFinite(epss)) return 'none';
  if (epss >= 0.5) return 'active';
  if (epss >= 0.1) return 'poc';
  return 'none';
}
