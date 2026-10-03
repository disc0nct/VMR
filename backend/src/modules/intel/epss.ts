// EPSS (Exploit Prediction Scoring System) per-CVE lookup with file cache.
// Source: FIRST.org EPSS API (free, no key):
//   GET https://api.first.org/data/v1/epss?cve=CVE-YYYY-NNNN
//   -> { data: [{ cve, epss (0..1 string), percentile }] }
// Intended wiring: feed epssToExploitScore() output into the exploitScore /
// exploitMaturity inputs of computeRiskScore() in ../../lib/risk.js.
//
// P2 Task 19 (WK-017). FIRST.org is a dependency this codebase dials on a timer,
// and the pre-fix shape had two costs that were invisible from outside a log
// line:
//
//   1. Per-CVE file rewrite. Every lookup re-read the whole JSON cache and, on a
//      hit, re-wrote the whole JSON cache. A batch of N CVEs did N full-file
//      reads and N full-file rewrites, of a file that grows with the catalog.
//      `openEpssSession` now reads once and writes once per batch.
//   2. No negative cache. A down FIRST cost the full fetch timeout on every
//      single lookup - a 500-row batch could spend 500 x 10s stalled - and the
//      outcome was indistinguishable from "this CVE has no published score".
//      That mattered more than the latency: the worker read a stale cached score
//      as if it were fresh, wrote it back, and stamped the row as refreshed, so
//      an outage pinned a stale exploit probability in place for another 24h
//      while the counter said `scored`.
//
// The negative cache follows the shape lib/nats.ts uses for the same reason
// (measured there): dial once per cooldown, not once per call, and let a
// recovered dependency be picked up when the window elapses. The three state
// transitions are exported as pure functions because the latency itself cannot
// be asserted under vitest (every fetch is a stub) - the rule is asserted
// directly instead.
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

/**
 * A cache entry carries a score and/or a retry schedule. A retry-only entry (a
 * CVE that has never scored) deliberately has no score at all, so it can never
 * read back as a measurement of zero.
 */
interface CacheEntry {
  score?: number;
  percentile?: number;
  fetchedAt?: number;
  /**
   * Per-CVE retry schedule, persisted in the same file as the score. The worker
   * reads it back after a restart, so a row that failed is not re-dialed at full
   * cost by a process that has never heard of it.
   */
  failures?: number;
  backoffMs?: number;
  nextAttemptAt?: number;
  lastErrorAt?: number;
}

type CacheFile = Record<string, CacheEntry>;

/** The score half of an entry, when it holds one. */
interface ScoreEntry {
  score: number;
  percentile: number;
  fetchedAt: number;
}

const EPSS_API_BASE = 'https://api.first.org/data/v1/epss';
const CACHE_TTL_MS = 24 * 60 * 60 * 1000; // 24h per CVE

/**
 * Defaults for the un-validated read path (`getEpss`, used by routes). The
 * worker passes validated numbers from worker/epss-config.ts instead; see
 * `EPSS_DEFAULTS` there for the operator-facing bounds.
 */
const FETCH_TIMEOUT_MS = 10_000;
const UPSTREAM_COOLDOWN_MS = 15 * 60 * 1000;
const UPSTREAM_FAILURE_THRESHOLD = 3;
const MAX_CACHE_ENTRIES = 50_000;
/**
 * A route doing a single lookup must not rewrite the file on every request.
 * Coalesced writes are a throttle, not a correctness boundary: a batch session
 * is closed once per tick, so it is never throttled.
 */
const CACHE_WRITE_MIN_INTERVAL_MS = 1_000;

const CVE_RE = /^CVE-\d{4}-\d{4,}$/;

/** Absolute path of the shipped cache file. Single source of truth for it. */
export function defaultEpssCachePath(): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  return path.resolve(here, '../../../data/epss-cache.json');
}

/** `override` wins, then `EPSS_CACHE_PATH`, then the shipped default. */
export function resolveEpssCachePath(override?: string | null): string {
  const explicit = (override ?? '').trim();
  if (explicit) return path.resolve(explicit);
  const fromEnv = (process.env.EPSS_CACHE_PATH || '').trim();
  if (fromEnv) return path.resolve(fromEnv);
  return defaultEpssCachePath();
}

/* ------------------------------------------------------------------------- *
 * Upstream negative cache
 * ------------------------------------------------------------------------- */

/** Consecutive transport failures, and the epoch ms until which no dial is
 *  attempted while the dependency is known down. 0 = unknown, try now. */
export interface EpssUpstreamState {
  consecutiveFailures: number;
  openUntil: number;
  suppressedFetches: number;
  lastError: string | null;
  lastErrorAt: number;
}

export interface EpssUpstreamStatus extends EpssUpstreamState {
  knownDown: boolean;
  cooldownMs: number;
  threshold: number;
}

function emptyUpstreamState(): EpssUpstreamState {
  return { consecutiveFailures: 0, openUntil: 0, suppressedFetches: 0, lastError: null, lastErrorAt: 0 };
}

/** True when a dial should be attempted at `now`. */
export function epssShouldFetch(state: EpssUpstreamState, now: number): boolean {
  return !(now < state.openUntil);
}

/**
 * Record a transport failure. The cooldown only opens once the threshold is met:
 * one flaky request is not evidence that FIRST is gone, and treating it as proof
 * would suppress the whole worker on a single dropped packet.
 */
export function epssNoteUpstreamFailure(
  state: EpssUpstreamState,
  now: number,
  cooldownMs: number = UPSTREAM_COOLDOWN_MS,
  threshold: number = UPSTREAM_FAILURE_THRESHOLD,
): void {
  state.consecutiveFailures += 1;
  state.lastErrorAt = now;
  if (state.consecutiveFailures >= threshold) {
    // Measured from the LATEST failure, so repeated failures extend the window
    // rather than letting a caller time out of it early.
    state.openUntil = now + cooldownMs;
  }
}

/** Clear the verdict after a request the API answered, so a recovered FIRST is
 *  used again. */
export function epssNoteUpstreamSuccess(state: EpssUpstreamState): void {
  state.consecutiveFailures = 0;
  state.openUntil = 0;
}

const upstream: EpssUpstreamState = emptyUpstreamState();
let upstreamCooldownMs = UPSTREAM_COOLDOWN_MS;
let upstreamFailureThreshold = UPSTREAM_FAILURE_THRESHOLD;

/** The process-wide verdict, for a status/health surface to report. */
export function epssUpstreamStatus(): EpssUpstreamStatus {
  return {
    ...upstream,
    knownDown: Date.now() < upstream.openUntil,
    cooldownMs: upstreamCooldownMs,
    threshold: upstreamFailureThreshold,
  };
}

/** Test/ops hook: forget the verdict so the next lookup dials again. */
export function resetEpssUpstreamState(): void {
  Object.assign(upstream, emptyUpstreamState());
  upstreamCooldownMs = UPSTREAM_COOLDOWN_MS;
  upstreamFailureThreshold = UPSTREAM_FAILURE_THRESHOLD;
}

/**
 * The dependency is unreachable, as opposed to "the answer is that this CVE has
 * no score". The batch worker needs that distinction: a miss is a fact about the
 * CVE, an outage is a fact about the world, and only the second one is worth
 * backing off from and reporting.
 */
export class EpssUpstreamError extends Error {
  readonly reason: string;

  constructor(reason: string) {
    super(`EPSS upstream unavailable (${reason})`);
    this.name = 'EpssUpstreamError';
    this.reason = reason;
  }
}

export function isEpssUpstreamError(value: unknown): value is EpssUpstreamError {
  return value instanceof EpssUpstreamError;
}

/* ------------------------------------------------------------------------- *
 * Cache file
 * ------------------------------------------------------------------------- */

export interface EpssRetryState {
  failures: number;
  backoffMs: number;
  nextAttemptAt: number;
  lastErrorAt?: number;
}

const NO_RETRY: EpssRetryState = { failures: 0, backoffMs: 0, nextAttemptAt: 0, lastErrorAt: 0 };

function scoreOf(entry: CacheEntry | undefined): ScoreEntry | null {
  if (!entry || typeof entry !== 'object') return null;
  const v = entry as Record<string, unknown>;
  if (typeof v.score !== 'number' || !Number.isFinite(v.score)) return null;
  if (typeof v.percentile !== 'number' || !Number.isFinite(v.percentile)) return null;
  if (typeof v.fetchedAt !== 'number' || !Number.isFinite(v.fetchedAt)) return null;
  return { score: v.score, percentile: v.percentile, fetchedAt: v.fetchedAt };
}

function retryOf(entry: CacheEntry | undefined): EpssRetryState {
  const failures = Number(entry?.failures);
  if (!Number.isFinite(failures) || failures <= 0) return NO_RETRY;
  const num = (v: unknown): number => (Number.isFinite(Number(v)) ? Number(v) : 0);
  return { failures, backoffMs: num(entry?.backoffMs), nextAttemptAt: num(entry?.nextAttemptAt), lastErrorAt: num(entry?.lastErrorAt) };
}

function parseCacheFile(raw: string): CacheFile {
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return {};
    return parsed as CacheFile;
  } catch {
    return {};
  }
}

async function readCacheFile(cachePath: string): Promise<CacheFile> {
  try {
    return parseCacheFile(await fs.readFile(cachePath, 'utf8'));
  } catch {
    return {};
  }
}

/**
 * Bound the file. An unbounded per-CVE cache in a worker that never restarts is
 * a slow disk leak; the oldest entries go first, with the key as a stable
 * tie-break so a bulk write carrying one timestamp still evicts deterministically.
 */
function boundCache(cache: CacheFile, maxEntries: number): CacheFile {
  const keys = Object.keys(cache);
  if (keys.length <= maxEntries) return cache;
  keys.sort((a, b) => {
    const fa = Number(cache[a]?.fetchedAt) || 0;
    const fb = Number(cache[b]?.fetchedAt) || 0;
    if (fa !== fb) return fa - fb;
    return a < b ? -1 : a > b ? 1 : 0;
  });
  const kept = new Set(keys.slice(keys.length - maxEntries));
  const out: CacheFile = {};
  for (const key of keys) {
    if (kept.has(key)) out[key] = cache[key];
  }
  return out;
}

async function writeCacheFile(cachePath: string, cache: CacheFile, maxEntries: number): Promise<void> {
  try {
    await fs.mkdir(path.dirname(cachePath), { recursive: true });
    await fs.writeFile(cachePath, JSON.stringify(boundCache(cache, maxEntries), null, 2), 'utf8');
  } catch {
    // Cache writes are best-effort; a lookup must never fail because of them.
  }
}

/* ------------------------------------------------------------------------- *
 * Lookup
 * ------------------------------------------------------------------------- */

function normalizeCve(cveId: unknown): string | null {
  if (typeof cveId !== 'string') return null;
  const cve = cveId.trim().toUpperCase();
  return CVE_RE.test(cve) ? cve : null;
}

function clamp(n: number): number {
  if (!Number.isFinite(n)) return 0;
  return Math.max(0, Math.min(1, n));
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
    const clampedScore = clamp(score);
    if (percentile > 1) percentile = percentile / 100;
    return { score: clampedScore, percentile: clamp(percentile) };
  } catch {
    return null;
  }
}

type UpstreamAnswer =
  | { kind: 'score'; value: EpssResult }
  | { kind: 'no-score' }
  | { kind: 'unavailable'; reason: string };

/**
 * One dial to FIRST.org, classified.
 *
 * `no-score` and `unavailable` are the distinction this file exists to make. A
 * 404, a 400, or a 200 with an empty `data` array is the API ANSWERING: it
 * proves the dependency is up and that the CVE has no published score. Only a
 * transport error, a timeout, or a 5xx/429/408 counts as the dependency being
 * down, because only that one may suppress the next dial.
 */
async function dialFirst(cve: string, timeoutMs: number): Promise<UpstreamAnswer> {
  const now = Date.now();
  if (!epssShouldFetch(upstream, now)) {
    upstream.suppressedFetches += 1;
    return { kind: 'unavailable', reason: 'negative-cache-open' };
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetch(`${EPSS_API_BASE}?cve=${encodeURIComponent(cve)}`, {
      headers: { Accept: 'application/json', 'User-Agent': 'VMR-Intel/0.1.0' },
      signal: controller.signal,
    });
    if (resp.status === 408 || resp.status === 429 || resp.status >= 500) {
      upstream.lastError = `http-${resp.status}`;
      epssNoteUpstreamFailure(upstream, Date.now(), upstreamCooldownMs, upstreamFailureThreshold);
      return { kind: 'unavailable', reason: upstream.lastError };
    }
    if (!resp.ok) {
      epssNoteUpstreamSuccess(upstream);
      return { kind: 'no-score' };
    }
    const json: unknown = await resp.json();
    const parsed = parseEpssRow(json);
    epssNoteUpstreamSuccess(upstream);
    return parsed ? { kind: 'score', value: parsed } : { kind: 'no-score' };
  } catch (e) {
    // Transport error, abort (timeout), or an unparseable body: the request did
    // not complete, so the dependency is treated as unavailable rather than as
    // having answered.
    const reason = controller.signal.aborted ? `timeout-${timeoutMs}ms` : e instanceof Error ? e.name || 'error' : 'error';
    upstream.lastError = reason;
    epssNoteUpstreamFailure(upstream, Date.now(), upstreamCooldownMs, upstreamFailureThreshold);
    return { kind: 'unavailable', reason };
  } finally {
    clearTimeout(timer);
  }
}

export type EpssLookup =
  | { kind: 'score'; value: EpssResult }
  /** The dependency is down and a previous score is on record. NOT a fresh
   *  reading - a caller that records this as fresh is hiding an outage. */
  | { kind: 'stale'; value: EpssResult }
  /** The API answered: this CVE has no published score. */
  | { kind: 'no-score' }
  | { kind: 'unavailable'; reason: string };

export interface EpssSessionOptions {
  cachePath?: string;
  /** Injectable clock, in epoch ms. */
  now?: () => number;
  fetchTimeoutMs?: number;
  upstreamCooldownMs?: number;
  upstreamFailureThreshold?: number;
  maxCacheEntries?: number;
}

export interface EpssSession {
  readonly cachePath: string;
  /** Total. Never throws: a fresh score, a stale score, a miss, or an outage. */
  get(cveId: string): Promise<EpssLookup>;
  /** Explicit: throws `EpssUpstreamError` when the dependency is down, so the
   *  batch worker can tell an outage from a miss. */
  getForRefresh(cveId: string): Promise<EpssLookup>;
  record(cveId: string, value: EpssResult, at: number): void;
  noteFailure(cveId: string, state: EpssRetryState): void;
  retryState(cveId: string): EpssRetryState;
  close(): Promise<void>;
}

function boundedNumber(value: unknown, fallback: number, min: number, max: number): number {
  const n = Number(value);
  if (!Number.isFinite(n) || n < min || n > max) return fallback;
  return Math.floor(n);
}

/**
 * Open a batch-scoped EPSS session: the cache file is read once here and
 * written at most once, at `close()`. `getEpss` is a one-row session, so its
 * behaviour is unchanged; the worker holds one open across a whole batch.
 */
export async function openEpssSession(opts: EpssSessionOptions = {}): Promise<EpssSession> {
  const now = opts.now ?? Date.now;
  const cachePath = resolveEpssCachePath(opts.cachePath);
  const maxEntries = boundedNumber(opts.maxCacheEntries ?? process.env.EPSS_CACHE_MAX_ENTRIES, MAX_CACHE_ENTRIES, 1, 1_000_000);
  const fetchTimeoutMs = boundedNumber(opts.fetchTimeoutMs ?? process.env.EPSS_FETCH_TIMEOUT_MS, FETCH_TIMEOUT_MS, 500, 60_000);
  upstreamCooldownMs = boundedNumber(opts.upstreamCooldownMs ?? process.env.EPSS_UPSTREAM_COOLDOWN_MS, upstreamCooldownMs, 1_000, 6 * 3600 * 1000);
  upstreamFailureThreshold = boundedNumber(
    opts.upstreamFailureThreshold ?? process.env.EPSS_UPSTREAM_FAILURE_THRESHOLD,
    upstreamFailureThreshold,
    1,
    100,
  );

  const cache = await readCacheFile(cachePath);
  let dirty = false;
  let closed = false;
  let lastWriteAt = 0;

  const store = (cve: string, entry: CacheEntry): void => {
    cache[cve] = entry;
    dirty = true;
  };

  const lookup = async (cveId: string): Promise<EpssLookup> => {
    const cve = normalizeCve(cveId);
    if (!cve) return { kind: 'no-score' };
    const hit = scoreOf(cache[cve]);
    const at = now();
    if (hit && at - hit.fetchedAt < CACHE_TTL_MS) {
      return { kind: 'score', value: { score: hit.score, percentile: hit.percentile } };
    }
    const answer = await dialFirst(cve, fetchTimeoutMs);
    if (answer.kind === 'score') {
      store(cve, { ...answer.value, fetchedAt: at, failures: 0, backoffMs: 0, nextAttemptAt: 0 });
      return answer;
    }
    if (answer.kind === 'no-score') return answer;
    if (hit) return { kind: 'stale', value: { score: hit.score, percentile: hit.percentile } };
    return answer;
  };

  return {
    cachePath,
    get: lookup,
    async getForRefresh(cveId: string): Promise<EpssLookup> {
      const answer = await lookup(cveId);
      if (answer.kind === 'stale') throw new EpssUpstreamError('stale-cache-only');
      if (answer.kind === 'unavailable') throw new EpssUpstreamError(answer.reason);
      return answer;
    },
    record(cveId: string, value: EpssResult, at: number): void {
      const cve = normalizeCve(cveId);
      if (!cve) return;
      // A refreshed score clears the retry schedule: the CVE is healthy again.
      store(cve, {
        score: clamp(value.score),
        percentile: clamp(value.percentile),
        fetchedAt: at,
        failures: 0,
        backoffMs: 0,
        nextAttemptAt: 0,
      });
    },
    noteFailure(cveId: string, state: EpssRetryState): void {
      const cve = normalizeCve(cveId);
      if (!cve) return;
      // Carry a score through only if one is genuinely on record: a retry-only
      // entry must not read back as a score of zero.
      const hit = scoreOf(cache[cve]);
      store(cve, {
        ...(hit ?? {}),
        failures: Math.max(0, Math.floor(state.failures)),
        backoffMs: Math.max(0, Math.floor(state.backoffMs)),
        nextAttemptAt: Math.max(0, Math.floor(state.nextAttemptAt)),
        lastErrorAt: Math.max(0, Math.floor(state.lastErrorAt || 0)),
      });
    },
    retryState(cveId: string): EpssRetryState {
      const cve = normalizeCve(cveId);
      if (!cve) return NO_RETRY;
      return retryOf(cache[cve]);
    },
    async close(): Promise<void> {
      if (closed) return;
      closed = true;
      if (!dirty) return;
      dirty = false;
      const at = now();
      if (at - lastWriteAt < CACHE_WRITE_MIN_INTERVAL_MS) return;
      lastWriteAt = at;
      await writeCacheFile(cachePath, cache, maxEntries);
    },
  };
}

/**
 * One-CVE lookup. Never throws: an unreachable FIRST falls back to the stale
 * score on record, and a CVE with nothing cached resolves null. Prefer
 * `openEpssSession` when making several lookups.
 */
export async function getEpss(cveId: string): Promise<EpssResult | null> {
  let session: EpssSession | null = null;
  try {
    session = await openEpssSession();
    const answer = await session.get(cveId);
    // A read path cannot act on an outage, so the stale score is the best
    // answer available; the batch worker uses getForRefresh and says so.
    if (answer.kind === 'score' || answer.kind === 'stale') return answer.value;
    return null;
  } catch {
    return null;
  } finally {
    try {
      await session?.close();
    } catch {
      // Best-effort: a caller must never fail because the cache could not be written.
    }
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
