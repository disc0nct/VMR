/**
 * P2 Task 19 (WK-017) - bounded, validated EPSS refresh configuration.
 *
 * The worker used to read its own knobs straight out of the environment with no
 * validation at all:
 *
 *   - `EPSS_REFRESH !== 'off'` was only half of the scheduling condition, so
 *     `EPSS_REFRESH=off` plus a set interval armed the timers anyway.
 *   - `Number(process.env.EPSS_REFRESH_BATCH || 500)` went directly into
 *     Prisma's `take`. `EPSS_REFRESH_BATCH=0` silently selected nothing (the
 *     worker looked healthy and scored nothing); a negative or absurd value was
 *     never bounded.
 *   - `parseInt(EPSS_REFRESH_INTERVAL_MS)` fell back to 24h for anything
 *     unparseable, so a typo silently became "once a day" instead of an error.
 *
 * Everything an operator can set for this worker is parsed here, once, with
 * named bounds and an error that names the variable to fix. A rejected value is
 * never a warning: the worker refuses to schedule, because "run anyway with a
 * value I could not parse" is how a worker ends up doing unbounded or zero work.
 *
 * `off` takes precedence over every other setting. A disabled worker schedules
 * nothing and selects nothing, so the bounds on its remaining values are moot -
 * they are not validated, and the defaults are returned. That ordering is
 * deliberate and asserted: an operator who has switched the worker off must not
 * be met with a boot-time error about a batch size that will never be used.
 */
import path from 'node:path';
import { defaultEpssCachePath } from '../modules/intel/epss.js';

export class EpssConfigError extends Error {
  /** The environment variable an operator has to fix. */
  readonly variable: string;

  constructor(variable: string, detail: string) {
    super(`${variable} ${detail}`);
    this.name = 'EpssConfigError';
    this.variable = variable;
  }
}

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;

/**
 * Hard bounds. The batch ceiling is the important one: `take` is how much work a
 * single tick may do, and 5,000 sequential upstream lookups is already far more
 * than a bounded pass should attempt.
 */
export const EPSS_LIMITS = {
  minBatch: 1,
  maxBatch: 5_000,
  minIntervalMs: MINUTE,
  maxIntervalMs: 30 * DAY,
  minFetchTimeoutMs: 500,
  maxFetchTimeoutMs: 60_000,
  minBackoffBaseMs: MINUTE,
  maxBackoffBaseMs: DAY,
  minBackoffMaxMs: MINUTE,
  maxBackoffMaxMs: 7 * DAY,
  minCooldownMs: 1_000,
  maxCooldownMs: 6 * HOUR,
  minUpstreamFailureThreshold: 1,
  maxUpstreamFailureThreshold: 100,
  minCacheEntries: 1,
  maxCacheEntries: 1_000_000,
} as const;

export interface EpssConfigInput {
  enabled?: unknown;
  intervalMs?: unknown;
  batch?: unknown;
  fetchTimeoutMs?: unknown;
  backoffBaseMs?: unknown;
  backoffMaxMs?: unknown;
  upstreamCooldownMs?: unknown;
  upstreamFailureThreshold?: unknown;
  maxCacheEntries?: unknown;
  cachePath?: unknown;
}

export interface EpssConfig {
  enabled: boolean;
  intervalMs: number;
  batch: number;
  fetchTimeoutMs: number;
  backoffBaseMs: number;
  backoffMaxMs: number;
  upstreamCooldownMs: number;
  upstreamFailureThreshold: number;
  maxCacheEntries: number;
  cachePath: string;
}

export const EPSS_DEFAULTS: Omit<EpssConfig, 'cachePath'> = {
  enabled: true,
  intervalMs: DAY,
  batch: 500,
  // Unchanged from the pre-fix hard-coded value: bounding the dials, not the
  // per-dial timeout, is what this task changed.
  fetchTimeoutMs: 10_000,
  backoffBaseMs: HOUR,
  backoffMaxMs: DAY,
  upstreamCooldownMs: 15 * MINUTE,
  upstreamFailureThreshold: 3,
  maxCacheEntries: 50_000,
};

/** Values that read as "the operator switched this off". */
const OFF_VALUES = new Set(['off', '0', 'false', 'no', 'disabled', 'none']);
/** Values that read as "the operator left this on". */
const ON_VALUES = new Set(['on', '1', 'true', 'yes', 'enabled', 'default']);

/** Absent, null, and blank are all "not set" - an operator's shell and dotenv
 *  both produce empty strings, and failing on those would be hostile. */
function isSet(value: unknown): boolean {
  if (value === undefined || value === null) return false;
  if (typeof value === 'string' && value.trim() === '') return false;
  return true;
}

function parseEnabled(value: unknown, fallback: boolean): boolean {
  if (typeof value === 'boolean') return value;
  if (!isSet(value)) return fallback;
  const text = String(value).trim().toLowerCase();
  if (OFF_VALUES.has(text)) return false;
  if (ON_VALUES.has(text)) return true;
  throw new EpssConfigError(
    'EPSS_REFRESH',
    `must be one of ${[...ON_VALUES].join('|')} (on) or ${[...OFF_VALUES].join('|')} (off); got ${JSON.stringify(value)}`,
  );
}

function parseBoundedInt(variable: string, value: unknown, min: number, max: number, fallback: number): number {
  if (!isSet(value)) return fallback;
  const parsed = typeof value === 'number' ? value : Number(String(value).trim());
  if (!Number.isFinite(parsed) || !Number.isInteger(parsed) || parsed < min || parsed > max) {
    throw new EpssConfigError(variable, `must be an integer between ${min} and ${max}; got ${JSON.stringify(value)}`);
  }
  return parsed;
}

/**
 * Parse and bound one EPSS refresh configuration.
 *
 * Throws `EpssConfigError` for any value that is present but unusable. Callers
 * that cannot fail closed (the scheduler) log the error and do not schedule.
 */
export function parseEpssConfig(input: EpssConfigInput = {}, defaults: Omit<EpssConfig, 'cachePath'> = EPSS_DEFAULTS): EpssConfig {
  const enabled = parseEnabled(input.enabled, defaults.enabled);
  if (!enabled) {
    // `off` wins over everything else, including an out-of-range value for a
    // setting that a disabled worker never reads.
    return { ...defaults, enabled: false, cachePath: resolveEpssCachePath(input.cachePath) };
  }
  const config: EpssConfig = {
    enabled: true,
    intervalMs: parseBoundedInt('EPSS_REFRESH_INTERVAL_MS', input.intervalMs, EPSS_LIMITS.minIntervalMs, EPSS_LIMITS.maxIntervalMs, defaults.intervalMs),
    batch: parseBoundedInt('EPSS_REFRESH_BATCH', input.batch, EPSS_LIMITS.minBatch, EPSS_LIMITS.maxBatch, defaults.batch),
    fetchTimeoutMs: parseBoundedInt('EPSS_FETCH_TIMEOUT_MS', input.fetchTimeoutMs, EPSS_LIMITS.minFetchTimeoutMs, EPSS_LIMITS.maxFetchTimeoutMs, defaults.fetchTimeoutMs),
    backoffBaseMs: parseBoundedInt('EPSS_BACKOFF_BASE_MS', input.backoffBaseMs, EPSS_LIMITS.minBackoffBaseMs, EPSS_LIMITS.maxBackoffBaseMs, defaults.backoffBaseMs),
    backoffMaxMs: parseBoundedInt('EPSS_BACKOFF_MAX_MS', input.backoffMaxMs, EPSS_LIMITS.minBackoffMaxMs, EPSS_LIMITS.maxBackoffMaxMs, defaults.backoffMaxMs),
    upstreamCooldownMs: parseBoundedInt('EPSS_UPSTREAM_COOLDOWN_MS', input.upstreamCooldownMs, EPSS_LIMITS.minCooldownMs, EPSS_LIMITS.maxCooldownMs, defaults.upstreamCooldownMs),
    upstreamFailureThreshold: parseBoundedInt('EPSS_UPSTREAM_FAILURE_THRESHOLD', input.upstreamFailureThreshold, EPSS_LIMITS.minUpstreamFailureThreshold, EPSS_LIMITS.maxUpstreamFailureThreshold, defaults.upstreamFailureThreshold),
    maxCacheEntries: parseBoundedInt('EPSS_CACHE_MAX_ENTRIES', input.maxCacheEntries, EPSS_LIMITS.minCacheEntries, EPSS_LIMITS.maxCacheEntries, defaults.maxCacheEntries),
    cachePath: '',
  };
  if (config.backoffMaxMs < config.backoffBaseMs) {
    throw new EpssConfigError('EPSS_BACKOFF_MAX_MS', `must be greater than or equal to EPSS_BACKOFF_BASE_MS (${config.backoffBaseMs}); got ${config.backoffMaxMs}`);
  }
  config.cachePath = resolveEpssCachePath(input.cachePath);
  return config;
}

/**
 * Read the same configuration from an environment.
 *
 * `env` defaults to `process.env` and is injectable so a caller (or a test) can
 * parse a specific environment without mutating the process one.
 */
export function epssConfigFromEnv(env: NodeJS.ProcessEnv = process.env, defaults: Omit<EpssConfig, 'cachePath'> = EPSS_DEFAULTS): EpssConfig {
  return parseEpssConfig(
    {
      enabled: env.EPSS_REFRESH,
      intervalMs: env.EPSS_REFRESH_INTERVAL_MS,
      batch: env.EPSS_REFRESH_BATCH,
      fetchTimeoutMs: env.EPSS_FETCH_TIMEOUT_MS,
      backoffBaseMs: env.EPSS_BACKOFF_BASE_MS,
      backoffMaxMs: env.EPSS_BACKOFF_MAX_MS,
      upstreamCooldownMs: env.EPSS_UPSTREAM_COOLDOWN_MS,
      upstreamFailureThreshold: env.EPSS_UPSTREAM_FAILURE_THRESHOLD,
      maxCacheEntries: env.EPSS_CACHE_MAX_ENTRIES,
      cachePath: env.EPSS_CACHE_PATH,
    },
    defaults,
  );
}

/**
 * The EPSS score cache location, resolved from an override or the shipped
 * default. The default is imported from the module that owns the file so there
 * is exactly one resolution of it - the config parser does not restate the
 * path.
 */
function resolveEpssCachePath(override: unknown): string {
  const explicit = typeof override === 'string' ? override.trim() : '';
  if (explicit) return path.resolve(explicit);
  const fromEnv = (process.env.EPSS_CACHE_PATH || '').trim();
  if (fromEnv) return path.resolve(fromEnv);
  return path.resolve(defaultEpssCachePath());
}
