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

/**
 * ONE enumeration of the bounded dials, in ONE place, which the parser and the
 * environment reader BOTH iterate.
 *
 * WHY THIS TABLE EXISTS RATHER THAN EIGHT CALL SITES. Every dial below refuses
 * an out-of-range value with an error that names the variable, so an operator
 * who sets one has to guess its bound or read this file. That is only tolerable
 * if the bounds are DISCOVERABLE from the file an operator configures, which
 * makes `.env.example` a standing claim about this module. A claim that can go
 * stale is worse than no claim, and the last version of that guard took a
 * per-line reading of the example and could only catch the drift it was written
 * against.
 *
 * So the guard is derived from the READER: it imports this table and demands a
 * documented line per row. The table is not documentation of the reader, it is
 * a projection of it - `parseEpssConfig` below builds its result by iterating
 * these rows, and `epssConfigFromEnv` reads each row's `variable` off the
 * environment. A dial added to the parser is a row here, and a row here is a
 * line the example must carry.
 *
 * `min`/`max` are the `EPSS_LIMITS` values themselves rather than copies, so
 * widening a bound cannot be done in one place and forgotten in the other.
 */
export const EPSS_DIALS = [
  { variable: 'EPSS_REFRESH_INTERVAL_MS', field: 'intervalMs', min: EPSS_LIMITS.minIntervalMs, max: EPSS_LIMITS.maxIntervalMs },
  { variable: 'EPSS_REFRESH_BATCH', field: 'batch', min: EPSS_LIMITS.minBatch, max: EPSS_LIMITS.maxBatch },
  { variable: 'EPSS_FETCH_TIMEOUT_MS', field: 'fetchTimeoutMs', min: EPSS_LIMITS.minFetchTimeoutMs, max: EPSS_LIMITS.maxFetchTimeoutMs },
  { variable: 'EPSS_BACKOFF_BASE_MS', field: 'backoffBaseMs', min: EPSS_LIMITS.minBackoffBaseMs, max: EPSS_LIMITS.maxBackoffBaseMs },
  // `atLeast` is a bound on a PAIR, and a per-dial check cannot see it: both
  // values can be individually in range and still be refused together. It is
  // declared here rather than restated by whatever checks it, for the same
  // reason the bounds are: the reader is the only place that knows.
  { variable: 'EPSS_BACKOFF_MAX_MS', field: 'backoffMaxMs', min: EPSS_LIMITS.minBackoffMaxMs, max: EPSS_LIMITS.maxBackoffMaxMs, atLeast: 'EPSS_BACKOFF_BASE_MS' },
  { variable: 'EPSS_UPSTREAM_COOLDOWN_MS', field: 'upstreamCooldownMs', min: EPSS_LIMITS.minCooldownMs, max: EPSS_LIMITS.maxCooldownMs },
  { variable: 'EPSS_UPSTREAM_FAILURE_THRESHOLD', field: 'upstreamFailureThreshold', min: EPSS_LIMITS.minUpstreamFailureThreshold, max: EPSS_LIMITS.maxUpstreamFailureThreshold },
  { variable: 'EPSS_CACHE_MAX_ENTRIES', field: 'maxCacheEntries', min: EPSS_LIMITS.minCacheEntries, max: EPSS_LIMITS.maxCacheEntries },
] as const;

export type EpssDialVariable = (typeof EPSS_DIALS)[number]['variable'];
export type EpssDialField = (typeof EPSS_DIALS)[number]['field'];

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
  // Iterated, not restated: see EPSS_DIALS. A dial is a row, so it is parsed,
  // defaulted, exported to the environment reader and documented from the same
  // object, and there is no fourth place to forget.
  const config = { enabled: true, cachePath: '' } as EpssConfig;
  for (const dial of EPSS_DIALS) {
    const value = parseBoundedInt(
      dial.variable,
      input[dial.field],
      dial.min,
      dial.max,
      defaults[dial.field],
    );
    config[dial.field] = value;
  }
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
  // The dial rows supply the variable names, so a new row is picked up from the
  // environment the moment it exists. The two non-bounded settings stay named
  // here: `EPSS_REFRESH` is a word not a number, and `EPSS_CACHE_PATH` is a
  // path, and neither has a range to refuse.
  const input: EpssConfigInput = { enabled: env.EPSS_REFRESH, cachePath: env.EPSS_CACHE_PATH };
  for (const dial of EPSS_DIALS) {
    input[dial.field] = env[dial.variable as keyof NodeJS.ProcessEnv];
  }
  return parseEpssConfig(input, defaults);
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
