// Process-wide auto-remediation circuit breaker singleton.
// Kept in its own module so every importer shares one instance, and so the
// trigger path (inventory) can lazily import it without cycles.
import { RemediationBreaker, DEFAULT_BREAKER_CONFIG, type BreakerConfig } from './breaker.js';

/**
 * WHERE THESE DIALS ARE DOCUMENTED, as DATA rather than as prose in a comment.
 *
 * This used to be a comment saying "(documented in run-windows.ps1 header
 * comment)". Measured on the shipped file: `Select-String -Path run-windows.ps1
 * -Pattern breaker` returns ZERO matches, so that was a pointer to documentation
 * that does not exist — the shape of `OP-031`, where a documented escape hatch
 * could not be opened, except that here there was never any documentation to
 * open.
 *
 * A pointer in a comment cannot be checked, and an unchecked pointer is how the
 * next drift arrives, so it is a value now. `backend/tests/op032-env-dials.test.ts`
 * reads THIS, demands the file exists, and demands it actually carries the dials
 * — so a pointer that names a real file with the wrong contents fails too, which
 * is the more likely way this comes back.
 */
export const REMEDIATION_BREAKER_DOC_POINTER = 'backend/.env.example';

// Tunable via env, and documented in the file named by
// REMEDIATION_BREAKER_DOC_POINTER above.
//
// WHAT IS STILL WRONG, AND IS NOT FIXED HERE, so the next reader does not
// assume the knobs are safe: a value that is unparseable, zero or negative is
// SILENTLY REPLACED BY THE DEFAULT, and the RATE arm does the same for anything
// above 1. No log, no counter, no error. A breaker dial an operator sets badly is
// discarded and the platform runs a breaker they did not configure, while their
// configuration file says they set it. Making this refuse instead of fall back
// means refusing platform boot over a typo in a SAFETY interlock — a
// fail-closed-vs-fail-open product decision, not a documentation fix — so it is
// raised in the ledger as OP-032 rather than taken here.
/**
 * ONE enumeration of the breaker dials, in the module that reads them.
 *
 * Same reason as `EPSS_DIALS` in `worker/epss-config.ts`, and the reason is the
 * drift half rather than the tidiness half: a guard for "the example documents
 * every dial the reader reads" is only exhaustive if the list it walks is the
 * reader's own. A hand-written key list is green the moment a dial is added and
 * the list is not, which is the guard that passes the next drift.
 *
 * `field` is the `BreakerConfig` key the value lands in, and `bounded` marks the
 * one dial with a range: the rate is a FRACTION, and the reader refuses a value
 * above 1 by falling back rather than by throwing. It is here so the guard reads
 * the shape from the reader instead of restating which dial is the odd one.
 */
export const REMEDIATION_BREAKER_DIALS = [
  { variable: 'REMEDIATION_BREAKER_WINDOW_MS', field: 'windowMs' },
  { variable: 'REMEDIATION_BREAKER_MIN_SAMPLE', field: 'minSample' },
  { variable: 'REMEDIATION_BREAKER_RATE', field: 'failureRateThreshold', bounded: true, min: 0, max: 1 },
  { variable: 'REMEDIATION_BREAKER_CONSECUTIVE', field: 'consecutiveFailuresPerDevice' },
  { variable: 'REMEDIATION_BREAKER_AUTO_RESET_MS', field: 'autoResetMs' },
] as const;

/**
 * Read the breaker configuration out of an environment.
 *
 * `env` is injectable and defaults to `process.env` for the same reason
 * `epssConfigFromEnv` takes one: the singleton below is built ONCE at import and
 * memoised on `globalThis`, so a caller that wants to know what a given set of
 * variables would produce has no other way to ask. Without this seam the only
 * observable is the constructed instance, and a guard over it cannot tell a
 * reader that honours the environment from one that was built before the
 * variables were set.
 */
export function breakerConfigFromEnv(env: NodeJS.ProcessEnv = process.env): BreakerConfig {
  const n = (k: string, d: number) => {
    const v = env[k];
    const x = v ? Number(v) : NaN;
    return Number.isFinite(x) && x > 0 ? x : d;
  };
  const byField: Record<string, number> = {
    windowMs: DEFAULT_BREAKER_CONFIG.windowMs,
    minSample: DEFAULT_BREAKER_CONFIG.minSample,
    failureRateThreshold: DEFAULT_BREAKER_CONFIG.failureRateThreshold,
    consecutiveFailuresPerDevice: DEFAULT_BREAKER_CONFIG.consecutiveFailuresPerDevice,
    autoResetMs: DEFAULT_BREAKER_CONFIG.autoResetMs,
  };
  for (const dial of REMEDIATION_BREAKER_DIALS) {
    const v = env[dial.variable];
    const x = v ? Number(v) : NaN;
    // The bounded dial carries its own upper bound; the rest only require a
    // positive number. Both arms DISCARD rather than refuse — see the note
    // above this function and ledger row OP-032.
    const acceptable = Number.isFinite(x) && x > 0 && (!('max' in dial) || x <= (dial as { max: number }).max);
    byField[dial.field] = acceptable ? x : DEFAULT_BREAKER_CONFIG[dial.field as keyof typeof DEFAULT_BREAKER_CONFIG];
  }
  return byField as unknown as BreakerConfig;
}

const globalAny = globalThis as any;
export const remediationBreaker: RemediationBreaker =
  globalAny.__vmrRemediationBreaker ?? new RemediationBreaker(breakerConfigFromEnv());
globalAny.__vmrRemediationBreaker = remediationBreaker;

export function getRemediationBreaker(): RemediationBreaker {
  return remediationBreaker;
}
