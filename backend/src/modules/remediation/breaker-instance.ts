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
// still REPLACED BY THE DEFAULT, and the RATE arm does the same for anything
// above 1. What changed is that the replacement is no longer SILENT: every
// substitution is named in a boot warning and reported by
// `breakerConfigSubstitutions()`, and `GET /api/v1/settings/auto-remediation`
// carries the list. The configured value is still not the value the breaker runs
// with — it is now impossible for that to go unnoticed.
//
// The decision NOT to refuse at boot is deliberate and is the product call: a
// typo in a safety interlock would otherwise stop the whole platform, and a
// breaker that cannot start is a worse outage than a breaker on its default.
// Failing OPEN on a dial is bounded (the default is a working configuration) and
// is now loud. Refusing would be fail-closed and total. This row stays open in
// the ledger because the substitution itself remains, and only the silence is
// closed.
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
 * ONE read of the dials, producing the configuration AND the substitutions that
 * produced it.
 *
 * Two outputs from one loop, deliberately. A second pass over
 * `REMEDIATION_BREAKER_DIALS` to work out what was thrown away would be a
 * restatement of the acceptability rule, and this repository has been bitten by a
 * restated expression four times — the two copies drift, and the copy that
 * reports is the one nobody reads.
 */
function readBreakerConfig(env: NodeJS.ProcessEnv): {
  config: BreakerConfig;
  substitutions: BreakerDialSubstitution[];
} {
  const byField: Record<string, number> = {
    windowMs: DEFAULT_BREAKER_CONFIG.windowMs,
    minSample: DEFAULT_BREAKER_CONFIG.minSample,
    failureRateThreshold: DEFAULT_BREAKER_CONFIG.failureRateThreshold,
    consecutiveFailuresPerDevice: DEFAULT_BREAKER_CONFIG.consecutiveFailuresPerDevice,
    autoResetMs: DEFAULT_BREAKER_CONFIG.autoResetMs,
  };
  const substitutions: BreakerDialSubstitution[] = [];
  for (const dial of REMEDIATION_BREAKER_DIALS) {
    const v = env[dial.variable];
    const x = v ? Number(v) : NaN;
    // The bounded dial carries its own upper bound; the rest only require a
    // positive number. Both arms DISCARD rather than refuse — see the note above
    // this function and ledger row OP-032 — and both now RECORD that they did.
    const acceptable = Number.isFinite(x) && x > 0 && (!('max' in dial) || x <= (dial as { max: number }).max);
    if (acceptable) {
      byField[dial.field] = x;
      continue;
    }
    const used = DEFAULT_BREAKER_CONFIG[dial.field as keyof typeof DEFAULT_BREAKER_CONFIG];
    byField[dial.field] = used;
    // AN UNSET DIAL IS NOT A SUBSTITUTION. Absent means "use the default", which
    // is what an absent dial means; reporting it would make every deployment
    // announce five problems it does not have, and a warning that is always
    // printed is a warning nobody reads.
    if (v === undefined) continue;
    substitutions.push({
      variable: dial.variable,
      field: dial.field,
      configured: v,
      used,
      reason: !v ? 'is empty' : !Number.isFinite(x) ? 'is not a number' : x <= 0 ? 'is not positive' : 'is above the maximum for a fraction dial',
    });
  }
  return { config: byField as unknown as BreakerConfig, substitutions };
}

/**
 * One dial an operator SET to a value the reader would not accept, and the
 * default that replaced it.
 */
export interface BreakerDialSubstitution {
  /** The environment variable as the operator wrote it. */
  variable: string;
  /** The `BreakerConfig` key the value would have landed in. */
  field: string;
  /** Exactly what was configured, so the message can quote it back verbatim. */
  configured: string;
  /** The default that is actually in force. */
  used: number;
  /** Why the configured value was not usable. */
  reason: string;
}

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
  return readBreakerConfig(env).config;
}

/**
 * What `breakerConfigFromEnv` would DISCARD from this environment, from the same
 * loop. `env` is injectable for the same reason and for the same guard: a test
 * that cannot ask the question cannot assert the answer, and the singleton below
 * only ever reports on `process.env`.
 */
export function breakerConfigSubstitutionsFor(
  env: NodeJS.ProcessEnv = process.env,
): BreakerDialSubstitution[] {
  return readBreakerConfig(env).substitutions;
}

let bootSubstitutions: BreakerDialSubstitution[] = [];

/**
 * The substitutions that were in force when this process read its environment.
 *
 * Read-only, because it is a report about a decision already made: changing the
 * running breaker's configuration is `REMEDIATION_BREAKER_*` plus a restart, and
 * a setter here would be a second way to do the same thing with none of the
 * guarantees.
 */
export function breakerConfigSubstitutions(): readonly BreakerDialSubstitution[] {
  return bootSubstitutions;
}

const globalAny = globalThis as any;

// Read the environment ONCE, and publish both halves of the answer. The warn
// runs at import, which is boot: an operator reading a startup log sees exactly
// which safety dial they configured is not the one in force.
const bootRead = readBreakerConfig(process.env);
bootSubstitutions = bootRead.substitutions;
for (const s of bootSubstitutions) {
  console.warn(
    `[breaker] ${s.variable}="${s.configured}" ${s.reason}; running the DEFAULT ${s.used} for ${s.field}. ` +
      'The configured value is DISCARDED, not refused, so the platform still starts - fix the value or the ' +
      'breaker in force is not the one you configured.',
  );
}

export const remediationBreaker: RemediationBreaker =
  globalAny.__vmrRemediationBreaker ?? new RemediationBreaker(bootRead.config);
globalAny.__vmrRemediationBreaker = remediationBreaker;

export function getRemediationBreaker(): RemediationBreaker {
  return remediationBreaker;
}
