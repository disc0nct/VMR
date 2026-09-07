// Process-wide auto-remediation circuit breaker singleton.
// Kept in its own module so every importer shares one instance, and so the
// trigger path (inventory) can lazily import it without cycles.
import { RemediationBreaker, DEFAULT_BREAKER_CONFIG, type BreakerConfig } from './breaker.js';

// Tunable via env (documented in run-windows.ps1 header comment).
function cfgFromEnv(): BreakerConfig {
  const n = (k: string, d: number) => {
    const v = process.env[k];
    const x = v ? Number(v) : NaN;
    return Number.isFinite(x) && x > 0 ? x : d;
  };
  return {
    windowMs: n('REMEDIATION_BREAKER_WINDOW_MS', DEFAULT_BREAKER_CONFIG.windowMs),
    minSample: n('REMEDIATION_BREAKER_MIN_SAMPLE', DEFAULT_BREAKER_CONFIG.minSample),
    failureRateThreshold: (() => {
      const v = process.env.REMEDIATION_BREAKER_RATE;
      const x = v ? Number(v) : NaN;
      return Number.isFinite(x) && x > 0 && x <= 1 ? x : DEFAULT_BREAKER_CONFIG.failureRateThreshold;
    })(),
    consecutiveFailuresPerDevice: n('REMEDIATION_BREAKER_CONSECUTIVE', DEFAULT_BREAKER_CONFIG.consecutiveFailuresPerDevice),
    autoResetMs: n('REMEDIATION_BREAKER_AUTO_RESET_MS', DEFAULT_BREAKER_CONFIG.autoResetMs),
  };
}

const globalAny = globalThis as any;
export const remediationBreaker: RemediationBreaker =
  globalAny.__vmrRemediationBreaker ?? new RemediationBreaker(cfgFromEnv());
globalAny.__vmrRemediationBreaker = remediationBreaker;

export function getRemediationBreaker(): RemediationBreaker {
  return remediationBreaker;
}
