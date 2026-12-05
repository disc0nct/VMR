/**
 * Single canonical finding risk/SLA derivation (round-5 C1/C2/C3 fix).
 *
 * The formula used to live in FOUR places with three variants (exposure:0 in
 * the intel ingestor, missing EPSS in lifecycle-sync, ||3 vs raw criticality)
 * - stored riskScore drifted ±1 between writers, and near the 40/70/90
 * boundaries that FLIPS SLA buckets. Every writer MUST call findingRiskFor().
 *
 * Conventions preserved (regression-locked):
 *  - computeRiskScore defaults for unspecified exposure/internetFacing (never
 *    the ingestor's exposure:0 override);
 *  - EPSS feeds exploitMaturity (epssToExploitScore) when present;
 *  - detector findings (EOL-* / lifecycle-detector alias) are PINNED: the
 *    helper never recomputes them (callers must skip - see isDetectorVuln);
 *  - EOL devices: +15 uplift, SLA compressed to the 15-day cap (min()).
 */
import { computeRiskScore, computeSlaDue, applyEolUplift, eolSlaCap, isRiskModelV2Enabled } from './risk.js';
import { deriveAssetExposure } from './asset-exposure.js';
import { epssToExploitScore } from '../modules/intel/epss.js';
import { FINDING_OPERATOR_CLOSED } from './statuses.js';

export function epssMaturity(v: any): number | undefined {
  return v && typeof v.epss === 'number' ? epssToExploitScore(v.epss) : undefined;
}

/** EOL detector vulnerabilities are pinned - never recomputed (idempotence +
 * the pinned-95 contract from lifecycle-sync). Exported for all callers. */
export function isDetectorVuln(vuln: any): boolean {
  return String(vuln?.cveId || '').startsWith('EOL-') || String(vuln?.aliases || '').includes('lifecycle-detector');
}

export interface FindingRiskOptions {
  /** Explicit override for the read-only diff and regression fixtures. */
  riskModelV2?: boolean;
  /** One clock for exposure freshness, due-date derivation and EOL capping. */
  now?: Date;
}

export function findingRiskFor(vuln: any, device: any, options?: FindingRiskOptions): { riskScore: number; slaDue: Date } {
  const now = options?.now ?? new Date();
  const v2 = options?.riskModelV2 ?? isRiskModelV2Enabled();
  const asset = v2 ? deriveAssetExposure(device || {}, now) : null;
  const base = computeRiskScore({
    cvss: vuln?.cvss ?? null,
    isKev: vuln?.kev === true,
    criticality: device?.criticality || 3,
    exploitMaturity: epssMaturity(vuln),
    ...(asset ? { exposure: asset.exposure, internetFacing: asset.internetFacing } : {}),
  });
  const riskScore = applyEolUplift(base, String(device?.lifecycleState || ''));
  const due = computeSlaDue(riskScore, vuln?.kev === true, vuln?.cvss ?? null, now);
  const capDays = eolSlaCap(String(device?.lifecycleState || ''));
  const slaDue = capDays == null ? due : new Date(Math.min(due.getTime(), now.getTime() + capDays * 86400000));
  return { riskScore, slaDue };
}

/** Recomputes may tighten a deadline but must never move an existing one later. */
export function nextSlaDue(existing: Date | string | null | undefined, computed: Date): Date {
  if (existing == null) return computed;
  const at = existing instanceof Date ? existing.getTime() : new Date(existing).getTime();
  return Number.isFinite(at) && at < computed.getTime() ? new Date(at) : computed;
}

/** Statuses a background recompute may touch: never pinned detectors, never
 * operator terminal decisions, never resolved rows. */
export const RISK_RECOMPUTABLE_STATUSES: readonly string[] = ['open', 'triaged', 'remediation_approved', 'in_progress', 'failed'];
export const RISK_PROTECTED_STATUSES: readonly string[] = ['verified_fixed', 'verified', ...FINDING_OPERATOR_CLOSED];
