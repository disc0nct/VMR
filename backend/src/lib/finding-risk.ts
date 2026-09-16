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
import { computeRiskScore, computeSlaDue, applyEolUplift, eolSlaCap } from './risk.js';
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

export function findingRiskFor(vuln: any, device: any): { riskScore: number; slaDue: Date } {
  const base = computeRiskScore({
    cvss: vuln?.cvss ?? null,
    isKev: vuln?.kev === true,
    criticality: device?.criticality || 3,
    exploitMaturity: epssMaturity(vuln),
  });
  const riskScore = applyEolUplift(base, String(device?.lifecycleState || ''));
  const due = computeSlaDue(riskScore, vuln?.kev === true, vuln?.cvss ?? null);
  const capDays = eolSlaCap(String(device?.lifecycleState || ''));
  const slaDue = capDays == null ? due : new Date(Math.min(due.getTime(), Date.now() + capDays * 86400000));
  return { riskScore, slaDue };
}

/** Statuses a background recompute may touch: never pinned detectors, never
 * operator terminal decisions, never resolved rows. */
export const RISK_RECOMPUTABLE_STATUSES: readonly string[] = ['open', 'triaged', 'remediation_approved', 'in_progress', 'failed'];
export const RISK_PROTECTED_STATUSES: readonly string[] = ['verified_fixed', 'verified', ...FINDING_OPERATOR_CLOSED];
