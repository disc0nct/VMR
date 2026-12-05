import { EOL_RISK_UPLIFT, EOL_SLA_DAYS } from './lifecycle.js';

export interface RiskInput {
  cvss?: number | null;
  isKev: boolean;
  exploitMaturity?: number; // 0-10 (0=none, 10=weaponized)
  criticality: number; // 1-4 (tier)
  exposure?: number; // 0-10 (0=isolated, 10=internet-facing)
  businessModifier?: number;
  internetFacing?: boolean;
  hasExploit?: boolean;
}

/** Dynamic by design: operators can enable the model without rebuilding, and
 * every value except exactly 1/true (case-insensitive) keeps v1 behaviour. */
export function isRiskModelV2Enabled(): boolean {
  const value = process.env.RISK_MODEL_V2;
  return value === '1' || value?.toLowerCase() === 'true';
}

export function exposureScore(input: Pick<RiskInput, 'exposure' | 'internetFacing'>): number {
  if (input.exposure != null) return Math.max(0, Math.min(10, input.exposure));
  if (input.internetFacing) return 8;
  return 2; // default internal
}

export function exploitScore(input: Pick<RiskInput, 'exploitMaturity' | 'hasExploit' | 'isKev'>): number {
  if (input.exploitMaturity != null) return Math.max(0, Math.min(10, input.exploitMaturity));
  if (input.isKev) return 9; // KEV implies weaponized
  if (input.hasExploit) return 7;
  return 0;
}

export function computeRiskScore(input: RiskInput): number {
  const cvss = input.cvss ?? 0;
  const kevScore = input.isKev ? 20 : 0;
  const exploit = exploitScore(input) * 0.3;
  const critMap: Record<number, number> = { 1: 1, 2: 4, 3: 7, 4: 10 };
  const crit = (critMap[input.criticality] ?? 4) * 0.3 * 10; // scale to ~30
  const exposure = exposureScore(input) * 0.2 + (input.internetFacing ? 5 : 0); // extra +5 for internet-facing as per spec
  const mod = input.businessModifier ?? 0;
  const raw = cvss * 4 + kevScore + exploit + crit + exposure + mod;
  return Math.max(0, Math.min(100, Math.round(raw)));
}

/** Effective SLA window, including the EOL cap. Shared by due-date derivation
 * and the read-only model diff so a reported bucket cannot drift from routing. */
export function slaDaysFor(riskScore: number, isKev: boolean, cvss?: number | null, lifecycleState = ''): number {
  let days = 60;
  if (isKev || (cvss && cvss >= 9)) days = riskScore >= 90 ? 1 : 7;
  else if (riskScore >= 70) days = 14;
  else if (riskScore >= 40) days = 30;
  else days = 60;
  const cap = eolSlaCap(lifecycleState);
  return cap == null ? days : Math.min(days, cap);
}

export function computeSlaDue(riskScore: number, isKev: boolean, cvss?: number | null, now: Date = new Date()): Date {
  const due = new Date(now);
  due.setDate(due.getDate() + slaDaysFor(riskScore, isKev, cvss));
  return due;
}

/**
 * EOL devices carry risk that per-CVE scoring cannot see (the vendor no longer
 * ships fixes, so exposure only grows). `eol` state adds a flat uplift capped
 * at 100; every other lifecycle state passes the score through untouched.
 */
export function applyEolUplift(riskScore: number, state: string): number {
  if (state !== 'eol') return riskScore;
  return Math.max(0, Math.min(100, riskScore + EOL_RISK_UPLIFT));
}

/** Compressed SLA window in days for EOL devices; null = no EOL compression. */
export function eolSlaCap(state: string): number | null {
  return state === 'eol' ? EOL_SLA_DAYS : null;
}
