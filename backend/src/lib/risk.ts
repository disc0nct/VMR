export interface RiskInput {
  cvss?: number | null;
  isKev: boolean;
  exploitMaturity?: number; // 0-10
  criticality: number; // 1-4
  exposure?: number; // 0-10
  businessModifier?: number;
}
export function computeRiskScore(input: RiskInput): number {
  const cvss = input.cvss ?? 0;
  const kevScore = input.isKev ? 20 : 0;
  const exploit = (input.exploitMaturity ?? 0) * 0.3;
  const critMap: Record<number, number> = { 1: 1, 2: 4, 3: 7, 4: 10 };
  const crit = (critMap[input.criticality] ?? 4) * 0.3 * 10; // scale to ~30
  const exposure = (input.exposure ?? 0) * 0.2;
  const mod = input.businessModifier ?? 0;
  const raw = cvss * 4 + kevScore + exploit + crit + exposure + mod;
  return Math.max(0, Math.min(100, Math.round(raw)));
}

export function computeSlaDue(riskScore: number, isKev: boolean, cvss?: number | null): Date {
  const now = new Date();
  let days = 60;
  if (isKev || (cvss && cvss >= 9)) days = riskScore >= 90 ? 1 : 7;
  else if (riskScore >= 70) days = 14;
  else if (riskScore >= 40) days = 30;
  else days = 60;
  const due = new Date(now);
  due.setDate(due.getDate() + days);
  return due;
}
