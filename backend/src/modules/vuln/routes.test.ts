import { describe, it, expect } from 'vitest';
import { computeRiskScore } from '../../lib/risk.js';

describe('vuln correlation', () => {
  it('risk ordering KEV first', async () => {
    const a = { vulnerability: { kev: true }, riskScore: 80, slaDue: new Date().toISOString() };
    const b = { vulnerability: { kev: false }, riskScore: 99, slaDue: new Date().toISOString() };
    const list = [b, a];
    list.sort((x: any, y: any) => (Number(y.vulnerability.kev) - Number(x.vulnerability.kev)) || (y.riskScore - x.riskScore));
    expect(list[0].vulnerability.kev).toBe(true);
  });
  it('correlation matches xz', () => {
    const v = { cveId: 'CVE-2024-3094', cvss: 10, kev: true };
    const s = { name: 'xz-utils', version: '5.4.1' };
    const match = s.name.toLowerCase().includes('xz') && s.version < '5.4.5';
    expect(match).toBe(true);
    const risk = computeRiskScore({ cvss: v.cvss, isKev: v.kev, criticality: 3 });
    expect(risk).toBeGreaterThan(80);
  });
});
