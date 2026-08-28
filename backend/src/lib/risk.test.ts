import { describe, it, expect } from 'vitest';
import { computeRiskScore, computeSlaDue } from './risk.js';

describe('risk engine', () => {
  it('scores KEV critical correctly', () => {
    const score = computeRiskScore({ cvss: 9.8, isKev: true, criticality: 4, exposure: 8 });
    expect(score).toBeGreaterThanOrEqual(90);
  });
  it('caps at 100', () => {
    const score = computeRiskScore({ cvss: 10, isKev: true, criticality: 4, exposure: 10, exploitMaturity: 10 });
    expect(score).toBeLessThanOrEqual(100);
  });
  it('floors at 0', () => {
    const score = computeRiskScore({ cvss: 0, isKev: false, criticality: 1, exposure: 0 });
    expect(score).toBeGreaterThanOrEqual(0);
  });
  it('sla due for KEV is 1 or 7 days', () => {
    const due = computeSlaDue(96, true, 9.8);
    const diff = (due.getTime() - Date.now()) / 86400000;
    expect(diff).toBeGreaterThan(0.5);
    expect(diff).toBeLessThan(8);
  });
});
