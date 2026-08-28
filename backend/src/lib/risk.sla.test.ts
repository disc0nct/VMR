import { describe, it, expect } from 'vitest';
import { computeRiskScore, computeSlaDue, exploitScore, exposureScore } from './risk.js';
import { checkOverdue } from '../worker/slaChecker.js';

describe('risk sla hardening', () => {
  it('exposureScore internet-facing', () => {
    expect(exposureScore({ internetFacing: true })).toBe(8);
    expect(exposureScore({ exposure: 10 })).toBe(10);
  });
  it('exploitScore KEV', () => {
    expect(exploitScore({ isKev: true })).toBe(9);
    expect(exploitScore({ hasExploit: true, isKev: false })).toBe(7);
  });
  it('computeRisk internet-facing adds exposure', () => {
    const a = computeRiskScore({ cvss: 7.5, isKev: false, criticality: 3, internetFacing: false });
    const b = computeRiskScore({ cvss: 7.5, isKev: false, criticality: 3, internetFacing: true });
    expect(b).toBeGreaterThan(a);
  });
  it('sla overdue checker returns shape', async () => {
    const res = await checkOverdue();
    expect(res).toHaveProperty('overdue');
    expect(Array.isArray(res.overdue)).toBe(true);
  });
});
