import { afterEach, describe, expect, it, vi } from 'vitest';
import { computeRiskScore, isRiskModelV2Enabled } from './risk.js';
import { findingRiskFor, nextSlaDue } from './finding-risk.js';

const NOW = new Date('2026-11-29T12:00:00.000Z');
const vuln = { cvss: 7.5, kev: false, epss: null, aliases: null };
const internal = { criticality: 3, lifecycleState: 'supported', internetFacing: null, portsJson: '[]', servicesJson: '[]', portsAt: null };

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllEnvs();
});

describe('RISK_MODEL_V2', () => {
  it.each([
    [undefined, false],
    ['', false],
    ['0', false],
    ['false', false],
    ['yes', false],
    [' true ', false],
    ['1', true],
    ['true', true],
    ['TRUE', true],
    ['TrUe', true],
  ] as const)('reads %s dynamically as %s', (value, expected) => {
    if (value === undefined) vi.stubEnv('RISK_MODEL_V2', undefined);
    else vi.stubEnv('RISK_MODEL_V2', value);
    expect(isRiskModelV2Enabled()).toBe(expected);
  });

  it('keeps exact v1 score and SLA behavior while the flag is off', () => {
    vi.useFakeTimers();
    vi.setSystemTime(NOW);
    vi.stubEnv('RISK_MODEL_V2', 'false');
    const exposed = { ...internal, internetFacing: true, portsJson: JSON.stringify([{ port: 443, state: 'LISTEN', local: '0.0.0.0:443' }]), portsAt: NOW };
    expect(findingRiskFor(vuln, exposed)).toEqual({
      riskScore: 51,
      slaDue: new Date('2026-12-29T12:00:00.000Z'),
    });
  });

  it('uses only fresh observed exposure when enabled and never infers internet-facing from ports', () => {
    vi.useFakeTimers();
    vi.setSystemTime(NOW);
    vi.stubEnv('RISK_MODEL_V2', '1');
    const observed = { ...internal, portsJson: JSON.stringify([{ port: 443, state: 'LISTEN', local: '0.0.0.0:443' }]), portsAt: NOW };
    expect(findingRiskFor(vuln, observed).riskScore).toBe(52);
    expect(findingRiskFor(vuln, internal, { riskModelV2: false }).riskScore).toBe(51);
    expect(findingRiskFor(vuln, { ...observed, portsAt: new Date('2026-11-01T12:00:00.000Z') }).riskScore).toBe(51);
  });

  it('treats null internet-facing as unknown, not as an operator No assertion', () => {
    vi.useFakeTimers();
    vi.setSystemTime(NOW);
    vi.stubEnv('RISK_MODEL_V2', 'true');
    const unknown = { ...internal, portsJson: JSON.stringify([{ port: 443, state: 'LISTEN', local: '0.0.0.0:443' }]), portsAt: NOW };
    expect(findingRiskFor(vuln, unknown).riskScore).toBe(52);
    expect(findingRiskFor(vuln, { ...unknown, internetFacing: false }).riskScore).toBe(52);
  });

  it('adds 6.2 raw points for explicit internet-facing before rounding and clamp', () => {
    const base = computeRiskScore({ cvss: 7.5, isKev: false, criticality: 3, exposure: 2, internetFacing: false });
    const explicit = computeRiskScore({ cvss: 7.5, isKev: false, criticality: 3, exposure: 8, internetFacing: true });
    // Raw scores are 51.4 and 57.6: exactly +6.2, then each is rounded.
    expect(base).toBe(51);
    expect(explicit).toBe(58);
    vi.stubEnv('RISK_MODEL_V2', 'true');
    expect(findingRiskFor(vuln, { ...internal, internetFacing: true }).riskScore).toBe(58);
  });

  it('preserves EOL uplift, the EOL SLA cap, and forced-v1 parity for EOL devices', () => {
    vi.useFakeTimers();
    vi.setSystemTime(NOW);
    vi.stubEnv('RISK_MODEL_V2', 'true');
    const eol = { ...internal, lifecycleState: 'eol', internetFacing: true };
    expect(findingRiskFor(vuln, eol)).toEqual({
      riskScore: 73,
      slaDue: new Date('2026-12-13T12:00:00.000Z'),
    });
    expect(findingRiskFor(vuln, eol, { riskModelV2: false })).toEqual({
      riskScore: 66,
      slaDue: new Date('2026-12-14T12:00:00.000Z'),
    });
  });

  it('uses one injected now for exposure freshness and both model due dates', () => {
    const device = { ...internal, portsJson: JSON.stringify([{ port: 443, state: 'LISTEN', local: '0.0.0.0:443' }]), portsAt: new Date('2026-11-22T12:00:00.000Z') };
    expect(findingRiskFor(vuln, device, { riskModelV2: true, now: NOW }).riskScore).toBe(52);
    expect(findingRiskFor(vuln, device, { riskModelV2: true, now: new Date('2026-11-29T12:00:00.001Z') }).riskScore).toBe(51);
    expect(findingRiskFor(vuln, device, { riskModelV2: true, now: new Date('2026-11-22T11:59:59.999Z') }).riskScore).toBe(51);
  });
});

describe('nextSlaDue', () => {
  const computed = new Date('2026-12-29T12:00:00.000Z');
  it('uses the computed deadline for a new finding', () => {
    expect(nextSlaDue(null, computed)).toEqual(computed);
    expect(nextSlaDue(undefined, computed)).toEqual(computed);
  });
  it('preserves an earlier existing deadline', () => {
    expect(nextSlaDue(new Date('2026-12-01T12:00:00.000Z'), computed)).toEqual(new Date('2026-12-01T12:00:00.000Z'));
    expect(nextSlaDue('2026-12-01T12:00:00.000Z', computed)).toEqual(new Date('2026-12-01T12:00:00.000Z'));
  });
  it('tightens a later or invalid existing deadline to the computed one', () => {
    expect(nextSlaDue(new Date('2027-01-01T12:00:00.000Z'), computed)).toEqual(computed);
    expect(nextSlaDue('not-a-date', computed)).toEqual(computed);
  });
});
