import { describe, expect, it } from 'vitest';
import { derivePostureCounts, effectivePostureTime, normalizePostureFindings } from './posture-report.js';

describe('posture report normalization', () => {
  it('merges rows sharing a check id, fails closed on status, keeps max severity and every distinct detail', () => {
    const rows = normalizePostureFindings([
      { checkId: 'ssh-7408', title: 'SSH', status: 'warn', severity: 'medium', detail: 'AllowTcpForwarding', suggestion: 'disable forwarding', cisId: '1.1' },
      { checkId: 'SSH-7408', title: 'Weak SSH', status: 'fail', severity: 'high', detail: 'PermitRootLogin', suggestion: 'disable root login', cisId: '1.2' },
      { checkId: 'SSH-7408', status: 'warn', severity: 'low', detail: 'AllowTcpForwarding', suggestion: 'disable forwarding' },
    ]);

    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({
      checkId: 'SSH-7408',
      status: 'fail',
      severity: 'high',
      title: 'SSH',
      cisId: '1.1',
    });
    expect(rows[0].detail).toContain('AllowTcpForwarding');
    expect(rows[0].detail).toContain('PermitRootLogin');
    expect(rows[0].detail?.match(/AllowTcpForwarding/g)).toHaveLength(1);
    expect(rows[0].suggestion).toContain('disable forwarding');
    expect(rows[0].suggestion).toContain('disable root login');
    expect(derivePostureCounts(rows)).toEqual({ failed: 1, warned: 0 });
  });

  it('bounds joined text to the ingest schema limit and marks the truncation', () => {
    const rows = normalizePostureFindings([
      { checkId: 'A-1', title: 'A', status: 'fail', severity: 'high', detail: 'x'.repeat(1500) },
      { checkId: 'A-1', title: 'A', status: 'fail', severity: 'high', detail: 'y'.repeat(1500) },
    ]);
    expect(rows[0].detail?.length).toBeLessThanOrEqual(2000);
    expect(rows[0].detail).toContain('[truncated]');
  });

  it('computes the effective audit time from auditedAt, falling back to createdAt', () => {
    expect(effectivePostureTime({
      auditedAt: '2026-01-01T00:00:00.000Z',
      createdAt: '2026-02-01T00:00:00.000Z',
    })).toBe(Date.parse('2026-01-01T00:00:00.000Z'));
    expect(effectivePostureTime({
      auditedAt: null,
      createdAt: '2026-02-01T00:00:00.000Z',
    })).toBe(Date.parse('2026-02-01T00:00:00.000Z'));
  });
});
