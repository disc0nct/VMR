import { describe, expect, it } from 'vitest';
import { buildRiskModelDiff, formatRiskModelDiff } from './risk-model-diff.js';

const NOW = new Date('2026-11-29T12:00:00.000Z');
const row = (over: Record<string, unknown> = {}) => ({
  id: 'finding-1',
  status: 'open',
  slaDue: new Date('2026-12-29T12:00:00.000Z'),
  device: {
    id: 'device-1',
    hostname: 'web-01',
    criticality: 4,
    lifecycleState: 'supported',
    internetFacing: null,
    portsAt: new Date('2026-11-29T11:00:00.000Z'),
    portsJson: JSON.stringify([{ port: 443, protocol: 'tcp', state: 'LISTEN', local: '0.0.0.0:443' }]),
    servicesJson: '[]',
  },
  vulnerability: { cveId: 'CVE-2026-1000', cvss: 8.95, kev: false, epss: 1, aliases: null },
  ...over,
});

describe('buildRiskModelDiff', () => {
  it('reports hand-derived score/SLA and deadline transitions with one injected clock', () => {
    const input = [row()];
    const snapshot = structuredClone(input);
    const report = buildRiskModelDiff(input, { now: NOW });
    expect(input).toEqual(snapshot);
    expect(report.total).toBe(1);
    expect(report.changed).toBe(1);
    expect(report.slaBucketTransitions).toEqual([{ from: '30d', to: '14d', count: 1 }]);
    expect(report.deadlineTransitions).toEqual({ tightened: 1, preserved: 0, new: 0 });
    expect(report.samples).toEqual([{
      findingId: 'finding-1',
      deviceId: 'device-1',
      hostname: 'web-01',
      cveId: 'CVE-2026-1000',
      status: 'open',
      v1: { riskScore: 69, slaBucket: '30d' },
      v2: { riskScore: 70, slaBucket: '14d', exposure: 4, internetFacing: false, source: 'observed', listeningPorts: 1, runningServices: 0 },
      deadline: 'tightened',
    }]);
  });

  it('is deterministic and caps samples at 25 while counting every changed row', () => {
    const rows = Array.from({ length: 30 }, (_, i) => row({
      id: `finding-${String(i).padStart(2, '0')}`,
      device: {
        ...(row().device as object),
        id: `device-${i}`,
        hostname: `host-${i}`,
        internetFacing: true,
      },
    })).reverse();
    const a = buildRiskModelDiff(rows, { now: NOW });
    const b = buildRiskModelDiff([...rows].reverse(), { now: NOW });
    expect(a).toEqual(b);
    expect(a.total).toBe(30);
    expect(a.changed).toBe(30);
    expect(a.deadlineTransitions).toEqual({ tightened: 30, preserved: 0, new: 0 });
    expect(a.samples).toHaveLength(25);
    expect(a.samples[0].findingId).toBe('finding-00');
    expect(a.samples[24].findingId).toBe('finding-24');
  });

  it('reports no model transition for an unchanged internal finding and a new deadline', () => {
    const report = buildRiskModelDiff([row({
      slaDue: null,
      device: { ...(row().device as object), criticality: 1, portsJson: '[]' },
    })], { now: NOW });
    expect(report.total).toBe(1);
    expect(report.changed).toBe(0);
    expect(report.slaBucketTransitions).toEqual([]);
    expect(report.deadlineTransitions).toEqual({ tightened: 0, preserved: 0, new: 1 });
  });

  it('excludes protected statuses and pinned detectors from every transition count', () => {
    const protectedRow = row({ id: 'protected', status: 'verified_fixed', device: { ...(row().device as object), internetFacing: true } });
    const detectorRow = row({ id: 'detector', vulnerability: { ...(row().vulnerability as object), cveId: 'EOL-TEST', aliases: 'lifecycle-detector' }, device: { ...(row().device as object), internetFacing: true } });
    const mitigatedRow = row({ id: 'mitigated', status: 'mitigated', device: { ...(row().device as object), internetFacing: true } });
    const report = buildRiskModelDiff([protectedRow, detectorRow, mitigatedRow, row()], { now: NOW });
    expect(report.total).toBe(4);
    expect(report.eligibleTotal).toBe(1);
    expect(report.ignoredProtected).toBe(1);
    expect(report.ignoredDetectors).toBe(1);
    expect(report.ignoredOther).toBe(1);
    expect(report.changed).toBe(1);
    expect(report.unchanged).toBe(0);
    expect(report.deadlineTransitions).toEqual({ tightened: 1, preserved: 0, new: 0 });
    expect(report.slaBucketTransitions).toEqual([{ from: '30d', to: '14d', count: 1 }]);
    expect(report.samples.map((sample) => sample.findingId)).toEqual(['finding-1']);
  });

  it('counts an earlier existing deadline as preserved rather than clock drift', () => {
    const report = buildRiskModelDiff([row({ slaDue: new Date('2026-12-01T12:00:00.000Z') })], { now: NOW });
    expect(report.deadlineTransitions).toEqual({ tightened: 0, preserved: 1, new: 0 });
    expect(report.samples[0].deadline).toBe('preserved');
  });
});

describe('formatRiskModelDiff', () => {
  it('renders totals, transitions, deadline counts and bounded samples as text', () => {
    const report = buildRiskModelDiff([row()], { now: NOW });
    const text = formatRiskModelDiff(report);
    expect(text).toContain('Risk model v1 → forced v2 (read-only)');
    expect(text).toContain('Total: 1');
    expect(text).toContain('Changed: 1');
    expect(text).toContain('Deadline transitions: tightened=1 preserved=0 new=0');
    expect(text).toContain('30d -> 14d: 1');
    expect(text).toContain('CVE-2026-1000');
    expect(text).toContain('69 (30d) -> 70 (14d)');
  });
});
