import { describe, it, expect } from 'vitest';
import { RemediationBreaker, openTaskStatuses, DEFAULT_BREAKER_CONFIG } from './breaker.js';

describe('RemediationBreaker', () => {
  it('allows auto-create when healthy', () => {
    const b = new RemediationBreaker();
    for (let i = 0; i < 20; i++) b.record('d1', 'pkg_update', 'success');
    const { allowed } = b.canAutoCreate();
    expect(allowed).toBe(true);
  });

  it('trips fleet breaker when failure rate exceeds threshold', () => {
    const b = new RemediationBreaker();
    // 10 outcomes, 4 failed = 40% > 30%
    for (let i = 0; i < 6; i++) b.record('d1', 'pkg_update', 'success');
    for (let i = 0; i < 4; i++) b.record(`d${i + 2}`, 'pkg_update', 'failed');
    const { allowed, state } = b.canAutoCreate();
    expect(allowed).toBe(false);
    expect(state.tripped).toBe(true);
    expect(state.reason).toBe('fleet_failure_rate');
    expect(state.detail).toContain('4/10');
  });

  it('does NOT trip below min sample', () => {
    const b = new RemediationBreaker();
    // 5 distinct devices (each 1 failure < 3 consecutive) = 5 < minSample 10
    for (let i = 0; i < 5; i++) b.record(`d${i + 1}`, 'pkg_update', 'failed');
    const { allowed, state } = b.canAutoCreate();
    expect(allowed).toBe(true);
    expect(state.tripped).toBe(false);
  });

  it('trips per-device after consecutive failures even with small sample', () => {
    const b = new RemediationBreaker();
    b.record('badhost', 'pkg_update', 'failed');
    b.record('badhost', 'pkg_update', 'failed');
    const mid = b.canAutoCreate();
    expect(mid.allowed).toBe(true); // 2 < 3 consecutive
    b.record('badhost', 'pkg_update', 'failed');
    const { allowed, state } = b.canAutoCreate();
    expect(allowed).toBe(false);
    expect(state.reason).toBe('device_consecutive');
    expect(state.detail).toContain('badhost');
  });

  it('consecutive counter resets on success', () => {
    const b = new RemediationBreaker();
    b.record('d1', 'pkg_update', 'failed');
    b.record('d1', 'pkg_update', 'failed');
    b.record('d1', 'pkg_update', 'success');
    b.record('d1', 'pkg_update', 'failed');
    b.record('d1', 'pkg_update', 'failed');
    const { allowed } = b.canAutoCreate();
    expect(allowed).toBe(true); // never reached 3 consecutive
  });

  it('counts timeout as failure', () => {
    const b = new RemediationBreaker();
    b.record('d1', 'pkg_update', 'timeout');
    b.record('d1', 'pkg_update', 'timeout');
    b.record('d1', 'pkg_update', 'timeout');
    const { allowed, state } = b.canAutoCreate();
    expect(allowed).toBe(false);
    expect(state.reason).toBe('device_consecutive');
  });

  it('auto-resets after autoResetMs', () => {
    const b = new RemediationBreaker();
    const t0 = 1_000_000;
    for (let i = 0; i < 3; i++) b.record('d1', 'pkg_update', 'failed', t0);
    expect(b.canAutoCreate(t0).allowed).toBe(false);
    const t1 = t0 + DEFAULT_BREAKER_CONFIG.autoResetMs + 1;
    const { allowed, state } = b.canAutoCreate(t1);
    expect(allowed).toBe(true);
    expect(state.tripped).toBe(false);
  });

  it('manual reset clears the trip', () => {
    const b = new RemediationBreaker();
    for (let i = 0; i < 3; i++) b.record('d1', 'pkg_update', 'failed');
    expect(b.canAutoCreate().allowed).toBe(false);
    b.reset();
    expect(b.canAutoCreate().allowed).toBe(true);
  });

  it('window prunes old events so old failures do not count', () => {
    const b = new RemediationBreaker();
    const now = Date.now();
    const old = now - DEFAULT_BREAKER_CONFIG.windowMs - 1000;
    for (let i = 0; i < 6; i++) b.record('d1', 'pkg_update', 'success', old);
    for (let i = 0; i < 4; i++) b.record('d2', 'pkg_update', 'failed', old);
    // all events pruned -> rate check needs fresh sample; only 0 recent
    expect(b.canAutoCreate(now).allowed).toBe(true);
  });

  it('exposes snapshot for the API endpoint', () => {
    const b = new RemediationBreaker();
    b.record('d1', 'pkg_update', 'failed');
    b.record('d1', 'pkg_update', 'failed');
    const s = b.snapshot();
    expect(s.tripped).toBe(false);
    expect(s.recentOutcomes).toBe(2);
    expect(s.consecutiveTop[0]).toEqual({ key: 'd1:pkg_update', count: 2 });
  });

  it('openTaskStatuses covers the dedup set', () => {
    const set = openTaskStatuses();
    expect(set).toContain('pending_approval');
    expect(set).toContain('scheduled');
    expect(set).toContain('dispatched');
    expect(set).toContain('executing');
    expect(set).not.toContain('failed');
    expect(set).not.toContain('success');
  });
});
