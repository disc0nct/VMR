import { describe, it, expect } from 'vitest';
import { actionTimeoutMs, classifyTaskFailure, retryDelayMs, MAX_AUTO_RETRIES, AUTO_RECREATE_SUPPRESS_MS } from './timeouts.js';

describe('remediation timeout taxonomy (Tier 2)', () => {
  it('per-action budgets', () => {
    expect(actionTimeoutMs('pkg_update')).toBe(15 * 60 * 1000);
    expect(actionTimeoutMs('patch_install')).toBe(45 * 60 * 1000);
    expect(actionTimeoutMs('postcheck')).toBe(2 * 60 * 1000);
    expect(actionTimeoutMs('offline_pkg_install')).toBe(75 * 60 * 1000); // > agent worst-case 70 min (10+30+30)
    expect(actionTimeoutMs('unknown_action')).toBe(15 * 60 * 1000); // default
  });

  it('env override wins', () => {
    expect(actionTimeoutMs('pkg_update', { REMEDIATION_TIMEOUT_PKG_UPDATE: '60000' })).toBe(60000);
  });

  it('classifies package-manager lock as transient/retryable', () => {
    const c = classifyTaskFailure(100, 'E: Could not get lock /var/lib/dpkg/lock-frontend - another process is using it');
    expect(c.errorClass).toBe('transient');
    expect(c.retryable).toBe(true);
  });

  it('classifies mirror/network failure as transient', () => {
    const c = classifyTaskFailure(100, 'E: Failed to fetch http://mirror: Temporary failure resolving');
    expect(c.errorClass).toBe('transient');
    expect(c.retryable).toBe(true);
  });

  it('classifies unknown package as permanent', () => {
    const c = classifyTaskFailure(100, 'E: Unable to locate package ghostpkg');
    expect(c.errorClass).toBe('permanent');
    expect(c.retryable).toBe(false);
  });

  it('classifies dependency conflict as permanent', () => {
    const c = classifyTaskFailure(100, 'The following packages have unmet dependencies');
    expect(c.errorClass).toBe('permanent');
    expect(c.retryable).toBe(false);
  });

  it('apt exit 100 with unknown output defaults to transient', () => {
    const c = classifyTaskFailure(100, 'some weird failure');
    expect(c.errorClass).toBe('transient');
  });

  it('non-zero unknown exit with clean output is permanent', () => {
    const c = classifyTaskFailure(2, '');
    expect(c.errorClass).toBe('permanent');
    expect(c.retryable).toBe(false);
  });

  it('retry backoff doubles and clamps at 10 minutes', () => {
    expect(retryDelayMs(1, 30000, 0, 0)).toBe(30000);
    expect(retryDelayMs(2, 30000, 0, 0)).toBe(60000);
    expect(retryDelayMs(3, 30000, 0, 0)).toBe(120000);
    expect(retryDelayMs(10, 30000, 0, 0)).toBe(600000); // clamp
  });

  it('jitter stays within ±25% of base', () => {
    for (let t = 0; t < 5000; t += 137) {
      const d = retryDelayMs(1, 30000, 0.25, t);
      expect(d).toBeGreaterThanOrEqual(22500);
      expect(d).toBeLessThanOrEqual(37500);
    }
  });

  it('retry cap and suppression window constants', () => {
    expect(MAX_AUTO_RETRIES).toBe(2);
    expect(AUTO_RECREATE_SUPPRESS_MS).toBe(24 * 60 * 60 * 1000);
  });

});
