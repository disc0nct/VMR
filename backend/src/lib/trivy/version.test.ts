import { describe, it, expect } from 'vitest';
import { compareSemver } from './version.js';

describe('G. version comparison delegates to the canonical dialect-aware compare', () => {
  it('orders plain semver', () => {
    expect(compareSemver('0.75.1', '0.74.0')).toBe(1);
    expect(compareSemver('0.74.0', '0.75.1')).toBe(-1);
    expect(compareSemver('0.74.0', '0.74.0')).toBe(0);
  });

  it('does not treat a prerelease as newer than its release', () => {
    expect(compareSemver('0.75.0', '0.75.0-rc.1')).toBe(1);
    expect(compareSemver('0.75.0-rc.1', '0.75.0')).toBe(-1);
  });

  it('compares a fourth segment rather than truncating it', () => {
    expect(compareSemver('0.75.1.2', '0.75.1')).toBe(1);
  });
});
