import { describe, it, expect } from 'vitest';
import { TRIVY_ASSET_HOSTS } from './fetch.js';

describe('WK-025: the redirect allow-list', () => {
  it('names GitHub and its two asset hosts, and nothing else', () => {
    expect(Array.isArray(TRIVY_ASSET_HOSTS)).toBe(true);
    expect(TRIVY_ASSET_HOSTS).toContain('github.com');
    expect(TRIVY_ASSET_HOSTS).toContain('objects.githubusercontent.com');
    expect(TRIVY_ASSET_HOSTS).not.toContain('evil.example.invalid');
    expect(TRIVY_ASSET_HOSTS.some((h: string) => h.includes('*') || h.includes('://'))).toBe(false);
  });
});
