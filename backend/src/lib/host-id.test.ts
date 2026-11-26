import { describe, expect, it } from 'vitest';
import { deriveHostId, hostSlug } from './host-id.js';

describe('human-readable host identity', () => {
  it('derives a stable readable id from the hostname and device key', () => {
    // The device key is the CUID primary key; the suffix is its last 8 chars.
    expect(deriveHostId('debian', 'cmwv4mhha000cvoetwygm1z1c')).toBe('HOST-debian-WYGM1Z1C');
    expect(deriveHostId('ubuntu-server', 'cmwv4mgw30003voet8r4470oq')).toBe('HOST-ubuntu-server-8R4470OQ');
  });

  it('normalizes hostnames into a readable slug without changing the suffix', () => {
    expect(hostSlug('Ubuntu-Server.local')).toBe('ubuntu-server-local');
    expect(hostSlug('host_name')).toBe('host-name');
    expect(hostSlug('  --  ')).toBe('host');
    expect(hostSlug('')).toBe('host');
    const long = hostSlug('a'.repeat(40));
    expect(long).toHaveLength(24);
    expect(long.endsWith('-')).toBe(false);
  });

  it('keeps the suffix fixed-width even for short test ids', () => {
    expect(deriveHostId('web', 'dev_1')).toBe('HOST-web-0000DEV1');
    expect(deriveHostId('web', '')).toBe('HOST-web-00000000');
  });
});
