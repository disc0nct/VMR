import { describe, it, expect } from 'vitest';
import { safeAdvisoryUrl } from './ingestor.js';

describe('safeAdvisoryUrl — intel advisoryUrl validation', () => {
  it('accepts https:// URLs', () => {
    const got = safeAdvisoryUrl('https://nvd.nist.gov/vuln/detail/CVE-2024-21412');
    expect(got).toBe('https://nvd.nist.gov/vuln/detail/CVE-2024-21412');
    expect(got?.length).toBeLessThanOrEqual(500);
  });

  it('rejects http://, javascript:, data: and other schemes', () => {
    expect(safeAdvisoryUrl('http://nvd.nist.gov/vuln/detail/CVE-2024-21412')).toBeUndefined();
    expect(safeAdvisoryUrl('javascript:alert(document.domain)')).toBeUndefined();
    expect(safeAdvisoryUrl('data:text/html,<script>alert(1)</script>')).toBeUndefined();
    expect(safeAdvisoryUrl('ftp://files.example.com/advisory')).toBeUndefined();
    expect(safeAdvisoryUrl('file:///etc/passwd')).toBeUndefined();
  });

  it('rejects URLs over 500 characters', () => {
    const ok = safeAdvisoryUrl('https://example.com/a');
    expect(ok).toBeDefined();
    expect(ok!.length).toBeLessThanOrEqual(500);
    const long = 'https://example.com/?q=' + 'x'.repeat(600);
    expect(safeAdvisoryUrl(long)).toBeUndefined();
  });

  it('rejects non-strings and garbage', () => {
    expect(safeAdvisoryUrl(undefined)).toBeUndefined();
    expect(safeAdvisoryUrl(null)).toBeUndefined();
    expect(safeAdvisoryUrl(42)).toBeUndefined();
    expect(safeAdvisoryUrl({})).toBeUndefined();
    expect(safeAdvisoryUrl('')).toBeUndefined();
    expect(safeAdvisoryUrl('   ')).toBeUndefined();
    expect(safeAdvisoryUrl('not a url at all')).toBeUndefined();
  });
});
