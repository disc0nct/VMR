import { describe, it, expect } from 'vitest';
import { createHash } from 'node:crypto';
import { parseChecksumManifest } from './checksum.js';

describe('WK-025: the checksum manifest parser', () => {
  it('POSITIVE CONTROL: it reads the manifest shape sha256sum emits, and only that', () => {
    const d = createHash('sha256').update('hello').digest('hex');
    const text = [
      '# comment',
      '',
      `${d}  trivy_0.99.0_Linux-64bit.tar.gz`,
      `${d.toUpperCase()} *trivy_0.99.0_Windows-64bit.zip`,
      'not-a-digest  ignored.txt',
      'short  also-ignored.txt',
    ].join('\n');
    const map = parseChecksumManifest(text);
    expect(map.get('trivy_0.99.0_Linux-64bit.tar.gz')).toBe(d);
    expect(map.get('trivy_0.99.0_Windows-64bit.zip')).toBe(d);
    expect(map.has('ignored.txt')).toBe(false);
    expect(map.has('also-ignored.txt')).toBe(false);
    expect(parseChecksumManifest('').size).toBe(0);
    expect(parseChecksumManifest('# nothing here\n').size).toBe(0);
  });
});
