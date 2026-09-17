import { describe, it, expect } from 'vitest';
import { deriveFindingPackage, osPackageLabel, type EvidenceLike } from './finding-package.js';

// Production rule: EVERY finding must surface a package identity in the
// Package column (user report 2026-09-15: 3518/7684 findings rendered blank).
// Canonical precedence: software name > non-blank pkg > non-blank package >
// OS label (windows-os catalog rows) > lifecycle label (EOL detectors) >
// prior evidence (resolved rows) > trivy target > ''.
describe('deriveFindingPackage', () => {
  it('prefers correlation software.name', () => {
    expect(deriveFindingPackage({ software: { name: 'requests', version: '2.19' } })).toBe('requests');
  });
  it('treats an EMPTY-STRING pkg as missing (was ?? vs || blank-cell bug)', () => {
    expect(deriveFindingPackage({ scanner: 'trivy', pkg: '', software: { name: 'openssl' } })).toBe('openssl');
    expect(deriveFindingPackage({ scanner: 'trivy', pkg: '   ' })).toBe('');
  });
  it('keeps a real trivy pkg', () => {
    expect(deriveFindingPackage({ scanner: 'trivy', pkg: 'libssl1.1', target: '/' })).toBe('libssl1.1');
  });
  it('windows-os evidence yields an OS package label, not blank', () => {
    expect(deriveFindingPackage({ os: { product: 'windows', release: '1507', fullBuild: '10.0.10240.17394', cpe: 'cpe:/o:microsoft:windows_10_1507::x64' } }))
      .toBe('Windows 10 1507 (10240)');
    expect(deriveFindingPackage({ os: { product: 'windows-server', release: '2019', fullBuild: '10.0.17763.1' } }))
      .toBe('Windows Server 2019 (17763)');
    expect(deriveFindingPackage({ os: {} })).toBe('Windows (OS)');
  });
  it('eol lifecycle evidence yields a detector label with optional device fallback', () => {
    expect(deriveFindingPackage({ lifecycle: { state: 'eol', product: 'windows', cycle: '7' } })).toBe('Microsoft Windows 7 (OS)');
    expect(deriveFindingPackage({ lifecycle: { state: 'eol' } }, { os: 'Windows', osBuild: '7601' })).toBe('Windows 7601 (OS)');
    expect(deriveFindingPackage({ lifecycle: { state: 'eol' } })).toBe('OS end-of-life');
  });
  it('resolved rows fall back to priorEvidence then trivy target', () => {
    expect(deriveFindingPackage({ verified: true, method: 'scanner-absent', priorEvidence: { software: { name: 'django' } } })).toBe('django');
    expect(deriveFindingPackage({ verified: true, priorEvidence: { pkg: 'curl' } })).toBe('curl');
    expect(deriveFindingPackage({ scanner: 'trivy', pkg: '', target: 'Gemfile.lock' })).toBe('Gemfile.lock');
  });
  it('legacy bare priorEvidence.name alias still resolves (old writers stored a plain name)', () => {
    expect(deriveFindingPackage({ verified: true, priorEvidence: { name: 'legacy-pkg' } })).toBe('legacy-pkg');
    // Structured identity keeps precedence over the bare alias.
    expect(deriveFindingPackage({ priorEvidence: { name: 'legacy-pkg', pkg: 'real-pkg' } })).toBe('real-pkg');
    expect(deriveFindingPackage({ software: { name: 'top-pkg' }, priorEvidence: { name: 'legacy-pkg' } })).toBe('top-pkg');
  });
  it('accepts string JSON evidence (sqlite) and garbage safely', () => {
    expect(deriveFindingPackage('{"software":{"name":"lodash"}}')).toBe('lodash');
    expect(deriveFindingPackage('not-json')).toBe('');
    expect(deriveFindingPackage(null)).toBe('');
  });
  it('osPackageLabel handles missing pieces', () => {
    expect(osPackageLabel({ product: 'windows', release: '2004', fullBuild: '10.0.19041.985' })).toBe('Windows 10 2004 (19041)');
    expect(osPackageLabel({ product: 'windows', release: '7', fullBuild: '6.1.7601' })).toBe('Windows 7 (7601)');
    expect(osPackageLabel({ product: 'windows', fullBuild: '10.0.26100.1' })).toBe('Windows 26100 (OS)');
  });
});
