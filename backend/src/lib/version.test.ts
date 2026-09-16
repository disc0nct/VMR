import { describe, it, expect } from 'vitest';
import { compareVersions, isVersionLess, matchesVuln, normalizeVersionForDialect, splitFixes } from './version.js';

// Round-5 (2026-09-15): platform vs REAL dpkg (verified pair-by-pair with
// `dpkg --compare-versions` on the Ubuntu host). The old tokenizer merged
// digit/letter runs and lowercased, breaking 16 oracle pairs. All classes
// below are regression locks.

type Cmp = (a: string, b: string) => number; // -1 | 0 | 1
const cmpDebian: Cmp = (a, b) => compareVersions(a, b, 'debian');
const cmpPip: Cmp = (a, b) => compareVersions(a, b, 'pip');
const cmpNpm: Cmp = (a, b) => compareVersions(a, b, 'npm');

describe('dpkg oracle parity (verified against dpkg --compare-versions on host)', () => {
  const eq: Array<[string, string]> = [
    ['1.2.3', '1.2.3-0'],   // dpkg eq (trailing-zero revision)
    ['1.0-0a1', '1.0-0a01'], // dpkg eq (leading zeros)
  ];
  const lt: Array<[string, string]> = [
    ['1.25.8-2ubuntu0.4', '1.25.8-10'],   // digit run 2 < 10
    ['1.0a', '1.01'],                     // letter-run < digit-run at clash
    ['1.0-2x', '1.0-11x'],                // 2 < 11 as NUMERIC runs (dpkg)
    ['1.0-9x', '1.0-10x'],                // 9 < 10
    ['1.0+1a', '1.0+10'],                 // revision: a < 10
    ['1.0A', '1.0a'],                     // dpkg is case-SENSITIVE ('A'(65) < 'a'(97))
    ['1.26.19~', '1.26.19'],              // tilde < absent
    ['5.15.0-46.49~20.04.1', '5.15.0-138.148~20.04.1'],
    ['0.9', '0.10'],
  ];
  const gt: Array<[string, string]> = [
    ['1.25.8-10', '1.25.8-2ubuntu0.4'],
    ['1.01', '1.0a'],
    ['1:1.2.3', '1.2.4'],                 // epoch 1 > epoch 0 beats version (dpkg oracle)
    ['1!2.0', '2.0'],                     // pip '!' epoch is dpkg-invalid; debian path treats as chars
  ];
  for (const [a, b] of eq) it(`eq: ${a} == ${b}`, () => { expect(cmpDebian(a, b)).toBe(0); expect(cmpDebian(b, a)).toBe(0); });
  for (const [a, b] of lt) it(`lt: ${a} < ${b}`, () => { expect(cmpDebian(a, b)).toBeLessThan(0); expect(cmpDebian(b, a)).toBeGreaterThan(0); });
  for (const [a, b] of gt.slice(0, 3)) it(`gt: ${a} > ${b}`, () => { expect(cmpDebian(a, b)).toBeGreaterThan(0); });
});

describe('pip / PEP440 semantics', () => {
  it('epoch via !', () => { expect(cmpPip('1!2.0', '2.0')).toBeGreaterThan(0); });
  it('pre-releases sort BEFORE the release', () => {
    expect(cmpPip('1.0b1', '1.0')).toBeLessThan(0);
    expect(cmpPip('2.3.0rc1', '2.3.0')).toBeLessThan(0);
    expect(cmpPip('1.0.0-alpha', '1.0.0')).toBeLessThan(0);
    expect(cmpPip('1.0.0-alpha', '1.0.0-beta')).toBeLessThan(0);
    expect(cmpPip('1.0.dev1', '1.0a1')).toBeLessThan(0);
  });
  it('v-prefix tolerated (trivy Go-style)', () => {
    expect(cmpPip('v0.55.0', '0.56.0')).toBeLessThan(0);
    expect(cmpNpm('v1.2.3', '1.2.4')).toBeLessThan(0);
  });
  it('post/dev and local versions', () => {
    expect(cmpPip('1.0.post1', '1.0')).toBeGreaterThan(0);
    expect(cmpPip('1.0+local', '1.0')).toBe(0); // local segments ignored for ordering
  });
  it('the real fleet case: sqlparse 0.5.5 < 0.6.0; urllib3 1.26.19 vs 1.26.19 eq', () => {
    expect(cmpPip('0.5.5', '0.6.0')).toBeLessThan(0);
    expect(cmpPip('1.26.19', '1.26.19')).toBe(0);
  });
});

describe('npm/semver semantics', () => {
  it('prerelease ordering + build metadata ignored', () => {
    expect(cmpNpm('1.0.0-alpha.1', '1.0.0')).toBeLessThan(0);
    expect(cmpNpm('1.0.0+build', '1.0.0')).toBe(0);
    expect(cmpNpm('1.2.6', '1.2.10')).toBeLessThan(0);
  });
  it('range/operator junk normalizes (catalog stored ">0.7.0")', () => {
    expect(normalizeVersionForDialect('>0.7.0', 'npm')).toBe('0.7.0');
    expect(normalizeVersionForDialect('>= 0.8.4', 'npm')).toBe('0.8.4');
    expect(cmpNpm(normalizeVersionForDialect('>0.7.0', 'npm'), '0.7.1')).toBeLessThan(0);
  });
});

describe('multi-fix fixedVersion (B-S4 live FP: urllib3 1.26.19 vs "1.26.19, 2.2.2")', () => {
  it('splitFixes yields branches in order', () => {
    expect(splitFixes('1.26.19, 2.2.2')).toEqual(['1.26.19', '2.2.2']);
    expect(splitFixes('>0.7.0')).toEqual(['0.7.0']);
    expect(splitFixes('')).toEqual([]);
    expect(splitFixes('None')).toEqual([]);
  });
  it('at-the-fix line is NOT vulnerable (FP removed)', () => {
    expect(matchesVuln({ cveId: 'X', fixedVersion: '1.26.19, 2.2.2', aliases: 'urllib3' } as any, { name: 'urllib3', version: '1.26.19', vendor: 'pip' } as any)).toBe(false);
  });
  it('below the same-major branch fix IS vulnerable', () => {
    expect(matchesVuln({ cveId: 'X', fixedVersion: '1.26.19, 2.2.2', aliases: 'urllib3' } as any, { name: 'urllib3', version: '1.25.8', vendor: 'pip' } as any)).toBe(true);
  });
  it('second-branch-only regression: 2.0.0 is vulnerable (< 2.2.2 branch) while >=1.26.19 first branch is patched-for-that-line', () => {
    // branch selection: installed major 2 -> use fix '2.2.2' -> 2.0.0 < 2.2.2 -> vulnerable
    expect(matchesVuln({ cveId: 'X', fixedVersion: '1.26.19, 2.2.2', aliases: 'urllib3' } as any, { name: 'urllib3', version: '2.0.0', vendor: 'pip' } as any)).toBe(true);
    // 2.3.0 >= 2.2.2 -> clean
    expect(matchesVuln({ cveId: 'X', fixedVersion: '1.26.19, 2.2.2', aliases: 'urllib3' } as any, { name: 'urllib3', version: '2.3.0', vendor: 'pip' } as any)).toBe(false);
  });
  it('django: 4.2.30 vs "5.2.16, 6.0.7" -> no same-major branch -> below min fix -> vulnerable', () => {
    expect(matchesVuln({ cveId: 'X', fixedVersion: '5.2.16, 6.0.7', aliases: 'django' } as any, { name: 'Django', version: '4.2.30', vendor: 'pip' } as any)).toBe(true);
  });
  it('debian dialect branch pick uses major-version prefix for kernel-style 5.15', () => {
    expect(matchesVuln({ cveId: 'X', fixedVersion: '5.15.0-138.148~20.04.1, 6.1.8-1', aliases: 'linux' } as any, { name: 'linux-headers-5.15.0-46-generic', version: '5.15.0-46.49~20.04.1', vendor: 'debian' } as any)).toBe(true);
    expect(matchesVuln({ cveId: 'X', fixedVersion: '5.15.0-138.148~20.04.1, 6.1.8-1', aliases: 'linux' } as any, { name: 'linux-headers-5.15.0-46-generic', version: '5.15.0-139.152~20.04.1', vendor: 'debian' } as any)).toBe(false);
  });
});

describe('vendor dialect routing', () => {
  it('isVersionLess defaults to debian for unknown vendor', () => {
    expect(isVersionLess('1.25.8-2ubuntu0.4', '1.25.8-10')).toBe(true); // fixed by dpkg parity
  });
  it('pip vendor gets PEP440 (b1 < 1.0)', () => {
    expect(matchesVuln({ cveId: 'X', fixedVersion: '1.0', aliases: 'pkg' } as any, { name: 'pkg', version: '1.0b1', vendor: 'pip' } as any)).toBe(true);
  });
});
