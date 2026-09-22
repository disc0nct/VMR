import { describe, it, expect } from 'vitest';
import { stdoutAssertsFixedVersion, evaluateAbsenceVerification, dialectForAbsenceEvidence } from './auto-verify.js';

/**
 * L4 lock: the stdout version-assertion arm is dialect-aware. PEP440 (pip)
 * and npm prerelease ordering differ from dpkg verrevcmp, so pip/npm stdout
 * versions were misverified under the old debian-default compare.
 */
describe('L4 stdout version assertion dialects', () => {
  it('pip: prerelease does not assert the final release', () => {
    expect(stdoutAssertsFixedVersion('upgraded foo 1.0rc1', '1.0', 'pip')).toBe(false);
    expect(stdoutAssertsFixedVersion('installed foo 1.0', '1.0', 'pip')).toBe(true);
  });
  it('npm: prerelease does not assert the release', () => {
    expect(stdoutAssertsFixedVersion('upgraded foo 2.0.0-alpha', '2.0.0', 'npm')).toBe(false);
    expect(stdoutAssertsFixedVersion('upgraded foo 2.0.0', '2.0.0', 'npm')).toBe(true);
  });
  it('evaluateAbsenceVerification honors versionDialect', () => {
    const base = { taskAction: 'pip_update', lifecycleDetector: false, targetVersion: '1.0', stdout: 'upgraded foo 1.0rc1', exitCode: 0 };
    expect(evaluateAbsenceVerification({ ...base, versionDialect: 'pip' }).verified).toBe(false);
    // dpkg orders the 1.0rc1 letter-run above end-of-string 1.0
    expect(evaluateAbsenceVerification({ ...base, versionDialect: 'debian' }).verified).toBe(true);
  });
  it('dialectForAbsenceEvidence prefers evidence vendor, then action', () => {
    expect(dialectForAbsenceEvidence('pip_update', {})).toBe('pip');
    expect(dialectForAbsenceEvidence('npm_update', {})).toBe('npm');
    expect(dialectForAbsenceEvidence('pkg_update', { software: { vendor: 'pip' } })).toBe('pip');
    expect(dialectForAbsenceEvidence('pkg_update', {})).toBe('debian');
  });
});
