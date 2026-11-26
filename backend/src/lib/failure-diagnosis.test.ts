import { describe, it, expect } from 'vitest';
import { diagnoseTaskFailure } from './failure-diagnosis.js';

/**
 * Failure-diagnosis lock: every terminal failure class yields a cause AND a
 * prescriptive operator action. Non-failures yield null (no noise on healthy
 * or operator-decided rows).
 */
const base = (over: any = {}) => ({
  id: 't1', status: 'failed', action: 'pkg_update', deviceId: 'd1',
  paramsJson: { pkg: 'openssl' }, resultJson: {}, ...over,
});

describe('diagnoseTaskFailure', () => {
  it('null for non-failures', () => {
    for (const s of ['success', 'verified', 'pending_approval', 'scheduled', 'dispatched', 'executing', 'cancelled', 'rolled_back', 'rejected']) {
      expect(diagnoseTaskFailure(base({ status: s }))).toBeNull();
    }
  });
  it('tool missing (exit 127)', () => {
    const d = diagnoseTaskFailure(base({ resultJson: { exitCode: 127, stdout: 'winget not recognized' } }));
    expect(d?.code).toBe('TOOL_MISSING');
    expect(d?.retryable).toBe(true);
    expect(d?.action).toMatch(/re-dispatch/i);
  });
  it('not applicable KB', () => {
    const d = diagnoseTaskFailure(base({ action: 'patch_install', resultJson: { exitCode: 2149842967, stdout: 'wusa 0x80240017', errorCode: 'NOT_APPLICABLE' } }));
    expect(d?.code).toBe('NOT_APPLICABLE');
    expect(d?.retryable).toBe(false);
  });
  it('dpkg lock', () => {
    const d = diagnoseTaskFailure(base({ resultJson: { exitCode: 100, stdout: 'E: Could not get lock /var/lib/dpkg/lock-frontend' } }));
    expect(d?.code).toBe('PKG_LOCK');
    expect(d?.action).toMatch(/do not delete|Do NOT delete/i);
  });
  it('apt failure exit 100', () => {
    const d = diagnoseTaskFailure(base({ resultJson: { exitCode: 100, stdout: 'E: Unable to locate package openssl9' } }));
    expect(d?.code).toBe('APT_FAILED');
    expect(d?.action).toMatch(/apt-get update/i);
  });
  it('pip unsatisfiable version names the requirement', () => {
    const d = diagnoseTaskFailure(base({ action: 'pip_update', resultJson: { exitCode: 1, stdout: 'ERROR: Could not find a version that satisfies the requirement Werkzeug==3.1.6 (from versions: 0.1, 0.2)' } }));
    expect(d?.code).toBe('PIP_NO_MATCHING_VERSION');
    expect(d?.cause).toMatch(/Werkzeug==3\.1\.6/);
    expect(d?.retryable).toBe(false);
  });
  it('pip resolver conflict', () => {
    const d = diagnoseTaskFailure(base({ action: 'pip_update', resultJson: { exitCode: 1, stdout: 'ERROR: flask 2.0.1 requires Werkzeug>=3.0, but you have 2.0' } }));
    expect(d?.code).toBe('PIP_CONFLICT');
    expect(d?.retryable).toBe(false);
  });
  it('network failure', () => {
    const d = diagnoseTaskFailure(base({ resultJson: { exitCode: 28, stdout: 'curl: (28) Timeout was reached' } }));
    expect(d?.code).toBe('NETWORK');
    expect(d?.retryable).toBe(true);
  });
  it('agent timeout stamp', () => {
    const d = diagnoseTaskFailure(base({ resultJson: { timeout: true, reason: 'No agent result within 45 min' } }));
    expect(d?.code).toBe('TIMEOUT');
  });
  it('version shortfall names both versions', () => {
    const d = diagnoseTaskFailure(base({
      resultJson: { exitCode: 0, verification: { installedVersion: '1.0', targetVersion: '2.0' } },
    }));
    expect(d?.code).toBe('VERSION_SHORT');
    expect(d?.cause).toMatch(/1\.0.*2\.0/);
  });
  it('candidate probe failure is non-retryable and wins over version shortfall', () => {
    const d = diagnoseTaskFailure(base({
      status: 'verify_failed',
      resultJson: {
        exitCode: 0,
        pkgPreflight: { source: 'apt-cache-policy', status: 'unreachable', detail: 'apt-cache policy failed' },
        verification: { installedVersion: '1.0', targetVersion: '2.0' },
      },
    }));
    expect(d?.code).toBe('CANDIDATE_UNREACHABLE');
    expect(d?.retryable).toBe(false);
    expect(d?.action).toMatch(/apt-get update|repositor/i);
  });
  it('an explicit below-target candidate is non-retryable until sources change', () => {
    const d = diagnoseTaskFailure(base({
      status: 'verify_failed',
      resultJson: {
        errorCode: 'CANDIDATE_BELOW_TARGET',
        pkgPreflight: { source: 'apt-cache-policy', status: 'ok', installed: '1.0', candidate: '1.0' },
        verification: { installedVersion: '1.0', targetVersion: '2.0' },
      },
    }));
    expect(d?.code).toBe('CANDIDATE_BELOW_TARGET');
    expect(d?.retryable).toBe(false);
  });
  it('verify_failed parks with review guidance', () => {
    const d = diagnoseTaskFailure(base({ status: 'verify_failed', resultJson: { verifyInconclusive: true, absenceReason: 'absence-without-positive-evidence' } }));
    expect(d?.code).toBe('VERIFY_INCONCLUSIVE');
    expect(d?.retryable).toBe(false);
  });
  it('dependency-conflict advisory', () => {
    const d = diagnoseTaskFailure(base({ resultJson: { exitCode: 0, needsAttention: 'dependency-conflicts', stdout: 'ERROR: flask requires X' } }));
    expect(d?.code).toBe('DEPENDENCY_CONFLICT');
  });
  it('gate codes with fix paths', () => {
    const d = diagnoseTaskFailure(base({ resultJson: { errorCode: 'KB_NOT_CATALOGUED', errorDetail: 'KB5034441 not cached' } }));
    expect(d?.code).toBe('KB_NOT_CATALOGUED');
    expect(d?.action).toMatch(/Fetch|upload/i);
  });
  it('unknown failure is honest, not silent', () => {
    const d = diagnoseTaskFailure(base({ resultJson: { exitCode: 3, stdout: 'weird' } }));
    expect(d?.code).toBe('EXIT_3');
    expect(d?.retryable).toBe(true);
  });
});
