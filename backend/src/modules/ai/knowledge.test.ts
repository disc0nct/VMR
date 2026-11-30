import { describe, expect, it } from 'vitest';
import { buildNavigationReference, buildRemediationReference } from './knowledge.js';

const CONSOLE_ROUTES = [
  '/', '/findings', '/remediations', '/posture', '/devices', '/devices/[id]', '/scans', '/eol',
  '/policies', '/users', '/audit', '/reports', '/integrations', '/settings',
];

describe('static VMR navigation knowledge', () => {
  it('covers every console route for a SuperAdmin', () => {
    const reference = buildNavigationReference('SuperAdmin');
    for (const route of CONSOLE_ROUTES) expect(reference).toContain(route);
    expect(reference).not.toContain('/login');
  });

  it('keeps general navigation while withholding role-restricted destinations', () => {
    const analyst = buildNavigationReference('Analyst');
    for (const route of ['/', '/findings', '/remediations', '/posture', '/devices', '/scans', '/reports']) {
      expect(analyst).toContain(route);
    }
    expect(analyst).not.toContain('/users');
    expect(analyst).toContain('/audit');

    const viewer = buildNavigationReference('Viewer');
    expect(viewer).not.toContain('/audit');
    expect(viewer).not.toContain('/settings');

    const auditor = buildNavigationReference('Auditor');
    expect(auditor).toContain('/audit');
    expect(auditor).not.toContain('/users');
    expect(auditor).not.toContain('/settings');

    const operator = buildNavigationReference('Operator');
    expect(operator).toContain('/policies');
    expect(operator).toContain('/settings');
    expect(operator).not.toContain('/users');
  });

  it('fails closed for unknown roles and never offers public login navigation', () => {
    const reference = buildNavigationReference('CLIENT_SYSTEM_SENTINEL');
    expect(reference).not.toContain('CLIENT_SYSTEM_SENTINEL');
    expect(reference).not.toContain('/users');
    expect(reference).not.toContain('/audit');
    expect(reference).not.toContain('/settings');
    expect(reference).not.toContain('/login');
  });
});

describe('static VMR remediation knowledge', () => {
  it('documents the finding lifecycle and distinguishes task success from verified remediation', () => {
    const reference = buildRemediationReference();
    for (const status of ['open', 'triaged', 'remediation_approved', 'in_progress', 'verified_fixed', 'failed', 'dismissed', 'false_positive', 'risk_accepted']) {
      expect(reference).toContain(status);
    }
    expect(reference).toMatch(/task success alone is not verification/i);
    expect(reference).toMatch(/re-correlat/i);
    expect(reference).toMatch(/installed version/i);
    expect(reference).toMatch(/fixed version/i);
  });

  it('states the exact KEV risk-threshold condition and criticality-4 secure-default opt-out', () => {
    const reference = buildRemediationReference();
    expect(reference).toMatch(/KEV/);
    expect(reference).toContain('kev_two_approvals');
    expect(reference).toContain('kevRequiresTwoApprovals=true');
    expect(reference).toContain('riskScore >= riskThreshold');
    expect(reference).toContain('riskThreshold defaults to 90');
    expect(reference).toContain('below riskThreshold does not trigger the KEV two-approval gate');
    expect(reference).toMatch(/two approvals/i);
    expect(reference).toMatch(/two different users/i);
    expect(reference).toContain('Criticality-4 assets require two approvals by secure default');
    expect(reference).toContain('criticalAssetsRequireTwoApprovals: false');
    expect(reference).toContain('disables only the criticality-4 gate');
  });

  it('states that maintenance windows and change freezes are enforced at dispatch', () => {
    const reference = buildRemediationReference();
    expect(reference).toMatch(/maintenance window/i);
    expect(reference).toMatch(/dispatch/i);
    expect(reference).toMatch(/policy time zone/i);
    expect(reference).toMatch(/change freeze/i);
    expect(reference).toMatch(/never suggest bypassing/i);
  });

  it('routes version-pinned kernel packages to purge rather than package update', () => {
    const reference = buildRemediationReference();
    expect(reference).toMatch(/kernel-pinned/i);
    expect(reference).toMatch(/linux-headers-/i);
    expect(reference).toMatch(/linux-image-/i);
    expect(reference).toMatch(/software_remove\{purge:true\}/i);
    expect(reference).toMatch(/not pkg_update/i);
    expect(reference).toMatch(/running kernel/i);
    expect(reference).toMatch(/meta packages are not pinned/i);
  });

  it('requires vendor guidance and preserves approval, evidence and rollback governance', () => {
    const reference = buildRemediationReference();
    expect(reference).toMatch(/verify vendor guidance/i);
    expect(reference).toMatch(/evidence/i);
    expect(reference).toMatch(/rollback/i);
    expect(reference).toMatch(/audit/i);
  });
});
