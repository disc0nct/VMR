import { FINDING_STATUSES } from '../../lib/statuses.js';

export interface VmrRoute {
  path: string;
  label: string;
  description: string;
  roles: readonly string[];
}

const ALL_AUTHENTICATED = ['SuperAdmin', 'TenantAdmin', 'Analyst', 'Operator', 'Auditor', 'Viewer'] as const;
const WRITE_TIER = ['SuperAdmin', 'TenantAdmin', 'Analyst', 'Operator'] as const;

/** Static console knowledge; the same paths are the prompt page allowlist. */
export const VMR_ROUTES: readonly VmrRoute[] = [
  { path: '/', label: 'Dashboard', description: 'Posture overview, risk, KEV exposure, host status and top findings.', roles: ALL_AUTHENTICATED },
  { path: '/findings', label: 'Findings', description: 'Vulnerability queue with KEV, severity, status, device and date filters; triage and evidence.', roles: ALL_AUTHENTICATED },
  { path: '/remediations', label: 'Remediations', description: 'Approval, dispatch, verification, rollback and retry task queue.', roles: ALL_AUTHENTICATED },
  { path: '/posture', label: 'Posture', description: 'Host configuration audits and posture remediation activity.', roles: ALL_AUTHENTICATED },
  { path: '/devices', label: 'Devices', description: 'Fleet inventory, host status, groups, criticality and enrollment.', roles: ALL_AUTHENTICATED },
  { path: '/devices/[id]', label: 'Device detail', description: 'One host: inventory, software, findings, posture, tasks and evidence.', roles: ALL_AUTHENTICATED },
  { path: '/scans', label: 'Scans', description: 'Scan history and completion status.', roles: ALL_AUTHENTICATED },
  { path: '/eol', label: 'Lifecycle', description: 'End-of-life exposure, release horizons and accepted-risk exceptions.', roles: WRITE_TIER },
  { path: '/policies', label: 'Policies', description: 'Scan cadence, SLA, maintenance windows, freezes and auto-remediation policy.', roles: WRITE_TIER },
  { path: '/users', label: 'Users', description: 'User and RBAC administration.', roles: ['SuperAdmin'] },
  { path: '/audit', label: 'Audit', description: 'Immutable hash-chained audit events and integrity verification.', roles: ['SuperAdmin', 'TenantAdmin', 'Analyst', 'Operator', 'Auditor'] },
  { path: '/reports', label: 'Reports', description: 'Risk, SLA, OS, severity and compliance reports; evidence exports.', roles: ALL_AUTHENTICATED },
  { path: '/integrations', label: 'Integrations', description: 'Outbound dispatch integrations and provider tests.', roles: WRITE_TIER },
  { path: '/settings', label: 'Settings', description: 'Platform automation, scanner engines, mirrors and AI Assistant controls.', roles: WRITE_TIER },
] as const;

export const VMR_ROUTE_PATHS: ReadonlySet<string> = new Set(VMR_ROUTES.map((route) => route.path));

const KNOWN_ROLES: ReadonlySet<string> = new Set(ALL_AUTHENTICATED);

export function buildNavigationReference(role: string): string {
  if (!KNOWN_ROLES.has(role)) return 'No console navigation is available for this role.';
  return VMR_ROUTES
    .filter((route) => (route.roles as readonly string[]).includes(role))
    .map((route) => `- ${route.path} — ${route.label}: ${route.description}`)
    .join('\n');
}

/** Advisory workflow knowledge only; it grants no capability and executes nothing. */
export function buildRemediationReference(): string {
  return [
    'Finding lifecycle: ' + FINDING_STATUSES.join(' → ') + '.',
    'A remediation task is created, approved, dispatched, executed and then verified. Task success alone is not verification: VMR must re-correlate the finding and compare the installed version with the fixed version (or the applicable vendor/KB oracle) before treating it as verified_fixed. Keep evidence and audit history.',
    'When the platform kev_two_approvals setting enables kevRequiresTwoApprovals=true, a KEV finding requires two approvals from two different users only when riskScore >= riskThreshold (the configured threshold; riskThreshold defaults to 90). A KEV finding below riskThreshold does not trigger the KEV two-approval gate. One identity never counts twice.',
    'Criticality-4 assets require two approvals by secure default. Setting criticalAssetsRequireTwoApprovals: false disables only the criticality-4 gate; it does not disable a separately triggered KEV gate. A single approval leaves a two-approval task pending_approval.',
    'Maintenance windows, exclusions and change freezes are enforced server-side at dispatch in the policy time zone. Approval does not override them. Never suggest bypassing approvals, maintenance windows, freezes, exclusions, rollout controls or verification.',
    'Kernel-pinned (version-named) packages such as linux-headers-*, linux-image-*, linux-modules-* and linux-modules-extra-* are removed with software_remove{purge:true}, not pkg_update. The agent refuses to remove the running kernel family. Generic kernel meta packages are not pinned and must not be treated as version-pinned packages.',
    'Rollback is a governed inverse task, not an instruction to run an ad-hoc command. Verify vendor guidance and package-manager support before recommending a specific version or action; say when the supplied context is insufficient.',
  ].join('\n');
}
