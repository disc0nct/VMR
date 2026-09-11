export type Device = { id: string; hostname: string; os: string; osVersion: string; arch: string; criticality: number; lastSeen: string; group: string; ip?: string; certFingerprint?: string };
export type Vulnerability = { id: string; cveId: string; cvss: number | null; kev: boolean; description: string; advisoryUrl?: string; fixedVersion?: string };
export type Finding = {
  id: string;
  deviceId: string;
  vulnerabilityId: string;
  vulnerability: Vulnerability;
  status: "open" | "triaged" | "pending_approval" | "scheduled" | "dispatched" | "success" | "failed" | "verified" | "verified_fixed" | "dismissed";
  riskScore: number;
  slaDue: string;
  firstSeen: string;
  lastSeen: string;
  evidenceJson?: any;
};
export type RemediationTask = {
  id: string;
  deviceId: string;
  findingId?: string;
  // The agent's execution allow-list (agent/supervisor/main.go) supports 17
  // actions; the original 8-action union was stale and drifted from reality.
  action:
    | "patch_install" | "pkg_update" | "software_remove" | "service_disable"
    | "registry_set" | "firewall_rule" | "config_hardening" | "script_run_sandboxed"
    | "run_scan" | "wua_update" | "precheck" | "postcheck" | "rollback"
    | "uninstall_agent" | "self_update" | "self_update_windows" | "self_update_linux"
    | "system_reboot" | "pip_update" | "npm_update" | "snapshot_create" | "posture_audit";
  paramsJson: any;
  status: "pending_approval" | "scheduled" | "dispatched" | "executing" | "success" | "failed" | "rolled_back" | "verified";
  dryRun: boolean;
  payloadHash: string;
  createdAt: string;
  updatedAt: string;
};
export type Policy = { id: string; type: "scan_freq" | "sla" | "auto_remediate" | "maintenance_window" | "exclusion"; name: string; configJson: any; enabled: boolean; updatedAt: string };
export type AuditEvent = { id: string; action: string; targetType: string; targetId?: string; actorId?: string; hashChain: string; prevHash: string; createdAt: string };
export type Summary = {
  riskScore: number;
  trend: number[];
  devices: { total: number; online: number; offline: number; coverage: number };
  findings: { total: number; critical: number; kev: number; overdue: number; fixed7d: number };
  remediation: { pendingApproval: number; scheduled: number; success: number; failed: number; mttrHours: number };
  compliance: { cisScore: number; slaCompliance: number };
  source: string;
};
