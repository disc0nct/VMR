export type Device = { id: string; hostname: string; os: string; osVersion: string; arch: string; criticality: number; lastSeen: string; group: string; ip?: string; certFingerprint?: string };
export type Vulnerability = { id: string; cveId: string; cvss: number | null; kev: boolean; description: string; advisoryUrl?: string; fixedVersion?: string };
export type Finding = {
  id: string;
  deviceId: string;
  vulnerabilityId: string;
  vulnerability: Vulnerability;
  status: "open" | "triaged" | "remediation_approved" | "in_progress" | "failed" | "verified" | "verified_fixed" | "dismissed" | "false_positive" | "risk_accepted";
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
  // Canonical action union: 22 actions (drift table: shared 22 × agent 21 × backend 20).
  // - agent/supervisor/main.go allow-list: 21 (run_scan…uninstall_agent, no self_update_windows/_linux split, no posture_audit)
  // - backend remediation/routes.ts createSchema: 20 (aligned, posture_audit excluded by design → PostureAuditRequest)
  // - shared keeps superset 22 (adds self_update_windows/_linux aliases + posture_audit for posture module typing)
  // posture_audit MUST NOT be sent via /remediations (rejected) — use /posture/* instead.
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
