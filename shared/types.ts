export type AssetExposure = {
  exposure: number;
  internetFacing: boolean;
  source: "operator" | "observed";
  listeningPorts: number;
  runningServices: number;
};
export type RiskModel = { enabled: boolean; version: "v1" | "v2" };
export type Device = {
  id: string;
  hostId?: string;
  hostname: string;
  os: string;
  osVersion: string;
  arch: string;
  criticality: number;
  lastSeen: string;
  group: string;
  owner?: string | null;
  environment?: string | null;
  internetFacing?: boolean | null;
  portsAt?: string | null;
  assetExposure?: AssetExposure;
  riskModel?: RiskModel;
  ip?: string;
  certFingerprint?: string;
};
export type Vulnerability = { id: string; cveId: string; cvss: number | null; kev: boolean; description: string; advisoryUrl?: string; fixedVersion?: string };
export type Finding = {
  id: string;
  deviceId: string;
  vulnerabilityId: string;
  vulnerability: Vulnerability;
  status: "open" | "triaged" | "remediation_approved" | "in_progress" | "mitigated" | "failed" | "verified" | "verified_fixed" | "dismissed" | "false_positive" | "risk_accepted";
  assigneeId?: string | null;
  mitigation?: { controlType: string; reference: string; notes?: string | null; expiresAt?: string | null } | null;
  mitigationExpiresAt?: string | null;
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
  // Canonical action union. It is canonical in the sense that matters: every action the system
  // can actually DISPATCH appears here, and the cross-language contract
  // (agent/supervisor/action_vocabulary_contract_test.go) fails if the agent's real gate and the
  // server's createSchema enum disagree with it.
  //  - agent/supervisor/command_envelope.go `commandAllowedActions` is the REAL gate (23 actions).
  //  - backend/src/modules/remediation/task-helpers.ts `createSchema.action` is a SUBSET (20):
  //    self_update_windows/_linux are aliases no server caller sends, and posture_audit is a
  //    measurement that flows through /posture/* rather than a remediation. Both are DECLARED
  //    asymmetries in the contract, not accidents.
  //  - main.go `allowList` has 21 and is TEST-ONLY (dry_run_test.go pins it as a subset). It is
  //    NOT what the agent enforces, and reading it is how the counts in this comment were wrong.
  // posture_audit MUST NOT be sent via /remediations (rejected) — use /posture/* instead.
  action:
    | "patch_install" | "pkg_update" | "software_remove" | "service_disable"
    | "registry_set" | "firewall_rule" | "config_hardening" | "script_run_sandboxed"
    | "run_scan" | "wua_update" | "precheck" | "postcheck" | "rollback"
    | "uninstall_agent" | "self_update" | "self_update_windows" | "self_update_linux"
    | "system_reboot" | "pip_update" | "npm_update" | "snapshot_create" | "posture_audit"
    // AG-034: executable by the agent (it is in commandAllowedActions) and accepted by the
    // server's createSchema enum, while ABSENT from this union — so the type that calls itself
    // canonical could not describe a dispatch the system really performs. The contract now fails
    // if it is removed from one side without the other.
    | "offline_pkg_install";
  paramsJson: any;
  status: "pending_approval" | "scheduled" | "dispatched" | "executing" | "success" | "failed" | "rolled_back" | "verified";
  dryRun: boolean;
  payloadHash: string;
  createdAt: string;
  updatedAt: string;
};
/**
 * AG-001 command wire contract.
 *
 * `CommandEnvelopeV1` is the ONLY representation of a mutating agent command.
 * There is deliberately no unsigned form: a producer that wants an agent to
 * change a host signs the canonical bytes of this object with the server
 * Ed25519 command key, and the agent refuses anything it cannot verify.
 *
 * The canonical byte form is fixed-order at the top level (see
 * COMMAND_ENVELOPE_V1_FIELDS) with lexicographically-sorted nested object keys,
 * so the server and the agent hash identical bytes. `payloadHash` is
 * sha256(canonical bytes) and `signature` is `ed25519:<base64url>` over those
 * same bytes - neither field is part of what is signed.
 */
export type CommandArtifactV1 = {
  kind: string;
  url: string;
  sizeBytes: number;
  sha256: string;
  keyId: string;
};
export type CommandEnvelopeV1 = {
  version: 1;
  taskId: string;
  deviceId: string;
  tenantId: string | null;
  action: string;
  params: Record<string, unknown>;
  dryRun: boolean;
  nonce: string;
  issuedAt: string;
  expiresAt: string;
  artifacts: CommandArtifactV1[];
  payloadHash: string;
  /** `ed25519:<base64url>` over canonicalEnvelopeBytes(envelope). */
  signature: string;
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
