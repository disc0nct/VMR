-- CreateTable
CREATE TABLE "Tenant" (
    "id" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "Tenant_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "User" (
    "id" TEXT NOT NULL,
    "tenantId" TEXT NOT NULL,
    "email" TEXT NOT NULL,
    "passwordHash" TEXT NOT NULL,
    "role" TEXT NOT NULL,
    "mfaEnabled" BOOLEAN NOT NULL DEFAULT false,
    "mfaSecret" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "User_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "Device" (
    "id" TEXT NOT NULL,
    "tenantId" TEXT NOT NULL,
    "hostname" TEXT NOT NULL,
    "os" TEXT NOT NULL,
    "osVersion" TEXT NOT NULL,
    "arch" TEXT NOT NULL,
    "criticality" INTEGER NOT NULL DEFAULT 2,
    "lastSeen" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "certFingerprint" TEXT,
    "group" TEXT NOT NULL DEFAULT 'default',
    "osBuild" TEXT,
    "lifecycleState" TEXT NOT NULL DEFAULT 'unknown',
    "lifecycleCheckedAt" TIMESTAMP(3),
    "daysSinceEol" INTEGER,
    "portsJson" JSONB,
    "servicesJson" JSONB,
    "pendingRebootJson" JSONB,
    "postureScore" INTEGER,
    "postureGrade" TEXT,
    "postureAt" TIMESTAMP(3),
    "postureTool" TEXT,
    "postureToolVersion" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "Device_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "PostureAudit" (
    "id" TEXT NOT NULL,
    "deviceId" TEXT NOT NULL,
    "tool" TEXT NOT NULL,
    "toolVersion" TEXT NOT NULL,
    "score" INTEGER NOT NULL,
    "grade" TEXT,
    "passedCount" INTEGER NOT NULL DEFAULT 0,
    "failedCount" INTEGER NOT NULL DEFAULT 0,
    "warnedCount" INTEGER NOT NULL DEFAULT 0,
    "osName" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "PostureAudit_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "PostureFinding" (
    "id" TEXT NOT NULL,
    "auditId" TEXT NOT NULL,
    "deviceId" TEXT NOT NULL,
    "tool" TEXT NOT NULL,
    "checkId" TEXT NOT NULL,
    "title" TEXT NOT NULL,
    "severity" TEXT NOT NULL,
    "status" TEXT NOT NULL,
    "cisId" TEXT,
    "detail" TEXT,
    "suggestion" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "PostureFinding_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "Agent" (
    "id" TEXT NOT NULL,
    "deviceId" TEXT NOT NULL,
    "version" TEXT NOT NULL,
    "status" TEXT NOT NULL DEFAULT 'active',
    "lastHeartbeat" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "certExpiry" TIMESTAMP(3),
    "ipAddress" TEXT,
    "managersJson" JSONB,
    "diskJson" JSONB,
    "provisionFailCount" INTEGER NOT NULL DEFAULT 0,
    "lastProvisionFailKind" TEXT,
    "lastProvisionFailureAt" TIMESTAMP(3),

    CONSTRAINT "Agent_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "Software" (
    "id" TEXT NOT NULL,
    "deviceId" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "version" TEXT NOT NULL,
    "vendor" TEXT,
    "cpe" TEXT,
    "arch" TEXT,
    "installedAt" TIMESTAMP(3),

    CONSTRAINT "Software_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "Vulnerability" (
    "id" TEXT NOT NULL,
    "cveId" TEXT NOT NULL,
    "cvss" DOUBLE PRECISION,
    "cvssVector" TEXT,
    "kev" BOOLEAN NOT NULL DEFAULT false,
    "kevDueDate" TIMESTAMP(3),
    "publishedAt" TIMESTAMP(3),
    "description" TEXT,
    "advisoryUrl" TEXT,
    "fixedVersion" TEXT,
    "aliases" TEXT,
    "epss" DOUBLE PRECISION,
    "epssUpdatedAt" TIMESTAMP(3),

    CONSTRAINT "Vulnerability_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "Finding" (
    "id" TEXT NOT NULL,
    "tenantId" TEXT NOT NULL,
    "deviceId" TEXT NOT NULL,
    "vulnerabilityId" TEXT NOT NULL,
    "status" TEXT NOT NULL DEFAULT 'open',
    "riskScore" INTEGER NOT NULL DEFAULT 0,
    "firstSeen" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "lastSeen" TIMESTAMP(3) NOT NULL,
    "slaDue" TIMESTAMP(3),
    "evidenceJson" JSONB,
    "dismissedReason" TEXT,
    "dismissedUntil" TIMESTAMP(3),
    "evidenceKind" TEXT,
    "evidencePkg" TEXT,
    "evidenceKb" TEXT,

    CONSTRAINT "Finding_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "Policy" (
    "id" TEXT NOT NULL,
    "tenantId" TEXT NOT NULL,
    "type" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "configJson" JSONB NOT NULL,
    "enabled" BOOLEAN NOT NULL DEFAULT true,
    "updatedBy" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "Policy_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "Scan" (
    "id" TEXT NOT NULL,
    "deviceId" TEXT NOT NULL,
    "policyId" TEXT,
    "startedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "finishedAt" TIMESTAMP(3),
    "status" TEXT NOT NULL DEFAULT 'running',
    "reportHash" TEXT,

    CONSTRAINT "Scan_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "RemediationTask" (
    "id" TEXT NOT NULL,
    "tenantId" TEXT NOT NULL,
    "deviceId" TEXT NOT NULL,
    "findingId" TEXT,
    "action" TEXT NOT NULL,
    "paramsJson" JSONB NOT NULL,
    "payloadHash" TEXT NOT NULL,
    "signature" TEXT,
    "approvalId" TEXT,
    "windowId" TEXT,
    "status" TEXT NOT NULL DEFAULT 'pending_approval',
    "dryRun" BOOLEAN NOT NULL DEFAULT false,
    "resultJson" JSONB,
    "rollbackJson" JSONB,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,
    "targetCve" TEXT,
    "targetPkg" TEXT,

    CONSTRAINT "RemediationTask_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "Patch" (
    "id" TEXT NOT NULL,
    "vulnerabilityId" TEXT NOT NULL,
    "os" TEXT NOT NULL,
    "pkg" TEXT NOT NULL,
    "fixedVersion" TEXT NOT NULL,
    "source" TEXT,

    CONSTRAINT "Patch_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "AuditEvent" (
    "id" TEXT NOT NULL,
    "tenantId" TEXT NOT NULL,
    "actorId" TEXT,
    "action" TEXT NOT NULL,
    "targetType" TEXT NOT NULL,
    "targetId" TEXT,
    "beforeJson" JSONB,
    "afterJson" JSONB,
    "hashChain" TEXT NOT NULL DEFAULT 'temp',
    "prevHash" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "AuditEvent_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "ComplianceReport" (
    "id" TEXT NOT NULL,
    "tenantId" TEXT NOT NULL,
    "period" TEXT NOT NULL,
    "cisScore" DOUBLE PRECISION,
    "slaCompliance" DOUBLE PRECISION,
    "totalDevices" INTEGER NOT NULL,
    "totalFindings" INTEGER NOT NULL,
    "fixedCount" INTEGER NOT NULL,
    "generatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "pdfUrl" TEXT,

    CONSTRAINT "ComplianceReport_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "MaintenanceBlackout" (
    "id" TEXT NOT NULL,
    "tenantId" TEXT NOT NULL,
    "date" TEXT NOT NULL,
    "reason" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "MaintenanceBlackout_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "IdempotencyKey" (
    "id" TEXT NOT NULL,
    "key" TEXT NOT NULL,
    "payloadHash" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "responseJson" JSONB,

    CONSTRAINT "IdempotencyKey_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "PlatformSetting" (
    "key" TEXT NOT NULL,
    "value" TEXT NOT NULL,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "PlatformSetting_pkey" PRIMARY KEY ("key")
);

-- CreateTable
CREATE TABLE "SecretVault" (
    "key" TEXT NOT NULL,
    "value" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "SecretVault_pkey" PRIMARY KEY ("key")
);

-- CreateTable
CREATE TABLE "LifecycleRelease" (
    "id" TEXT NOT NULL,
    "product" TEXT NOT NULL,
    "cycle" TEXT NOT NULL,
    "eolDate" TIMESTAMP(3),
    "extendedDate" TIMESTAMP(3),
    "extendedKind" TEXT,
    "estimated" BOOLEAN NOT NULL DEFAULT false,
    "source" TEXT NOT NULL DEFAULT 'endoflife.date',
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "LifecycleRelease_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "EolException" (
    "id" TEXT NOT NULL,
    "tenantId" TEXT NOT NULL,
    "deviceId" TEXT NOT NULL,
    "state" TEXT NOT NULL,
    "reason" TEXT NOT NULL,
    "owner" TEXT NOT NULL,
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "approvalsJson" TEXT NOT NULL DEFAULT '[]',
    "createdBy" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "EolException_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "PostureAuditRequest" (
    "id" TEXT NOT NULL,
    "deviceId" TEXT NOT NULL,
    "requestedBy" TEXT NOT NULL,
    "status" TEXT NOT NULL DEFAULT 'requested',
    "reason" TEXT,
    "auditId" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "PostureAuditRequest_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "PostureRemediation" (
    "id" TEXT NOT NULL,
    "deviceId" TEXT NOT NULL,
    "checkId" TEXT NOT NULL,
    "title" TEXT NOT NULL,
    "action" TEXT NOT NULL,
    "paramsJson" TEXT NOT NULL,
    "rationale" TEXT,
    "status" TEXT NOT NULL DEFAULT 'proposed',
    "requestedBy" TEXT,
    "approvedBy" TEXT,
    "resultJson" TEXT,
    "verifiedAuditId" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "PostureRemediation_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "Tenant_name_key" ON "Tenant"("name");

-- CreateIndex
CREATE UNIQUE INDEX "User_email_key" ON "User"("email");

-- CreateIndex
CREATE INDEX "User_tenantId_idx" ON "User"("tenantId");

-- CreateIndex
CREATE UNIQUE INDEX "Device_certFingerprint_key" ON "Device"("certFingerprint");

-- CreateIndex
CREATE INDEX "Device_tenantId_lastSeen_idx" ON "Device"("tenantId", "lastSeen");

-- CreateIndex
CREATE INDEX "Device_tenantId_group_idx" ON "Device"("tenantId", "group");

-- CreateIndex
CREATE INDEX "PostureAudit_deviceId_createdAt_idx" ON "PostureAudit"("deviceId", "createdAt");

-- CreateIndex
CREATE INDEX "PostureFinding_deviceId_tool_idx" ON "PostureFinding"("deviceId", "tool");

-- CreateIndex
CREATE INDEX "PostureFinding_auditId_idx" ON "PostureFinding"("auditId");

-- CreateIndex
CREATE UNIQUE INDEX "Agent_deviceId_key" ON "Agent"("deviceId");

-- CreateIndex
CREATE INDEX "Agent_status_lastHeartbeat_idx" ON "Agent"("status", "lastHeartbeat");

-- CreateIndex
CREATE INDEX "Software_deviceId_idx" ON "Software"("deviceId");

-- CreateIndex
CREATE INDEX "Software_cpe_idx" ON "Software"("cpe");

-- CreateIndex
CREATE UNIQUE INDEX "Vulnerability_cveId_key" ON "Vulnerability"("cveId");

-- CreateIndex
CREATE INDEX "Vulnerability_kev_cvss_idx" ON "Vulnerability"("kev", "cvss");

-- CreateIndex
CREATE INDEX "Finding_tenantId_status_riskScore_idx" ON "Finding"("tenantId", "status", "riskScore" DESC);

-- CreateIndex
CREATE INDEX "Finding_vulnerabilityId_idx" ON "Finding"("vulnerabilityId");

-- CreateIndex
CREATE INDEX "Finding_deviceId_evidenceKind_idx" ON "Finding"("deviceId", "evidenceKind");

-- CreateIndex
CREATE INDEX "Finding_evidencePkg_idx" ON "Finding"("evidencePkg");

-- CreateIndex
CREATE INDEX "Finding_evidenceKb_idx" ON "Finding"("evidenceKb");

-- CreateIndex
CREATE UNIQUE INDEX "Finding_deviceId_vulnerabilityId_key" ON "Finding"("deviceId", "vulnerabilityId");

-- CreateIndex
CREATE INDEX "Policy_tenantId_type_idx" ON "Policy"("tenantId", "type");

-- CreateIndex
CREATE INDEX "Scan_deviceId_startedAt_idx" ON "Scan"("deviceId", "startedAt");

-- CreateIndex
CREATE INDEX "RemediationTask_tenantId_status_idx" ON "RemediationTask"("tenantId", "status");

-- CreateIndex
CREATE INDEX "RemediationTask_deviceId_idx" ON "RemediationTask"("deviceId");

-- CreateIndex
CREATE INDEX "RemediationTask_deviceId_action_targetCve_idx" ON "RemediationTask"("deviceId", "action", "targetCve");

-- CreateIndex
CREATE INDEX "RemediationTask_deviceId_action_targetPkg_idx" ON "RemediationTask"("deviceId", "action", "targetPkg");

-- CreateIndex
CREATE INDEX "Patch_os_pkg_idx" ON "Patch"("os", "pkg");

-- CreateIndex
CREATE UNIQUE INDEX "AuditEvent_hashChain_key" ON "AuditEvent"("hashChain");

-- CreateIndex
CREATE INDEX "AuditEvent_tenantId_createdAt_idx" ON "AuditEvent"("tenantId", "createdAt");

-- CreateIndex
CREATE INDEX "AuditEvent_action_idx" ON "AuditEvent"("action");

-- CreateIndex
CREATE INDEX "AuditEvent_createdAt_id_idx" ON "AuditEvent"("createdAt", "id");

-- CreateIndex
CREATE INDEX "MaintenanceBlackout_tenantId_date_idx" ON "MaintenanceBlackout"("tenantId", "date");

-- CreateIndex
CREATE UNIQUE INDEX "MaintenanceBlackout_tenantId_date_key" ON "MaintenanceBlackout"("tenantId", "date");

-- CreateIndex
CREATE INDEX "IdempotencyKey_key_expiresAt_idx" ON "IdempotencyKey"("key", "expiresAt");

-- CreateIndex
CREATE INDEX "IdempotencyKey_expiresAt_idx" ON "IdempotencyKey"("expiresAt");

-- CreateIndex
CREATE UNIQUE INDEX "LifecycleRelease_product_cycle_key" ON "LifecycleRelease"("product", "cycle");

-- CreateIndex
CREATE UNIQUE INDEX "EolException_deviceId_key" ON "EolException"("deviceId");

-- CreateIndex
CREATE INDEX "PostureAuditRequest_deviceId_status_idx" ON "PostureAuditRequest"("deviceId", "status");

-- CreateIndex
CREATE INDEX "PostureRemediation_deviceId_checkId_idx" ON "PostureRemediation"("deviceId", "checkId");

-- CreateIndex
CREATE INDEX "PostureRemediation_status_idx" ON "PostureRemediation"("status");

-- AddForeignKey
ALTER TABLE "User" ADD CONSTRAINT "User_tenantId_fkey" FOREIGN KEY ("tenantId") REFERENCES "Tenant"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Device" ADD CONSTRAINT "Device_tenantId_fkey" FOREIGN KEY ("tenantId") REFERENCES "Tenant"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "PostureAudit" ADD CONSTRAINT "PostureAudit_deviceId_fkey" FOREIGN KEY ("deviceId") REFERENCES "Device"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "PostureFinding" ADD CONSTRAINT "PostureFinding_auditId_fkey" FOREIGN KEY ("auditId") REFERENCES "PostureAudit"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "PostureFinding" ADD CONSTRAINT "PostureFinding_deviceId_fkey" FOREIGN KEY ("deviceId") REFERENCES "Device"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Agent" ADD CONSTRAINT "Agent_deviceId_fkey" FOREIGN KEY ("deviceId") REFERENCES "Device"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Software" ADD CONSTRAINT "Software_deviceId_fkey" FOREIGN KEY ("deviceId") REFERENCES "Device"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Finding" ADD CONSTRAINT "Finding_deviceId_fkey" FOREIGN KEY ("deviceId") REFERENCES "Device"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Finding" ADD CONSTRAINT "Finding_vulnerabilityId_fkey" FOREIGN KEY ("vulnerabilityId") REFERENCES "Vulnerability"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Policy" ADD CONSTRAINT "Policy_tenantId_fkey" FOREIGN KEY ("tenantId") REFERENCES "Tenant"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Scan" ADD CONSTRAINT "Scan_deviceId_fkey" FOREIGN KEY ("deviceId") REFERENCES "Device"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "RemediationTask" ADD CONSTRAINT "RemediationTask_deviceId_fkey" FOREIGN KEY ("deviceId") REFERENCES "Device"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Patch" ADD CONSTRAINT "Patch_vulnerabilityId_fkey" FOREIGN KEY ("vulnerabilityId") REFERENCES "Vulnerability"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "AuditEvent" ADD CONSTRAINT "AuditEvent_actorId_fkey" FOREIGN KEY ("actorId") REFERENCES "User"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "MaintenanceBlackout" ADD CONSTRAINT "MaintenanceBlackout_tenantId_fkey" FOREIGN KEY ("tenantId") REFERENCES "Tenant"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "PostureAuditRequest" ADD CONSTRAINT "PostureAuditRequest_deviceId_fkey" FOREIGN KEY ("deviceId") REFERENCES "Device"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "PostureRemediation" ADD CONSTRAINT "PostureRemediation_deviceId_fkey" FOREIGN KEY ("deviceId") REFERENCES "Device"("id") ON DELETE CASCADE ON UPDATE CASCADE;

