-- CreateTable
CREATE TABLE "DeviceResultKey" (
    "deviceId" TEXT NOT NULL PRIMARY KEY,
    "keyId" TEXT NOT NULL,
    "publicKeyB64" TEXT NOT NULL,
    "fingerprint" TEXT NOT NULL,
    "proofAlgorithm" TEXT NOT NULL DEFAULT 'Ed25519',
    "proof" TEXT NOT NULL,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "rotatedAt" DATETIME,
    "revokedAt" DATETIME,
    CONSTRAINT "DeviceResultKey_deviceId_fkey" FOREIGN KEY ("deviceId") REFERENCES "Device" ("id") ON DELETE CASCADE ON UPDATE CASCADE
);

-- CreateTable
CREATE TABLE "CommandNonce" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "taskId" TEXT NOT NULL,
    "deviceId" TEXT NOT NULL,
    "tenantId" TEXT,
    "action" TEXT NOT NULL,
    "nonceHash" TEXT NOT NULL,
    "envelopeHash" TEXT NOT NULL,
    "envelopeJson" TEXT NOT NULL,
    "dryRun" BOOLEAN NOT NULL DEFAULT false,
    "attempt" INTEGER NOT NULL DEFAULT 1,
    "state" TEXT NOT NULL DEFAULT 'reserved',
    "claimToken" TEXT NOT NULL,
    "issuedAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "expiresAt" DATETIME NOT NULL,
    "envelopePersistedAt" DATETIME,
    "consumedAt" DATETIME,
    "lastError" TEXT,
    "dryRunEvidenceJson" TEXT,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- CreateTable
CREATE TABLE "CommandResultReceipt" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "nonceHash" TEXT NOT NULL,
    "taskId" TEXT NOT NULL,
    "deviceId" TEXT NOT NULL,
    "tenantId" TEXT,
    "action" TEXT NOT NULL,
    "resultKind" TEXT NOT NULL,
    "simulated" BOOLEAN NOT NULL DEFAULT false,
    "kernelState" TEXT,
    "exitCode" INTEGER NOT NULL,
    "rawExitCode" INTEGER,
    "rebootRequired" BOOLEAN NOT NULL DEFAULT false,
    "stdoutHash" TEXT,
    "stderrHash" TEXT,
    "preHash" TEXT,
    "postHash" TEXT,
    "attestation" TEXT NOT NULL,
    "signature" TEXT NOT NULL,
    "completedAt" DATETIME NOT NULL,
    "receivedAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "verifiedAt" DATETIME,
    "resultJson" TEXT
);

-- CreateIndex
CREATE UNIQUE INDEX "DeviceResultKey_fingerprint_key" ON "DeviceResultKey"("fingerprint");

-- CreateIndex
CREATE INDEX "DeviceResultKey_deviceId_revokedAt_idx" ON "DeviceResultKey"("deviceId", "revokedAt");

-- CreateIndex
CREATE UNIQUE INDEX "CommandNonce_nonceHash_key" ON "CommandNonce"("nonceHash");

-- CreateIndex
CREATE INDEX "CommandNonce_taskId_deviceId_action_idx" ON "CommandNonce"("taskId", "deviceId", "action");

-- CreateIndex
CREATE INDEX "CommandNonce_expiresAt_consumedAt_idx" ON "CommandNonce"("expiresAt", "consumedAt");

-- CreateIndex
CREATE UNIQUE INDEX "CommandResultReceipt_nonceHash_key" ON "CommandResultReceipt"("nonceHash");

-- CreateIndex
CREATE INDEX "CommandResultReceipt_taskId_deviceId_receivedAt_idx" ON "CommandResultReceipt"("taskId", "deviceId", "receivedAt");

-- CreateIndex
CREATE INDEX "CommandResultReceipt_resultKind_receivedAt_idx" ON "CommandResultReceipt"("resultKind", "receivedAt");

