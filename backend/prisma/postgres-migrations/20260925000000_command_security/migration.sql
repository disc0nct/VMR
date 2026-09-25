-- CreateTable
CREATE TABLE "DeviceResultKey" (
    "deviceId" TEXT NOT NULL,
    "keyId" TEXT NOT NULL,
    "publicKeyB64" TEXT NOT NULL,
    "fingerprint" TEXT NOT NULL,
    "proofAlgorithm" TEXT NOT NULL DEFAULT 'Ed25519',
    "proof" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "rotatedAt" TIMESTAMP(3),
    "revokedAt" TIMESTAMP(3),

    CONSTRAINT "DeviceResultKey_pkey" PRIMARY KEY ("deviceId")
);

-- CreateTable
CREATE TABLE "CommandNonce" (
    "id" TEXT NOT NULL,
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
    "issuedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "envelopePersistedAt" TIMESTAMP(3),
    "consumedAt" TIMESTAMP(3),
    "lastError" TEXT,
    "dryRunEvidenceJson" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "CommandNonce_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "CommandResultReceipt" (
    "id" TEXT NOT NULL,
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
    "completedAt" TIMESTAMP(3) NOT NULL,
    "receivedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "verifiedAt" TIMESTAMP(3),
    "resultJson" TEXT,

    CONSTRAINT "CommandResultReceipt_pkey" PRIMARY KEY ("id")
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

-- AddForeignKey
ALTER TABLE "DeviceResultKey" ADD CONSTRAINT "DeviceResultKey_deviceId_fkey" FOREIGN KEY ("deviceId") REFERENCES "Device"("id") ON DELETE CASCADE ON UPDATE CASCADE;

