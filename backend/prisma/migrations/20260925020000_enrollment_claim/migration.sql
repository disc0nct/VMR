-- P1 Task 4 / BE-007: durable one-time enrollment-token consumption.
-- Adds EnrollmentClaim, keyed by the UNIQUE SHA-256 hash of the token's jti.
-- The claim row, the device row, the agent row and the enrollment audit event
-- are written in ONE transaction, so "the token is spent" and "the identity
-- exists" can never disagree, and a replay is a unique-index violation instead
-- of a second device. The bearer token itself is never stored.
-- Forward-only: new history appended after 20260925010000_session_version; no
-- applied migration is edited. No backfill is required - a table with no rows
-- simply means no enrollment token has been spent yet.
-- CreateTable
CREATE TABLE "EnrollmentClaim" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "jtiHash" TEXT NOT NULL,
    "tenantId" TEXT,
    "deviceId" TEXT,
    "expiresAt" DATETIME NOT NULL,
    "consumedAt" DATETIME,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- CreateIndex
CREATE UNIQUE INDEX "EnrollmentClaim_jtiHash_key" ON "EnrollmentClaim"("jtiHash");

-- CreateIndex
CREATE INDEX "EnrollmentClaim_tenantId_idx" ON "EnrollmentClaim"("tenantId");

-- CreateIndex
CREATE INDEX "EnrollmentClaim_expiresAt_consumedAt_idx" ON "EnrollmentClaim"("expiresAt", "consumedAt");
