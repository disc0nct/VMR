-- P1 Task 4 / BE-007: durable one-time enrollment-token consumption.
-- Provider-native PostgreSQL twin of
-- prisma/migrations/20260925020000_enrollment_claim/migration.sql. Forward-only:
-- this file is new history appended after 20260925010000_session_version and no
-- applied migration is edited. The column set, constraints and index names are
-- identical to the SQLite migration; only the dialect type spellings differ
-- (DATETIME -> TIMESTAMP(3), inline PRIMARY KEY -> named CONSTRAINT), exactly as
-- in 20260925000000_command_security.
-- CreateTable
CREATE TABLE "EnrollmentClaim" (
    "id" TEXT NOT NULL,
    "jtiHash" TEXT NOT NULL,
    "tenantId" TEXT,
    "deviceId" TEXT,
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "consumedAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "EnrollmentClaim_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "EnrollmentClaim_jtiHash_key" ON "EnrollmentClaim"("jtiHash");

-- CreateIndex
CREATE INDEX "EnrollmentClaim_tenantId_idx" ON "EnrollmentClaim"("tenantId");

-- CreateIndex
CREATE INDEX "EnrollmentClaim_expiresAt_consumedAt_idx" ON "EnrollmentClaim"("expiresAt", "consumedAt");
