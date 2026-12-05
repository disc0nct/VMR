-- PostgreSQL twin of
-- prisma/migrations/20261129020000_audit_archive_segments/migration.sql.
-- Copy-on-write metadata only; the append-only AuditEvent table is untouched.
CREATE TABLE "AuditArchiveSegment" (
  "id" TEXT NOT NULL,
  "version" INTEGER NOT NULL DEFAULT 1,
  "checkpointSeq" INTEGER NOT NULL,
  "windowStart" TEXT NOT NULL,
  "windowEnd" TEXT NOT NULL,
  "prevHead" TEXT NOT NULL,
  "head" TEXT NOT NULL,
  "firstSeq" INTEGER,
  "lastSeq" INTEGER,
  "firstEventId" TEXT,
  "lastEventId" TEXT,
  "eventCount" INTEGER NOT NULL,
  "totalEvents" INTEGER NOT NULL,
  "chainVersion" TEXT NOT NULL,
  "hashAlgorithm" TEXT NOT NULL,
  "archiveSha256" TEXT NOT NULL,
  "manifestSha256" TEXT NOT NULL,
  "archiveSizeBytes" INTEGER NOT NULL,
  "keyId" TEXT NOT NULL,
  "keyFingerprint" TEXT NOT NULL,
  "signature" TEXT NOT NULL,
  "storageRef" TEXT NOT NULL,
  "manifestJson" TEXT NOT NULL,
  "createdAt" TEXT NOT NULL,
  "persistedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "AuditArchiveSegment_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "AuditArchiveSegment_checkpointSeq_key" ON "AuditArchiveSegment"("checkpointSeq");
CREATE UNIQUE INDEX "AuditArchiveSegment_storageRef_key" ON "AuditArchiveSegment"("storageRef");
CREATE INDEX "AuditArchiveSegment_createdAt_idx" ON "AuditArchiveSegment"("createdAt");
CREATE INDEX "AuditArchiveSegment_head_idx" ON "AuditArchiveSegment"("head");
