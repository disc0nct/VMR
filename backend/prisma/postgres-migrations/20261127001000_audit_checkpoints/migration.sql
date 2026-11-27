-- PostgreSQL twin of
-- prisma/migrations/20261127001000_audit_checkpoints/migration.sql.
-- F-10: signed audit checkpoints over contiguous prefixes of the global chain.
CREATE TABLE "AuditCheckpoint" (
  "id" TEXT NOT NULL,
  "version" INTEGER NOT NULL DEFAULT 1,
  "seq" INTEGER NOT NULL,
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
  "createdAt" TEXT NOT NULL,
  "keyId" TEXT NOT NULL,
  "keyFingerprint" TEXT NOT NULL,
  "statementJson" TEXT NOT NULL,
  "signature" TEXT NOT NULL,
  "persistedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "AuditCheckpoint_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "AuditCheckpoint_seq_key" ON "AuditCheckpoint"("seq");
CREATE INDEX "AuditCheckpoint_createdAt_idx" ON "AuditCheckpoint"("createdAt");
CREATE INDEX "AuditCheckpoint_windowEnd_idx" ON "AuditCheckpoint"("windowEnd");
