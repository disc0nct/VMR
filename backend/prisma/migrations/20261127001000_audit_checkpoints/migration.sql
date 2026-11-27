-- F-10: signed audit checkpoints over contiguous prefixes of the global chain.
-- Statement fields are columns for indexed reads; statementJson/signature are
-- the exact signed bytes and are never rewritten.
CREATE TABLE "AuditCheckpoint" (
  "id" TEXT NOT NULL PRIMARY KEY,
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
  "persistedAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE UNIQUE INDEX "AuditCheckpoint_seq_key" ON "AuditCheckpoint"("seq");
CREATE INDEX "AuditCheckpoint_createdAt_idx" ON "AuditCheckpoint"("createdAt");
CREATE INDEX "AuditCheckpoint_windowEnd_idx" ON "AuditCheckpoint"("windowEnd");
