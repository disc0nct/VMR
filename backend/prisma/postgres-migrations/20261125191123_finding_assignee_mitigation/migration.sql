-- F-05/F-06: evidenced mitigation and individual finding ownership.
-- Provider-native PostgreSQL twin of
-- prisma/migrations/20261125191123_finding_assignee_mitigation/migration.sql.
-- Column/index names are identical; the schema-required duality spellings are
-- DATETIME -> TIMESTAMP(3) and the mitigation JSON text -> JSONB.

-- AlterTable
ALTER TABLE "Finding" ADD COLUMN "assigneeId" TEXT;
ALTER TABLE "Finding" ADD COLUMN "mitigationExpiresAt" TIMESTAMP(3);
ALTER TABLE "Finding" ADD COLUMN "mitigationJson" JSONB;

-- CreateIndex
CREATE INDEX "Finding_assigneeId_idx" ON "Finding"("assigneeId");
CREATE INDEX "Finding_mitigationExpiresAt_idx" ON "Finding"("mitigationExpiresAt");
