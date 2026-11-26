/*
  Warnings:

  - You are about to drop the `VmrSchemaRepairPreflight` table. If the table is not empty, all the data it contains will be lost.

*/
-- AlterTable
ALTER TABLE "Finding" ADD COLUMN "assigneeId" TEXT;
ALTER TABLE "Finding" ADD COLUMN "mitigationExpiresAt" DATETIME;
ALTER TABLE "Finding" ADD COLUMN "mitigationJson" TEXT;

-- (The generated diff also proposed dropping the legacy
-- `VmrSchemaRepairPreflight` table. That drop is unrelated to this change and
-- is deliberately not part of this migration: a schema migration must not
-- destroy a table it did not create, even when the table is no longer mapped.)

-- CreateIndex
CREATE INDEX "Finding_assigneeId_idx" ON "Finding"("assigneeId");

-- CreateIndex
CREATE INDEX "Finding_mitigationExpiresAt_idx" ON "Finding"("mitigationExpiresAt");
