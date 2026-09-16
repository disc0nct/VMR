-- AlterTable
ALTER TABLE "Finding" ADD COLUMN "evidenceKb" TEXT;
ALTER TABLE "Finding" ADD COLUMN "evidenceKind" TEXT;
ALTER TABLE "Finding" ADD COLUMN "evidencePkg" TEXT;

-- AlterTable
ALTER TABLE "RemediationTask" ADD COLUMN "targetCve" TEXT;
ALTER TABLE "RemediationTask" ADD COLUMN "targetPkg" TEXT;

-- CreateIndex
CREATE INDEX "Finding_deviceId_evidenceKind_idx" ON "Finding"("deviceId", "evidenceKind");

-- CreateIndex
CREATE INDEX "Finding_evidencePkg_idx" ON "Finding"("evidencePkg");

-- CreateIndex
CREATE INDEX "Finding_evidenceKb_idx" ON "Finding"("evidenceKb");

-- CreateIndex
CREATE INDEX "RemediationTask_deviceId_action_targetCve_idx" ON "RemediationTask"("deviceId", "action", "targetCve");

-- CreateIndex
CREATE INDEX "RemediationTask_deviceId_action_targetPkg_idx" ON "RemediationTask"("deviceId", "action", "targetPkg");
