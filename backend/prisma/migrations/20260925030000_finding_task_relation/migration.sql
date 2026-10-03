-- P1 Task 6 / BE-007: RemediationTask.findingId becomes a real relation to
-- Finding.id instead of an unconstrained scalar. Provider-native SQLite
-- history appended AFTER 20260925010000_session_version and
-- 20260925020000_enrollment_claim; no applied migration is edited or renumbered.
--
-- WHY A TABLE REBUILD. SQLite cannot ALTER TABLE ... ADD CONSTRAINT, so a new
-- foreign key requires the canonical redefine procedure - the same shape the
-- 20260902000350_init AuditEvent rebuild in this ledger already uses, with the
-- same `PRAGMA defer_foreign_keys=ON; PRAGMA foreign_keys=OFF;` envelope.
--
-- ON DELETE SET NULL. Finding rows are deleted for ordinary product reasons
-- (a device is removed and its findings cascade, dedup/heal scripts, the
-- re-correlation reaper). A task is durable remediation history, so deleting a
-- finding must DETACH the task (findingId -> NULL) rather than delete the task
-- with it. This is the "setting null only where the chosen lifecycle permits
-- deletion" rule: the task lifecycle is not permitted to be cascaded away.
--
-- BACKFILL NOTE (required for the FK to be addable at all). Historical rows may
-- carry a findingId that names no live finding row - the column was never
-- constrained, so a deleted finding used to leave a dangling pointer. Copying
-- those verbatim would make the INSERT below fail the new foreign key, so the
-- copy nulls every dangling pointer in one CASE. Nothing else is rewritten:
-- every resolvable id, and every task id, is preserved verbatim.
--
-- ROLLBACK NOTE. There is no down migration (forward-only ledger). To revert
-- the code, restore the previous remediation/routes.ts + inventory/routes.ts
-- and re-add the column as an unconstrained scalar; the nullable column and all
-- its rows remain readable either way.
--
-- RedefineTables
PRAGMA defer_foreign_keys=ON;
PRAGMA foreign_keys=OFF;
CREATE TABLE "new_RemediationTask" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "tenantId" TEXT NOT NULL,
    "deviceId" TEXT NOT NULL,
    "findingId" TEXT,
    "action" TEXT NOT NULL,
    "paramsJson" TEXT NOT NULL,
    "payloadHash" TEXT NOT NULL,
    "signature" TEXT,
    "approvalId" TEXT,
    "windowId" TEXT,
    "status" TEXT NOT NULL DEFAULT 'pending_approval',
    "dryRun" BOOLEAN NOT NULL DEFAULT false,
    "resultJson" TEXT,
    "rollbackJson" TEXT,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" DATETIME NOT NULL,
    "targetCve" TEXT,
    "targetPkg" TEXT,
    CONSTRAINT "RemediationTask_deviceId_fkey" FOREIGN KEY ("deviceId") REFERENCES "Device" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT "RemediationTask_findingId_fkey" FOREIGN KEY ("findingId") REFERENCES "Finding" ("id") ON DELETE SET NULL ON UPDATE CASCADE
);
INSERT INTO "new_RemediationTask" ("id", "tenantId", "deviceId", "findingId", "action", "paramsJson", "payloadHash", "signature", "approvalId", "windowId", "status", "dryRun", "resultJson", "rollbackJson", "createdAt", "updatedAt", "targetCve", "targetPkg") SELECT "RemediationTask"."id", "RemediationTask"."tenantId", "RemediationTask"."deviceId", CASE WHEN "RemediationTask"."findingId" IS NOT NULL AND EXISTS (SELECT 1 FROM "Finding" WHERE "Finding"."id" = "RemediationTask"."findingId") THEN "RemediationTask"."findingId" ELSE NULL END, "RemediationTask"."action", "RemediationTask"."paramsJson", "RemediationTask"."payloadHash", "RemediationTask"."signature", "RemediationTask"."approvalId", "RemediationTask"."windowId", "RemediationTask"."status", "RemediationTask"."dryRun", "RemediationTask"."resultJson", "RemediationTask"."rollbackJson", "RemediationTask"."createdAt", "RemediationTask"."updatedAt", "RemediationTask"."targetCve", "RemediationTask"."targetPkg" FROM "RemediationTask";
DROP TABLE "RemediationTask";
ALTER TABLE "new_RemediationTask" RENAME TO "RemediationTask";
CREATE INDEX "RemediationTask_tenantId_status_idx" ON "RemediationTask"("tenantId", "status");
CREATE INDEX "RemediationTask_deviceId_idx" ON "RemediationTask"("deviceId");
CREATE INDEX "RemediationTask_deviceId_action_targetCve_idx" ON "RemediationTask"("deviceId", "action", "targetCve");
CREATE INDEX "RemediationTask_deviceId_action_targetPkg_idx" ON "RemediationTask"("deviceId", "action", "targetPkg");
PRAGMA foreign_keys=ON;
PRAGMA defer_foreign_keys=OFF;
