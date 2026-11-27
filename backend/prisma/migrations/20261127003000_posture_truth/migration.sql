-- Posture truthfulness (2026-11-27):
-- 1. PostureAudit carries the agent's audit instant. createdAt is the delivery
--    time, so a queued report must not become "latest" by arriving late.
-- 2. One live audit request per device, enforced by the database rather than a
--    findFirst-then-create window. Prisma cannot express a partial index, so it
--    lives here; the status list mirrors PostureAuditRequest's live states.
ALTER TABLE "PostureAudit" ADD COLUMN "auditedAt" DATETIME;

CREATE INDEX "PostureAudit_deviceId_auditedAt_idx" ON "PostureAudit"("deviceId", "auditedAt");

CREATE UNIQUE INDEX "PostureAuditRequest_one_live_per_device"
  ON "PostureAuditRequest"("deviceId")
  WHERE "status" IN ('requested', 'running');
