-- PostgreSQL twin of
-- prisma/migrations/20261127003000_posture_truth/migration.sql.
-- 1. The agent's audit instant, distinct from the ingestion time.
-- 2. One live audit request per device (partial unique index, not expressible
--    in the Prisma schema).
ALTER TABLE "PostureAudit" ADD COLUMN "auditedAt" TIMESTAMP(3);

CREATE INDEX "PostureAudit_deviceId_auditedAt_idx" ON "PostureAudit"("deviceId", "auditedAt");

CREATE UNIQUE INDEX "PostureAuditRequest_one_live_per_device"
  ON "PostureAuditRequest"("deviceId")
  WHERE "status" IN ('requested', 'running');
