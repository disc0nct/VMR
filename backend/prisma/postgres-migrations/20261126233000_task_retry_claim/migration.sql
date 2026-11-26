-- PostgreSQL twin of
-- prisma/migrations/20261126233000_task_retry_claim/migration.sql.
-- BE-015: make the retry claim durable so a late reader cannot clone again.
ALTER TABLE "RemediationTask" ADD COLUMN "retryClaimedAt" TIMESTAMP(3);
