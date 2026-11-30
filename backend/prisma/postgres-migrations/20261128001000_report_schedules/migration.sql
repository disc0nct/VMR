-- PostgreSQL twin of
-- prisma/migrations/20261128001000_report_schedules/migration.sql.
-- F-16: one scheduled report configuration per tenant.
CREATE TABLE "ReportSchedule" (
  "id" TEXT NOT NULL,
  "tenantId" TEXT NOT NULL,
  "enabled" BOOLEAN NOT NULL DEFAULT false,
  "cadence" TEXT NOT NULL DEFAULT 'weekly',
  "hourUtc" INTEGER NOT NULL DEFAULT 7,
  "weekday" INTEGER NOT NULL DEFAULT 1,
  "period" TEXT NOT NULL DEFAULT '30d',
  "recipients" TEXT NOT NULL,
  "lastRunAt" TIMESTAMP(3),
  "lastStatus" TEXT,
  "lastError" TEXT,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL,
  CONSTRAINT "ReportSchedule_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "ReportSchedule_tenantId_key" ON "ReportSchedule"("tenantId");
