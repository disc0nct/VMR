-- F-16: one scheduled report configuration per tenant.
CREATE TABLE "ReportSchedule" (
  "id" TEXT NOT NULL PRIMARY KEY,
  "tenantId" TEXT NOT NULL,
  "enabled" BOOLEAN NOT NULL DEFAULT false,
  "cadence" TEXT NOT NULL DEFAULT 'weekly',
  "hourUtc" INTEGER NOT NULL DEFAULT 7,
  "weekday" INTEGER NOT NULL DEFAULT 1,
  "period" TEXT NOT NULL DEFAULT '30d',
  "recipients" TEXT NOT NULL,
  "lastRunAt" DATETIME,
  "lastStatus" TEXT,
  "lastError" TEXT,
  "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" DATETIME NOT NULL
);

CREATE UNIQUE INDEX "ReportSchedule_tenantId_key" ON "ReportSchedule"("tenantId");
