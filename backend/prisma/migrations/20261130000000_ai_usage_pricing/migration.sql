-- Ask AI usage/cost dashboard. Additive only: one counter column and one
-- tenant-scoped rate table. No vendor price is seeded.

ALTER TABLE "AiUsageDaily" ADD COLUMN "requests" INTEGER NOT NULL DEFAULT 0;

CREATE TABLE "AiModelPrice" (
    "tenantId" TEXT NOT NULL,
    "provider" TEXT NOT NULL,
    "model" TEXT NOT NULL,
    "promptRateMicroUsdPerMillion" INTEGER NOT NULL,
    "completionRateMicroUsdPerMillion" INTEGER NOT NULL,
    "updatedAt" DATETIME NOT NULL,
    "updatedBy" TEXT,

    PRIMARY KEY ("tenantId", "provider", "model"),
    CONSTRAINT "AiModelPrice_tenantId_fkey" FOREIGN KEY ("tenantId") REFERENCES "Tenant" ("id") ON DELETE CASCADE ON UPDATE CASCADE
);

CREATE INDEX "AiModelPrice_tenantId_idx" ON "AiModelPrice"("tenantId");
