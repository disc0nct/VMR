-- PostgreSQL twin of prisma/migrations/20261130000000_ai_usage_pricing.
-- Additive only: one completion counter and one tenant-scoped rate table.
-- No vendor price is seeded.

ALTER TABLE "AiUsageDaily" ADD COLUMN "requests" INTEGER NOT NULL DEFAULT 0;

CREATE TABLE "AiModelPrice" (
    "tenantId" TEXT NOT NULL,
    "provider" TEXT NOT NULL,
    "model" TEXT NOT NULL,
    "promptRateMicroUsdPerMillion" INTEGER NOT NULL,
    "completionRateMicroUsdPerMillion" INTEGER NOT NULL,
    "updatedAt" TIMESTAMP(3) NOT NULL,
    "updatedBy" TEXT,

    CONSTRAINT "AiModelPrice_pkey" PRIMARY KEY ("tenantId","provider","model")
);

CREATE INDEX "AiModelPrice_tenantId_idx" ON "AiModelPrice"("tenantId");

ALTER TABLE "AiModelPrice" ADD CONSTRAINT "AiModelPrice_tenantId_fkey" FOREIGN KEY ("tenantId") REFERENCES "Tenant"("id") ON DELETE CASCADE ON UPDATE CASCADE;
