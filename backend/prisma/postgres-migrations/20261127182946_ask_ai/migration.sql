-- PostgreSQL twin of prisma/migrations/20261127182946_ask_ai/migration.sql.
-- Additive Ask AI persistence: one credential per non-null scope sentinel,
-- tenant feature configuration, and daily token usage. No JSON columns are
-- introduced, so credential/config queries remain dialect-safe scalar filters.

-- CreateTable
CREATE TABLE "AiCredential" (
    "id" TEXT NOT NULL,
    "tenantId" TEXT NOT NULL,
    "userId" TEXT,
    "scopeKey" TEXT NOT NULL,
    "provider" TEXT NOT NULL,
    "model" TEXT NOT NULL,
    "baseUrl" TEXT,
    "networkMode" TEXT,
    "secretEnc" TEXT,
    "keyRef" TEXT NOT NULL,
    "labelLast4" TEXT,
    "enabled" BOOLEAN NOT NULL DEFAULT true,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "AiCredential_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "AiTenantConfig" (
    "tenantId" TEXT NOT NULL,
    "assistantEnabled" BOOLEAN NOT NULL DEFAULT true,
    "contextEnabled" BOOLEAN NOT NULL DEFAULT true,
    "navigationHelpEnabled" BOOLEAN NOT NULL DEFAULT true,
    "remediationGuidanceEnabled" BOOLEAN NOT NULL DEFAULT true,
    "actionChipsEnabled" BOOLEAN NOT NULL DEFAULT true,
    "contextPolicy" TEXT NOT NULL DEFAULT 'metadata_only',
    "monthlyTokenCap" INTEGER,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "AiTenantConfig_pkey" PRIMARY KEY ("tenantId")
);

-- CreateTable
CREATE TABLE "AiUsageDaily" (
    "tenantId" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "day" TEXT NOT NULL,
    "provider" TEXT NOT NULL,
    "model" TEXT NOT NULL,
    "promptTokens" INTEGER NOT NULL DEFAULT 0,
    "completionTokens" INTEGER NOT NULL DEFAULT 0,
    "estimated" BOOLEAN NOT NULL DEFAULT false,

    CONSTRAINT "AiUsageDaily_pkey" PRIMARY KEY ("tenantId","userId","day","provider","model")
);

-- CreateIndex
CREATE UNIQUE INDEX "AiCredential_scopeKey_key" ON "AiCredential"("scopeKey");

-- CreateIndex
CREATE UNIQUE INDEX "AiCredential_keyRef_key" ON "AiCredential"("keyRef");

-- CreateIndex
CREATE INDEX "AiCredential_tenantId_userId_idx" ON "AiCredential"("tenantId", "userId");

-- CreateIndex
CREATE INDEX "AiCredential_tenantId_enabled_idx" ON "AiCredential"("tenantId", "enabled");

-- CreateIndex
CREATE INDEX "AiUsageDaily_tenantId_day_idx" ON "AiUsageDaily"("tenantId", "day");

-- AddForeignKey
ALTER TABLE "AiCredential" ADD CONSTRAINT "AiCredential_tenantId_fkey" FOREIGN KEY ("tenantId") REFERENCES "Tenant"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "AiCredential" ADD CONSTRAINT "AiCredential_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "AiTenantConfig" ADD CONSTRAINT "AiTenantConfig_tenantId_fkey" FOREIGN KEY ("tenantId") REFERENCES "Tenant"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "AiUsageDaily" ADD CONSTRAINT "AiUsageDaily_tenantId_fkey" FOREIGN KEY ("tenantId") REFERENCES "Tenant"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "AiUsageDaily" ADD CONSTRAINT "AiUsageDaily_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;
