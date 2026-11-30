-- PostgreSQL twin of prisma/migrations/20261128190000_ai_threads/migration.sql.
-- Ask AI persistent conversation threads: one owner in one tenant, encrypted
-- title/text envelopes and scalar-only metadata. The only existing-table change
-- is historyEnabled (database default false). No JSON columns are introduced,
-- so thread queries remain dialect-safe scalar filters.

-- AlterTable: the durable default is the refusal, not just the code default.
ALTER TABLE "AiTenantConfig" ADD COLUMN "historyEnabled" BOOLEAN NOT NULL DEFAULT false;

-- CreateTable
CREATE TABLE "AiThread" (
    "id" TEXT NOT NULL,
    "tenantId" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "titleEnc" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "AiThread_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "AiThreadMessage" (
    "id" TEXT NOT NULL,
    "threadId" TEXT NOT NULL,
    "role" TEXT NOT NULL,
    "textEnc" TEXT NOT NULL,
    "provider" TEXT,
    "model" TEXT,
    "source" TEXT,
    "contextPolicy" TEXT,
    "contextType" TEXT,
    "contextId" TEXT,
    "contextLabel" TEXT,
    "usagePrompt" INTEGER,
    "usageCompletion" INTEGER,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "AiThreadMessage_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "AiThread_tenantId_userId_updatedAt_idx" ON "AiThread"("tenantId", "userId", "updatedAt");

-- CreateIndex
CREATE INDEX "AiThreadMessage_threadId_createdAt_idx" ON "AiThreadMessage"("threadId", "createdAt");

-- AddForeignKey
ALTER TABLE "AiThread" ADD CONSTRAINT "AiThread_tenantId_fkey" FOREIGN KEY ("tenantId") REFERENCES "Tenant"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "AiThread" ADD CONSTRAINT "AiThread_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "AiThreadMessage" ADD CONSTRAINT "AiThreadMessage_threadId_fkey" FOREIGN KEY ("threadId") REFERENCES "AiThread"("id") ON DELETE CASCADE ON UPDATE CASCADE;
