-- Ask AI persistent conversation threads. Forward-only; the only change to an
-- existing table is the new AiTenantConfig.historyEnabled column below, whose
-- database default is false. titleEnc/textEnc hold secret-box v2 envelopes and
-- are never plaintext; every column is scalar, so no JSON duality applies.

-- AlterTable: the durable default is the refusal, not just the code default.
ALTER TABLE "AiTenantConfig" ADD COLUMN "historyEnabled" BOOLEAN NOT NULL DEFAULT false;

-- CreateTable
CREATE TABLE "AiThread" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "tenantId" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "titleEnc" TEXT NOT NULL,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" DATETIME NOT NULL,
    CONSTRAINT "AiThread_tenantId_fkey" FOREIGN KEY ("tenantId") REFERENCES "Tenant" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT "AiThread_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User" ("id") ON DELETE CASCADE ON UPDATE CASCADE
);

-- CreateTable
CREATE TABLE "AiThreadMessage" (
    "id" TEXT NOT NULL PRIMARY KEY,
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
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "AiThreadMessage_threadId_fkey" FOREIGN KEY ("threadId") REFERENCES "AiThread" ("id") ON DELETE CASCADE ON UPDATE CASCADE
);

-- CreateIndex
CREATE INDEX "AiThread_tenantId_userId_updatedAt_idx" ON "AiThread"("tenantId", "userId", "updatedAt");

-- CreateIndex
CREATE INDEX "AiThreadMessage_threadId_createdAt_idx" ON "AiThreadMessage"("threadId", "createdAt");
