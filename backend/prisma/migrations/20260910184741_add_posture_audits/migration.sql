-- AlterTable
ALTER TABLE "Device" ADD COLUMN "postureAt" DATETIME;
ALTER TABLE "Device" ADD COLUMN "postureGrade" TEXT;
ALTER TABLE "Device" ADD COLUMN "postureScore" INTEGER;

-- CreateTable
CREATE TABLE "PostureAudit" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "deviceId" TEXT NOT NULL,
    "tool" TEXT NOT NULL,
    "toolVersion" TEXT NOT NULL,
    "score" INTEGER NOT NULL,
    "grade" TEXT,
    "passedCount" INTEGER NOT NULL DEFAULT 0,
    "failedCount" INTEGER NOT NULL DEFAULT 0,
    "warnedCount" INTEGER NOT NULL DEFAULT 0,
    "osName" TEXT,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "PostureAudit_deviceId_fkey" FOREIGN KEY ("deviceId") REFERENCES "Device" ("id") ON DELETE CASCADE ON UPDATE CASCADE
);

-- CreateTable
CREATE TABLE "PostureFinding" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "auditId" TEXT NOT NULL,
    "deviceId" TEXT NOT NULL,
    "tool" TEXT NOT NULL,
    "checkId" TEXT NOT NULL,
    "title" TEXT NOT NULL,
    "severity" TEXT NOT NULL,
    "status" TEXT NOT NULL,
    "cisId" TEXT,
    "detail" TEXT,
    "suggestion" TEXT,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "PostureFinding_auditId_fkey" FOREIGN KEY ("auditId") REFERENCES "PostureAudit" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT "PostureFinding_deviceId_fkey" FOREIGN KEY ("deviceId") REFERENCES "Device" ("id") ON DELETE CASCADE ON UPDATE CASCADE
);

-- CreateIndex
CREATE INDEX "PostureAudit_deviceId_createdAt_idx" ON "PostureAudit"("deviceId", "createdAt");

-- CreateIndex
CREATE INDEX "PostureFinding_deviceId_tool_idx" ON "PostureFinding"("deviceId", "tool");

-- CreateIndex
CREATE INDEX "PostureFinding_auditId_idx" ON "PostureFinding"("auditId");
