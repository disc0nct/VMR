-- EOL lifecycle schema (Tasks 1-7): LifecycleRelease catalog, EolException
-- (per-device, expiring, two-person quorum), and Device lifecycle columns.

-- CreateTable
CREATE TABLE "LifecycleRelease" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "product" TEXT NOT NULL,
    "cycle" TEXT NOT NULL,
    "eolDate" DATETIME,
    "extendedDate" DATETIME,
    "extendedKind" TEXT,
    "estimated" BOOLEAN NOT NULL DEFAULT false,
    "source" TEXT NOT NULL DEFAULT 'endoflife.date',
    "updatedAt" DATETIME NOT NULL
);

-- CreateTable
CREATE TABLE "EolException" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "tenantId" TEXT NOT NULL,
    "deviceId" TEXT NOT NULL,
    "state" TEXT NOT NULL,
    "reason" TEXT NOT NULL,
    "owner" TEXT NOT NULL,
    "expiresAt" DATETIME NOT NULL,
    "approvalsJson" TEXT NOT NULL DEFAULT '[]',
    "createdBy" TEXT NOT NULL,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- RedefineTables
-- AlterTable
ALTER TABLE "Device" ADD COLUMN "osBuild" TEXT;
-- AlterTable
ALTER TABLE "Device" ADD COLUMN "lifecycleState" TEXT NOT NULL DEFAULT 'unknown';
-- AlterTable
ALTER TABLE "Device" ADD COLUMN "lifecycleCheckedAt" DATETIME;
-- AlterTable
ALTER TABLE "Device" ADD COLUMN "daysSinceEol" INTEGER;

-- CreateIndex
CREATE UNIQUE INDEX "LifecycleRelease_product_cycle_key" ON "LifecycleRelease"("product", "cycle");

-- CreateIndex
CREATE UNIQUE INDEX "EolException_deviceId_key" ON "EolException"("deviceId");
