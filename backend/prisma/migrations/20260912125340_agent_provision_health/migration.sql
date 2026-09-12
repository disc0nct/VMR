-- Agent provision-failure streaks (heartbeat `provision` block): per-device+kind
-- consecutive-failure counter backing manager.provision_failed (fires at 3)
-- and manager.provision_recovered (resets to 0). Portable ALTER TABLEs by
-- repo convention (same shared dir deploys to sqlite dev and postgres prod).

-- AlterTable
ALTER TABLE "Agent" ADD COLUMN "provisionFailCount" INTEGER NOT NULL DEFAULT 0;

-- AlterTable
ALTER TABLE "Agent" ADD COLUMN "lastProvisionFailKind" TEXT;

-- AlterTable
ALTER TABLE "Agent" ADD COLUMN "lastProvisionFailureAt" DATETIME;
