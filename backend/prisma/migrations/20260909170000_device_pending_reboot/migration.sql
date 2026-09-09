-- Pending-reboot state reported by the agent collector
-- (collectors.pendingReboot: Windows CBS/WUAU registry keys, Linux
-- /var/run/reboot-required). Nullable JSON string on Device; merged with
-- task-derived 3010 evidence in the device payloads.

-- AlterTable
ALTER TABLE "Device" ADD COLUMN "pendingRebootJson" TEXT;
