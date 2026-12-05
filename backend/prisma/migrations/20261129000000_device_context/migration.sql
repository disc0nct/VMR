-- Additive device context. Nullable internetFacing is deliberate tri-state:
-- NULL=unknown, true=operator asserts internet-facing, false=asserts not.
ALTER TABLE "Device" ADD COLUMN "owner" TEXT;
ALTER TABLE "Device" ADD COLUMN "environment" TEXT;
ALTER TABLE "Device" ADD COLUMN "internetFacing" BOOLEAN;
ALTER TABLE "Device" ADD COLUMN "portsAt" DATETIME;
