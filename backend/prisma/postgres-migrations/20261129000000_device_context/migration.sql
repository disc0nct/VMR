-- PostgreSQL twin of
-- prisma/migrations/20261129000000_device_context/migration.sql.
-- Additive device context; no default coerces unknown into false.
ALTER TABLE "Device" ADD COLUMN "owner" TEXT;
ALTER TABLE "Device" ADD COLUMN "environment" TEXT;
ALTER TABLE "Device" ADD COLUMN "internetFacing" BOOLEAN;
ALTER TABLE "Device" ADD COLUMN "portsAt" TIMESTAMP(3);
