-- PostgreSQL twin of
-- prisma/migrations/20261126214500_device_host_id/migration.sql.
-- Stable, human-readable host identity for the console and agent banner.
-- The CUID `id` remains the primary key; this column is display-only and is
-- written once at enrollment (or backfilled here for existing devices).
ALTER TABLE "Device" ADD COLUMN "hostId" TEXT;

UPDATE "Device"
SET "hostId" = 'HOST-'
  || lower(regexp_replace(replace(hostname, '_', '-'), '[^A-Za-z0-9]+', '-', 'g'))
  || '-' || upper(right(replace(id, '_', ''), 8))
WHERE "hostId" IS NULL;

CREATE UNIQUE INDEX "Device_hostId_key" ON "Device"("hostId");
