-- PostgreSQL twin of
-- prisma/migrations/20261126214500_device_host_id/migration.sql.
-- Stable, human-readable host identity for the console and agent banner.
-- The CUID `id` remains the primary key; this column is display-only and is
-- written once at enrollment (or backfilled here for existing devices).
ALTER TABLE "Device" ADD COLUMN "hostId" TEXT;

-- Backfill existing rows with the same shape the runtime uses:
-- HOST-<hostname-slug>-<last 8 of the CUID, uppercased, zero-padded>.
-- Lowercase, non-alphanumeric runs to '-', trim, 24-char cap, 'host' fallback,
-- fixed-width suffix.
UPDATE "Device"
SET "hostId" = 'HOST-'
  || CASE
       WHEN trim(both '-' from lower(regexp_replace(replace(hostname, '_', '-'), '[^A-Za-z0-9]+', '-', 'g'))) = ''
         THEN 'host'
       ELSE trim(both '-' from left(trim(both '-' from lower(regexp_replace(replace(hostname, '_', '-'), '[^A-Za-z0-9]+', '-', 'g'))), 24))
     END
  || '-' || upper(right('00000000' || replace(id, '_', ''), 8))
WHERE "hostId" IS NULL;

CREATE UNIQUE INDEX "Device_hostId_key" ON "Device"("hostId");
