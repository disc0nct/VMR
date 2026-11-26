-- Stable, human-readable host identity for the console and agent banner.
-- The CUID `id` remains the primary key; this column is display-only and is
-- written once at enrollment (or backfilled here for existing devices).
ALTER TABLE "Device" ADD COLUMN "hostId" TEXT;

-- Backfill existing rows with the same shape the runtime uses:
-- HOST-<hostname-slug>-<last 8 of the CUID, uppercased>.
UPDATE "Device"
SET "hostId" = 'HOST-'
  || lower(replace(replace(replace(hostname, ' ', '-'), '.', '-'), '_', '-'))
  || '-' || upper(substr(replace(id, '_', ''), -8))
WHERE "hostId" IS NULL;

CREATE UNIQUE INDEX "Device_hostId_key" ON "Device"("hostId");
