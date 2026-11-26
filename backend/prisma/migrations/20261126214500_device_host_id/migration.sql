-- Stable, human-readable host identity for the console and agent banner.
-- The CUID `id` remains the primary key; this column is display-only and is
-- written once at enrollment (or backfilled here for existing devices).
ALTER TABLE "Device" ADD COLUMN "hostId" TEXT;

-- Backfill existing rows with the same shape the runtime uses:
-- HOST-<hostname-slug>-<last 8 of the CUID, uppercased, zero-padded>.
-- Keep this expression as close as SQLite allows to src/lib/host-id.ts:
-- lowercase, separators to '-', run collapse (one pass), trim, 24-char cap,
-- 'host' fallback, fixed-width suffix.
UPDATE "Device"
SET "hostId" = 'HOST-'
  || CASE
       WHEN trim(lower(replace(replace(replace(replace(hostname, ' ', '-'), '.', '-'), '_', '-'), '--', '-')), '-') = ''
         THEN 'host'
       ELSE trim(substr(trim(lower(replace(replace(replace(replace(hostname, ' ', '-'), '.', '-'), '_', '-'), '--', '-')), '-'), 1, 24), '-')
     END
  || '-' || upper(substr('00000000' || replace(id, '_', ''), -8))
WHERE "hostId" IS NULL;

CREATE UNIQUE INDEX "Device_hostId_key" ON "Device"("hostId");
