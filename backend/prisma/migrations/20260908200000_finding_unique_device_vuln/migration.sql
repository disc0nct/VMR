-- Finding dedup guarantee: one row per (deviceId, vulnerabilityId).
-- Scanner batches (trivy 16k CVEs) and parallel inventory POSTs can race the
-- app-level findFirst checks; the unique index is the hard floor. Existing
-- duplicates (if any) are collapsed before the index is created -- the
-- DELETE keeps the oldest row (lowest rowid = first-created).

-- DropIndex
DROP INDEX IF EXISTS "Finding_deviceId_idx";

-- CreateIndex
CREATE UNIQUE INDEX "Finding_deviceId_vulnerabilityId_key" ON "Finding"("deviceId", "vulnerabilityId");
