-- P2 Task 20: durable MSRC mapping claims, and a database-enforced identity for
-- the mapping rows the msrc worker derives.
--
-- THE DEFECT, MEASURED (2026-09-26, backend/src/worker/msrc-refresh.ts).
-- Two concurrent workers on ONE CVE each ran the external SUG lookup and each
-- INSERTED the same Patch row: 2 rows, 2 lookups. The worker's duplicate guard
-- was a `findFirst` immediately before a `create`, and nothing in the database
-- refused the second insert, so the Patch table grows by one duplicate per
-- racing worker per cycle, for ever. Separately, a CVE whose lookup always
-- throws was re-queried on every cycle (4 cycles, 4 lookups, `pending` never
-- clearing) with no attempt counter, no backoff and no record anywhere, and a
-- CVE id the SUG parser rejects was `continue`d in silence while consuming a
-- slot of the BOUNDED run, so a valid CVE behind it got nothing that cycle.
--
-- WHAT THIS MIGRATION ADDS.
--   1. MsrcClaim - one row per CVE, keyed by the UNIQUE cveId that is the unit
--      of external work, carrying owner / lease / attempts / backoff / terminal
--      quarantine state. That is the "running" flag promoted from a
--      process-local `let running` to something a second process can see, and it
--      is where a poison row's attempt count becomes observable.
--   2. Patch.msrcMappingKey + its UNIQUE index - the identity the worker
--      actually derived, so a second publication of the same mapping is refused
--      BY THE DATABASE rather than by a read that can be raced.
--
-- WHY `msrcMappingKey` IS NULLABLE, AND WHY THAT IS THE MECHANISM. Both SQLite
-- and PostgreSQL treat NULLs as DISTINCT in a unique index. So every Patch row
-- written by any other producer - nvd, rhsa, sync-windows-cves, the fixture
-- seeding in src/lib/msrc-oracle.test.ts - carries NULL and is unconstrained,
-- and this migration CANNOT fail on a database that already holds the msrc
-- duplicates it exists to stop adding to. A composite UNIQUE over
-- (vulnerabilityId, source, pkg, fixedVersion) would have had to either fail
-- that deploy or delete rows in a migration, and a dedup that silently drops a
-- row it should have kept is the worse of the two. The rows already duplicated
-- are left exactly as they are: they are pure derived data, the worker re-derives
-- them, and they cannot grow.
--
-- Forward-only: new history appended after 20260925080000_finding_duplicate_repair;
-- no applied migration is edited. No backfill is required - MsrcClaim with no
-- rows simply means no CVE has been claimed yet, and every msrcMappingKey is NULL
-- until a worker publishes a new mapping.
--
-- CreateTable
CREATE TABLE "MsrcClaim" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "cveId" TEXT NOT NULL,
    "vulnerabilityId" TEXT,
    "state" TEXT NOT NULL DEFAULT 'pending',
    "owner" TEXT,
    "leaseExpiresAt" DATETIME,
    "attempts" INTEGER NOT NULL DEFAULT 0,
    "nextAttemptAt" DATETIME,
    "reason" TEXT,
    "mappingsJson" TEXT,
    "checkedAt" DATETIME,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" DATETIME NOT NULL
);

-- CreateIndex
CREATE UNIQUE INDEX "MsrcClaim_cveId_key" ON "MsrcClaim"("cveId");

-- CreateIndex
CREATE INDEX "MsrcClaim_state_nextAttemptAt_idx" ON "MsrcClaim"("state", "nextAttemptAt");

-- CreateIndex
CREATE INDEX "MsrcClaim_state_leaseExpiresAt_idx" ON "MsrcClaim"("state", "leaseExpiresAt");

-- AlterTable
ALTER TABLE "Patch" ADD COLUMN "msrcMappingKey" TEXT;

-- CreateIndex
CREATE UNIQUE INDEX "Patch_msrcMappingKey_key" ON "Patch"("msrcMappingKey");
