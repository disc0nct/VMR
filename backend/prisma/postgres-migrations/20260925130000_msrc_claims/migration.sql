-- P2 Task 20: durable MSRC mapping claims, and a database-enforced identity for
-- the mapping rows the msrc worker derives.
--
-- Provider-native PostgreSQL twin of
-- prisma/migrations/20260925130000_msrc_claims/migration.sql. Forward-only:
-- this file is new history appended after 20260925080000_finding_duplicate_repair
-- and no applied migration is edited. The column set, constraints and index names
-- are identical to the SQLite migration; only the dialect spellings differ, the
-- same two differences as in 20260925000000_command_security and
-- 20260925020000_enrollment_claim:
--
--   DATETIME           -> TIMESTAMP(3)
--   inline PRIMARY KEY -> named CONSTRAINT ... PRIMARY KEY
--
-- and one BY-DESIGN duality difference, which is the point of the two schemas
-- existing: MsrcClaim.mappingsJson is native Json here and TEXT on sqlite, so
-- every writer must go through stringifyJsonField/parseJsonField and neither
-- provider can be handed a double-encoded value.
--
-- The reasoning behind MsrcClaim, behind `cveId` as its natural key, and behind
-- `Patch.msrcMappingKey` being NULLABLE (NULLs are distinct in a unique index
-- on both providers, which is what makes this migration incapable of failing on
-- a database that already holds the msrc duplicates it stops adding to) is
-- written out in full in the SQLite migration's header comment; it applies
-- identically here. The one statement that is NOT identical in form is the
-- AlterTable, because PostgreSQL's ADD COLUMN takes the same shape but is
-- written without the SQLite provider's table-rebuild semantics being relevant.
--
-- CreateTable
CREATE TABLE "MsrcClaim" (
    "id" TEXT NOT NULL,
    "cveId" TEXT NOT NULL,
    "vulnerabilityId" TEXT,
    "state" TEXT NOT NULL DEFAULT 'pending',
    "owner" TEXT,
    "leaseExpiresAt" TIMESTAMP(3),
    "attempts" INTEGER NOT NULL DEFAULT 0,
    "nextAttemptAt" TIMESTAMP(3),
    "reason" TEXT,
    "mappingsJson" JSONB,
    "checkedAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "MsrcClaim_pkey" PRIMARY KEY ("id")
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
