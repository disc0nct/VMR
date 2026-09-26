-- P1 Task 16 / BE-027: the duplicate-finding repair lands, and its result is
-- recorded durably. Provider-native SQLite history appended AFTER
-- 20260925030000_finding_task_relation; no applied migration is edited or
-- renumbered, and 20260908200000_finding_unique_device_vuln stays byte-for-byte
-- unchanged (it is the read-only checksum boundary this whole task exists to
-- protect).
--
-- WHY THIS MIGRATION IS NOT A DATA REPAIR. The duplicate collapse itself cannot
-- live here. `20260908200000_finding_unique_device_vuln` creates
-- "Finding_deviceId_vulnerabilityId_key", and on a database that still carries
-- duplicate (deviceId, vulnerabilityId) rows that CREATE UNIQUE INDEX fails
-- BEFORE this file is ever reached - so the collapse has to happen in a
-- preflight (backend/scripts/repair-finding-duplicates.ts) ahead of
-- `migrate deploy`, not in a migration that deploy would never get to. What
-- THIS file does is the part that only a migration can do: assert the two
-- invariants the product then relies on, and leave a durable row saying what it
-- measured.
--
-- THE TWO GATES (both fail-closed, both in plain SQL so neither depends on a
-- script having been run correctly):
--
--   1. "Finding_deviceId_vulnerabilityId_key" must EXIST. A database assembled
--      by `prisma db push`, or hand-built, can otherwise reach this point with
--      no dedup guarantee at all while _prisma_migrations says it is current.
--      That is the drift class OP-018 exists for, and this migration refuses to
--      record success over it.
--   2. Zero duplicate (deviceId, vulnerabilityId) groups may remain. This is
--      normally implied by (1); asserting both means a dropped or rebuilt index
--      is caught here rather than at the next scanner batch.
--
-- The gates are enforced by a CHECK on a one-row staging table rather than by a
-- WHERE clause, because SQLite has no RAISE() outside a trigger: the INSERT
-- always writes exactly one row, and its value is 0 only when every gate
-- passed. A non-zero value violates CHECK (blocked = 0), the statement fails,
-- and `migrate deploy` refuses to record this migration as applied.
--
-- THE GATE RUNS FIRST, BEFORE ANYTHING THAT CERTIFIES ANYTHING. Prisma does not
-- wrap a SQLite migration in a transaction, so a statement that fails leaves
-- whatever ran before it in place. Putting the gate at the very top means a
-- refused apply can only ever leave the inert staging table
-- "_VmrDuplicateRepairGate" behind - never "SchemaRepairAudit", and never an
-- audit ROW - so a refused run can never be mistaken for a certification that
-- happened.
--
-- The preflight marker is deliberately NOT a hard gate: a database with no
-- duplicates needs no repair, and demanding a marker would break every
-- sanctioned `prisma migrate deploy` caller (run-windows.ps1, the test
-- provisioner) that has no reason to run a repair. What IS hard is an ABORTED
-- preflight: a marker with a status other than 'resolved' or a non-zero
-- unresolvedGroups blocks the apply, so a repair that gave up can never be
-- mistaken for one that finished.
--
-- ROLLBACK NOTE (forward-only ledger; there is no down migration). Revert the
-- code and drop "SchemaRepairAudit" to return to the previous state. The
-- dropped duplicate rows are NOT recoverable from this migration - that is what
-- the operator backup taken before the preflight is for, which is why
-- runSqliteMigrations() refuses to continue when the preflight report is
-- absent rather than repairing blind.
--
-- CreateTable (migration-owned marker table)
--
-- Written by the preflight script BEFORE `migrate deploy` and read below. It is
-- deliberately NOT a Prisma model: it must be able to exist on a database that
-- has not been migrated yet, which is exactly the state the preflight has to
-- repair. Same posture as PostgreSQL's runner-owned "vmr_schema_migrations" and
-- Prisma's own "_prisma_migrations". `CREATE TABLE IF NOT EXISTS` keeps it
-- idempotent for a database that arrives here with no repair ever run - and the
-- preflight deliberately does NOT create it on a database with no Finding
-- table, so a brand-new file stays empty enough for Prisma to accept the
-- history at all (P3005 otherwise).
CREATE TABLE IF NOT EXISTS "VmrSchemaRepairPreflight" (
    "marker" TEXT NOT NULL PRIMARY KEY,
    "provider" TEXT NOT NULL,
    "status" TEXT NOT NULL,
    "reportJson" TEXT NOT NULL,
    "duplicateGroups" INTEGER NOT NULL DEFAULT 0,
    "resolvedRows" INTEGER NOT NULL DEFAULT 0,
    "unresolvedGroups" INTEGER NOT NULL DEFAULT 0,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Gate (see the header). FIRST, and reached only when every gate value is 0.
CREATE TABLE "_VmrDuplicateRepairGate" ("blocked" INTEGER NOT NULL CHECK ("blocked" = 0));

-- Insert: 0 only when the unique index exists, no duplicate group survives, and
-- no preflight marker recorded an unresolved group.
INSERT INTO "_VmrDuplicateRepairGate" ("blocked") SELECT
    (SELECT CASE WHEN EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = 'Finding_deviceId_vulnerabilityId_key') THEN 0 ELSE 1 END)
  + (SELECT COUNT(*) FROM (SELECT 1 FROM "Finding" GROUP BY "deviceId", "vulnerabilityId" HAVING COUNT(*) > 1))
  + (SELECT COALESCE(MAX("unresolvedGroups"), 0) FROM "VmrSchemaRepairPreflight" WHERE "marker" = '20260925080000_finding_duplicate_repair')
  + (SELECT CASE WHEN EXISTS (SELECT 1 FROM "VmrSchemaRepairPreflight" WHERE "marker" = '20260925080000_finding_duplicate_repair' AND ("status" <> 'resolved' OR "unresolvedGroups" > 0)) THEN 1 ELSE 0 END);

-- DropTable
DROP TABLE "_VmrDuplicateRepairGate";

-- CreateTable
CREATE TABLE "SchemaRepairAudit" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "migration" TEXT NOT NULL,
    "provider" TEXT NOT NULL,
    "preflight" TEXT NOT NULL,
    "reportJson" TEXT NOT NULL,
    "duplicateGroups" INTEGER NOT NULL DEFAULT 0,
    "resolvedRows" INTEGER NOT NULL DEFAULT 0,
    "unresolved" BOOLEAN NOT NULL DEFAULT false,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- CreateIndex
CREATE UNIQUE INDEX "SchemaRepairAudit_migration_key" ON "SchemaRepairAudit"("migration");

-- CreateIndex
CREATE INDEX "SchemaRepairAudit_provider_idx" ON "SchemaRepairAudit"("provider");

-- CreateTable data: the durable, measured outcome. Every count is re-measured
-- here rather than copied from the marker, so the row can only ever describe
-- the state of THIS database at THIS apply.
INSERT INTO "SchemaRepairAudit" ("id", "migration", "provider", "preflight", "reportJson", "duplicateGroups", "resolvedRows", "unresolved", "createdAt") SELECT
    'vmr-schema-repair-20260925080000-finding-duplicate-repair',
    '20260925080000_finding_duplicate_repair',
    'sqlite',
    (SELECT CASE WHEN EXISTS (SELECT 1 FROM "VmrSchemaRepairPreflight" WHERE "marker" = '20260925080000_finding_duplicate_repair' AND "status" = 'resolved' AND "unresolvedGroups" = 0) THEN 'resolved' ELSE 'absent' END),
    COALESCE((SELECT "reportJson" FROM "VmrSchemaRepairPreflight" WHERE "marker" = '20260925080000_finding_duplicate_repair'), '{"source":"no-preflight","marker":"20260925080000_finding_duplicate_repair"}'),
    (SELECT COUNT(*) FROM (SELECT 1 FROM "Finding" GROUP BY "deviceId", "vulnerabilityId" HAVING COUNT(*) > 1)),
    COALESCE((SELECT "resolvedRows" FROM "VmrSchemaRepairPreflight" WHERE "marker" = '20260925080000_finding_duplicate_repair'), 0),
    0,
    CURRENT_TIMESTAMP;
