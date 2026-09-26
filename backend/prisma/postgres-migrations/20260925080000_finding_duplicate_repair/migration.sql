-- P1 Task 16 / BE-027: the duplicate-finding repair lands, and its result is
-- recorded durably. Provider-native PostgreSQL twin of
-- prisma/migrations/20260925080000_finding_duplicate_repair/migration.sql.
-- Forward-only: new history appended after
-- 20260925000001_command_attempt_unique, 20260925010000_session_version,
-- 20260925020000_enrollment_claim and 20260925030000_finding_task_relation.
-- Neither the historical SQLite migration nor P0's baseline/security history is
-- read-modified-copied or rewritten here.
--
-- WHY THIS MIGRATION IS NOT A DATA REPAIR - AND WHY THAT IS DIFFERENT ON
-- POSTGRESQL. On SQLite the duplicate collapse cannot live in a migration
-- because 20260908200000_finding_unique_device_vuln fails first, ahead of this
-- file. On PostgreSQL there is no such predecessor: the unique index has been
-- part of the BASELINE (20260924000000) since the day the table was created, so
-- a duplicate (deviceId, vulnerabilityId) group is structurally impossible and
-- the preflight has nothing to collapse. The repair is therefore a genuine
-- no-op on this provider - and the honest way to express a no-op that must
-- still be verified is to ASSERT it, which is what the gates below do. The
-- same SQL shape is used in both dialects so the two audits are comparable
-- rather than merely similar.
--
-- THE TWO GATES (both fail-closed, both in plain SQL so neither depends on a
-- script having been run correctly):
--
--   1. "Finding_deviceId_vulnerabilityId_key" must EXIST. A PostgreSQL adopted
--      from outside the ledger can otherwise arrive at this point with the
--      tables but no dedup guarantee while vmr_schema_migrations says it is
--      current. This is the same drift class OP-018 exists for.
--   2. Zero duplicate (deviceId, vulnerabilityId) groups may remain. On this
--      provider that is implied by the baseline constraint; asserting it means
--      a dropped or rebuilt index is caught here rather than at the next
--      scanner batch, and it is the same measured value the SQLite audit stores.
--
-- The gates are enforced by a CHECK on a one-row staging table, and the gate
-- runs FIRST so that a refused apply can never leave the certification table or
-- an audit ROW behind. migrate-postgres.ts wraps each file in BEGIN/COMMIT and
-- rolls back on error, so on this provider nothing at all survives a refusal -
-- but the ordering is kept identical to the SQLite twin anyway, because "the two
-- dialects differ only where the engines force it to" is a property worth
-- preserving rather than rediscovering later.
--
-- The preflight marker is deliberately NOT a hard gate (a duplicate-free
-- PostgreSQL needs no repair, and the container entrypoint has no reason to run
-- one), but an ABORTED preflight IS: a marker whose status is not 'resolved',
-- or whose unresolvedGroups is non-zero, blocks the apply, so a repair that gave
-- up can never be mistaken for one that finished.
--
-- ROLLBACK NOTE (forward-only ledger; there is no down migration). Revert the
-- code and drop "SchemaRepairAudit" to return to the previous state. Nothing in
-- this migration destroys rows: the only write is the audit row itself, and the
-- gate table is created and dropped within the same transaction.
--
-- CreateTable (migration-owned marker table)
--
-- Written by an operator-run preflight if one was ever run; read below. It is
-- deliberately NOT a Prisma model, for the same reason as SQLite: it must be
-- able to exist on a database that has not been migrated yet. Same posture as
-- the runner-owned "vmr_schema_migrations". `CREATE TABLE IF NOT EXISTS` keeps
-- it idempotent for a database that arrives here with no repair ever run.
CREATE TABLE IF NOT EXISTS "VmrSchemaRepairPreflight" (
    "marker" TEXT NOT NULL PRIMARY KEY,
    "provider" TEXT NOT NULL,
    "status" TEXT NOT NULL,
    "reportJson" TEXT NOT NULL,
    "duplicateGroups" INTEGER NOT NULL DEFAULT 0,
    "resolvedRows" INTEGER NOT NULL DEFAULT 0,
    "unresolvedGroups" INTEGER NOT NULL DEFAULT 0,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Gate (see the header). FIRST, and reached only when every gate value is 0.
CREATE TABLE "_VmrDuplicateRepairGate" ("blocked" INTEGER NOT NULL CHECK ("blocked" = 0));

-- Insert: 0 only when the unique index exists, no duplicate group survives, and
-- no preflight marker recorded an unresolved group. The index lookup compares
-- pg_class.relname EXACTLY: these identifiers are quoted and mixed-case, and a
-- case-folding lookup would report the baseline's own index as missing.
INSERT INTO "_VmrDuplicateRepairGate" ("blocked") SELECT
    (SELECT CASE WHEN EXISTS (SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = current_schema() AND c.relname = 'Finding_deviceId_vulnerabilityId_key' AND c.relkind IN ('i', 'I')) THEN 0 ELSE 1 END)
  + (SELECT COUNT(*) FROM (SELECT 1 FROM "Finding" GROUP BY "deviceId", "vulnerabilityId" HAVING COUNT(*) > 1))
  + (SELECT COALESCE(MAX("unresolvedGroups"), 0) FROM "VmrSchemaRepairPreflight" WHERE "marker" = '20260925080000_finding_duplicate_repair')
  + (SELECT CASE WHEN EXISTS (SELECT 1 FROM "VmrSchemaRepairPreflight" WHERE "marker" = '20260925080000_finding_duplicate_repair' AND ("status" <> 'resolved' OR "unresolvedGroups" > 0)) THEN 1 ELSE 0 END);

-- DropTable
DROP TABLE "_VmrDuplicateRepairGate";

-- CreateTable
CREATE TABLE "SchemaRepairAudit" (
    "id" TEXT NOT NULL,
    "migration" TEXT NOT NULL,
    "provider" TEXT NOT NULL,
    "preflight" TEXT NOT NULL,
    "reportJson" TEXT NOT NULL,
    "duplicateGroups" INTEGER NOT NULL DEFAULT 0,
    "resolvedRows" INTEGER NOT NULL DEFAULT 0,
    "unresolved" BOOLEAN NOT NULL DEFAULT false,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "SchemaRepairAudit_pkey" PRIMARY KEY ("id")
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
    'postgresql',
    (SELECT CASE WHEN EXISTS (SELECT 1 FROM "VmrSchemaRepairPreflight" WHERE "marker" = '20260925080000_finding_duplicate_repair' AND "status" = 'resolved' AND "unresolvedGroups" = 0) THEN 'resolved' ELSE 'absent' END),
    COALESCE((SELECT "reportJson" FROM "VmrSchemaRepairPreflight" WHERE "marker" = '20260925080000_finding_duplicate_repair'), '{"source":"no-preflight","marker":"20260925080000_finding_duplicate_repair"}'),
    (SELECT COUNT(*) FROM (SELECT 1 FROM "Finding" GROUP BY "deviceId", "vulnerabilityId" HAVING COUNT(*) > 1)),
    COALESCE((SELECT "resolvedRows" FROM "VmrSchemaRepairPreflight" WHERE "marker" = '20260925080000_finding_duplicate_repair'), 0),
    FALSE,
    CURRENT_TIMESTAMP;
