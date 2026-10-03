-- P1 Task 13: durable multi-step operation runs, and the outbox their
-- post-commit side effects are delivered from.
--
-- Provider-native PostgreSQL twin of
-- prisma/migrations/20260925070000_operation_runs/migration.sql. Forward-only:
-- this file is new history and no applied migration is edited. The column set,
-- the constraints and the index names are identical to the SQLite migration; the
-- only differences are the two dialect spellings the rest of this directory
-- already uses -
--
--   DATETIME           -> TIMESTAMP(3)
--   inline PRIMARY KEY -> named CONSTRAINT ... PRIMARY KEY
--
-- - and the one BY-DESIGN duality difference, which is the entire point of the
-- two schemas existing: OperationOutbox.payloadJson is native JSONB here and TEXT
-- on sqlite, so every writer must go through stringifyJsonField/parseJsonField and
-- neither provider can be handed a double-encoded value.
--
-- THE FOUR MEASURED INTERRUPTIONS this table exists for are described in full in
-- the SQLite migration's header: a fleet reset that deletes five tables in five
-- separate statements; an inventory ingest that advances Device.lastSeen and
-- commits it before the findings exist; a lifecycle sync that commits
-- Device.lifecycleState='eol' before the EOL detector finding that explains it;
-- and an evidence publication that writes three files into the live directory one
-- at a time. In every case the database cannot tell a finished operation from a
-- half-finished one, so a retry cannot know what has already been done. The
-- reasoning for `state` (only `succeeded` is complete), for the idempotent run id,
-- for the lease, and for tenantId/targetId deliberately carrying no foreign key
-- (a run must survive the deletion it describes) is written out there and applies
-- identically here.
--
-- No backfill: both tables are new and empty, so this migration creates indexes
-- only on tables it created in the same file and cannot fail on existing data.
--
-- CreateTable
CREATE TABLE "OperationRun" (
    "id" TEXT NOT NULL,
    "kind" TEXT NOT NULL,
    "targetId" TEXT NOT NULL,
    "tenantId" TEXT,
    "state" TEXT NOT NULL DEFAULT 'running',
    "attempt" INTEGER NOT NULL DEFAULT 1,
    "contentHash" TEXT,
    "step" TEXT,
    "errorCode" TEXT,
    "errorText" TEXT,
    "owner" TEXT,
    "leaseExpiresAt" TIMESTAMP(3),
    "startedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "finishedAt" TIMESTAMP(3),
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "OperationRun_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "OperationOutbox" (
    "id" TEXT NOT NULL,
    "runId" TEXT NOT NULL,
    "kind" TEXT NOT NULL,
    "payloadJson" JSONB,
    "state" TEXT NOT NULL DEFAULT 'pending',
    "attempts" INTEGER NOT NULL DEFAULT 0,
    "reason" TEXT,
    "nextAttemptAt" TIMESTAMP(3),
    "deliveredAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "OperationOutbox_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "OperationRun_kind_targetId_idx" ON "OperationRun"("kind", "targetId");

-- CreateIndex
CREATE INDEX "OperationRun_state_leaseExpiresAt_idx" ON "OperationRun"("state", "leaseExpiresAt");

-- CreateIndex
CREATE INDEX "OperationRun_state_updatedAt_idx" ON "OperationRun"("state", "updatedAt");

-- CreateIndex
CREATE UNIQUE INDEX "OperationOutbox_runId_kind_key" ON "OperationOutbox"("runId", "kind");

-- CreateIndex
CREATE INDEX "OperationOutbox_state_nextAttemptAt_idx" ON "OperationOutbox"("state", "nextAttemptAt");

-- CreateIndex
CREATE INDEX "OperationOutbox_state_createdAt_idx" ON "OperationOutbox"("state", "createdAt");

-- AddForeignKey
ALTER TABLE "OperationOutbox" ADD CONSTRAINT "OperationOutbox_runId_fkey" FOREIGN KEY ("runId") REFERENCES "OperationRun"("id") ON DELETE CASCADE ON UPDATE CASCADE;
