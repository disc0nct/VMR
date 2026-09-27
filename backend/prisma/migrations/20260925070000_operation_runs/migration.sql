-- P1 Task 13: durable multi-step operation runs, and the outbox their
-- post-commit side effects are delivered from.
--
-- THE DEFECT, MEASURED (2026-09-27, backend/src/lib/measure-interruptions.ts,
-- run against the real provisioned database with real route code and a real
-- throw injected between steps). Four operations in this codebase commit their
-- steps one statement at a time and report success when they did not throw:
--
--   1. FLEET RESET. `POST /api/v1/settings/reset` runs FIVE separate `deleteMany`
--      calls (remediationTask, finding, scan, software, agent, device). A crash
--      between any two leaves a fleet in a state no operator has ever seen: tasks
--      gone, devices and findings intact. Measured: after one of the five had run,
--      the counts were unchanged (the lane had no tasks to delete) but the
--      structural fact is what matters - there is no transaction, so "how far did
--      it get" is answerable only by counting what is left, and the audit trail
--      holds `system.reset_requested` plus the ABSENCE of `system.reset`, which is
--      exactly what a reset that was never started also looks like.
--
--   2. INVENTORY INGEST. `processInventoryJob` opens NO transaction: `withDbWrite`
--      decides the memory arm vs the primary, it does not wrap the pipeline. Its
--      first durable write is `Device.lastSeen = now()`. Measured: a device whose
--      ingest was interrupted after that write reports `lastSeen` at the moment of
--      the crash, so the fleet view shows a healthy, just-checked-in host whose
--      software was partly written and whose findings were never written at all.
--      The ingest-queue journal is the only other record, it is on the FILESYSTEM
--      (backend/data/ingest-queue/journal.jsonl), and it exists only for the async
--      path - the sync path this repo's own suites drive has no such record.
--
--   3. LIFECYCLE SYNC. `refreshDeviceLifecycle` commits
--      `Device.lifecycleState = 'eol'` and then, as separate statements, upserts
--      the `EOL-<PRODUCT>-<CYCLE>` detector Vulnerability and creates/refreshes
--      its Finding. Measured: with the device update committed and the detector
--      create not, `Device.lifecycleState = 'eol'` and the device has ZERO
--      findings - so `GET /lifecycle/summary` counts an EOL host whose evidence
--      for being EOL does not exist, and nothing anywhere says a lifecycle pass
--      was in flight.
--
--   4. EVIDENCE PUBLICATION. `storeEvidence` writes pre.json, post.json and
--      diff.json as three separate `writeFile` calls into the LIVE evidence
--      directory. Measured: a directory holding only pre.json is archived by
--      `getEvidenceBundle` as a complete member of the device's evidence, with
--      `truncated: false` and no incompleteness marker, while `getEvidenceDiff`
--      for the same finding answers `null` - which the console reads identically
--      to "this device has produced no evidence". The two readers of the same
--      directory disagree about whether the record exists.
--
-- The common shape is not "the data is wrong". It is that the DATABASE cannot
-- distinguish a finished operation from a half-finished one. A retry therefore
-- cannot know what has already been done, and the only way to find out is to go
-- and look at the filesystem - which is the fabricated-outcome family this
-- campaign has closed four times already (the NATS buffer write, the header-only
-- CSV, the invented awxJobId, the 200 {dispatched:true} integration route).
--
-- WHAT THIS MIGRATION ADDS.
--
--   1. OperationRun - one row per logical operation, keyed by an IDEMPOTENT RUN ID
--      the caller derives from the work itself, so a retry of the same work finds
--      the same row and CONTINUES it rather than starting a second operation.
--      `state` is the entire point of the table:
--        running    claimed, in flight. NOT complete. A process that died here
--                   leaves this row behind, and it is the only evidence the
--                   operation existed at all.
--        succeeded  committed. The ONLY state that may be read as complete.
--        failed     rolled back or thrown. The run did not happen; retry is safe.
--        abandoned  a `running` row whose lease expired with no heartbeat, i.e.
--                   whose owner is provably gone. Recoverable, and not done.
--      `step` is the last checkpoint the work published inside its own
--      transaction, so "how far did it get" is a fact rather than an inference
--      from a missing audit row. `attempt` counts resumptions, so the population a
--      resume has to converge is visible as a number.
--
--   2. OperationOutbox - post-commit side effects (the success audit, the
--      auto-remediation trigger, the verification pass) written INSIDE the
--      operation's own transaction. An outbox row inherits its transaction's fate
--      exactly: a rolled-back run enqueued nothing, so a side effect can never be
--      published for work that never happened, and a committed run's rows become
--      visible only at the moment the work actually committed. The
--      `@@unique([runId, kind])` is what makes "resume without duplicating" a
--      database guarantee rather than a matter of code review discipline.
--
-- WHY tenantId AND targetId CARRY NO FOREIGN KEY. The same reason
-- MsrcClaim.vulnerabilityId and EnrollmentClaim.deviceId do: an operation run
-- must SURVIVE the thing it describes being deleted. A fleet reset deletes every
-- device; a run record that cascaded away with them would erase the only evidence
-- that the reset happened and was interrupted. A dangling reference here is
-- harmless - the row is a historical record, not a live edge - and a real FK would
-- mean a reset could be blocked by, or erase, its own audit of itself.
--
-- WHY THE LEASE. `owner`/`leaseExpiresAt` exist so a `running` row whose owner
-- died can be RECOVERED. Without them, one crashed run blocks its own kind for
-- ever and the retry path needs a human. With them, an expired lease is positive
-- evidence of absence, which is the same rule worker/ingest-lease.ts and
-- MsrcClaim.leaseExpiresAt already apply elsewhere in this codebase.
--
-- WHY NO BACKFILL, AND WHY THIS CANNOT FAIL ON AN EXISTING DATABASE. Both tables
-- are new and empty, so the migration only creates indexes on tables it just
-- created in the same file. There is no pre-existing data to violate a
-- constraint and no duplicate to repair, so this is forward-only and safe to apply
-- to a fleet that has never seen it.
--
-- Forward-only: new history, appended after 20260925080000_finding_duplicate_repair
-- and 20260925130000_msrc_claims. No applied migration is edited.
--
-- CreateTable
CREATE TABLE "OperationRun" (
    "id" TEXT NOT NULL PRIMARY KEY,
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
    "leaseExpiresAt" DATETIME,
    "startedAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "finishedAt" DATETIME,
    "updatedAt" DATETIME NOT NULL
);

-- CreateTable
CREATE TABLE "OperationOutbox" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "runId" TEXT NOT NULL,
    "kind" TEXT NOT NULL,
    "payloadJson" TEXT,
    "state" TEXT NOT NULL DEFAULT 'pending',
    "attempts" INTEGER NOT NULL DEFAULT 0,
    "reason" TEXT,
    "nextAttemptAt" DATETIME,
    "deliveredAt" DATETIME,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" DATETIME NOT NULL,

    CONSTRAINT "OperationOutbox_runId_fkey" FOREIGN KEY ("runId") REFERENCES "OperationRun" ("id") ON DELETE CASCADE ON UPDATE CASCADE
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
