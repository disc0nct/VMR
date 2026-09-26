-- P1 Task 6 / BE-007: RemediationTask.findingId becomes a real relation to
-- Finding.id instead of an unconstrained scalar. Provider-native PostgreSQL
-- twin of prisma/migrations/20260925030000_finding_task_relation/migration.sql.
-- Forward-only: this file is new history appended after
-- 20260925010000_session_version and 20260925020000_enrollment_claim, and no
-- applied migration is edited or renumbered.
--
-- PostgreSQL can add a foreign key with a plain ALTER TABLE, so there is no
-- table rebuild here: the nullable column already exists (baseline,
-- 20260924000000) and the new constraint is additive. The only statements that
-- touch data are the SAME ones the SQLite rebuild performs in its INSERT
-- projection, so the two dialects end at the identical row set.
--
-- BACKFILL NOTE. The column was never constrained, so historical rows may carry
-- a findingId that names no live finding. PostgreSQL validates a new foreign key
-- against every existing row immediately, so those dangling pointers are
-- detached to NULL first (the same CASE the SQLite copy applies). Every
-- resolvable id and every task id is preserved verbatim. ON DELETE SET NULL:
-- deleting a finding detaches the task rather than cascading the deletion away
-- - remediation history is durable.
--
-- ROLLBACK NOTE. No down migration (forward-only ledger). Reverting the code
-- and dropping this one constraint restores the previous unconstrained-column
-- behaviour; the column and all its rows remain readable either way.
--
-- Detach dangling pointers so the constraint below can be added (see above).
UPDATE "RemediationTask"
SET "findingId" = NULL
WHERE "findingId" IS NOT NULL
  AND NOT EXISTS (SELECT 1 FROM "Finding" WHERE "Finding"."id" = "RemediationTask"."findingId");

-- AddForeignKey
ALTER TABLE "RemediationTask" ADD CONSTRAINT "RemediationTask_findingId_fkey" FOREIGN KEY ("findingId") REFERENCES "Finding"("id") ON DELETE SET NULL ON UPDATE CASCADE;
