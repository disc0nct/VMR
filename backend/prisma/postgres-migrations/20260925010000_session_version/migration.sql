-- P1 Task 3 / BE-005: current-state session revocation.
-- Provider-native PostgreSQL twin of
-- prisma/migrations/20260925010000_session_version/migration.sql. Forward-only:
-- this file is new history appended after 20260925000001_command_attempt_unique
-- and no applied migration is edited. Boolean/Int map to BOOLEAN/INTEGER on
-- PostgreSQL exactly as on SQLite, so the statement text is identical.
ALTER TABLE "User" ADD COLUMN "sessionVersion" INTEGER NOT NULL DEFAULT 1;
ALTER TABLE "User" ADD COLUMN "enabled" BOOLEAN NOT NULL DEFAULT true;
