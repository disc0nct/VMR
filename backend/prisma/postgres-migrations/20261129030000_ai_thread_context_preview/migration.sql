-- PostgreSQL twin of prisma/migrations/20261129030000_ai_thread_context_preview.
-- Nullable TEXT preserves existing messages and stores the same values-free manifest
-- representation as SQLite.

ALTER TABLE "AiThreadMessage" ADD COLUMN "contextPreviewJson" TEXT;
