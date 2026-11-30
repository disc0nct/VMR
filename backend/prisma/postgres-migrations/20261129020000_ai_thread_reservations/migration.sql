-- PostgreSQL twin of prisma/migrations/20261129020000_ai_thread_reservations.
-- Nullable lease columns preserve existing rows; the expiry index supports
-- startup/hourly crash recovery without a schema-side default lease.

ALTER TABLE "AiThreadMessage" ADD COLUMN "reservedAt" TIMESTAMP(3);
ALTER TABLE "AiThreadMessage" ADD COLUMN "expiresAt" TIMESTAMP(3);

CREATE INDEX "AiThreadMessage_expiresAt_idx" ON "AiThreadMessage"("expiresAt");
