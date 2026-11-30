-- Durable leases for encrypted assistant placeholders. Nullable columns keep
-- every existing completed/user message unchanged; only a live reservation has
-- both timestamps. The expiry index supports startup/hourly crash recovery.

ALTER TABLE "AiThreadMessage" ADD COLUMN "reservedAt" DATETIME;
ALTER TABLE "AiThreadMessage" ADD COLUMN "expiresAt" DATETIME;

CREATE INDEX "AiThreadMessage_expiresAt_idx" ON "AiThreadMessage"("expiresAt");
