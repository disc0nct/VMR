-- PostgreSQL twin of
-- prisma/migrations/20261126090000_result_receipt_key/migration.sql.
-- Public key material only; no private key is persisted on a receipt.
ALTER TABLE "CommandResultReceipt" ADD COLUMN "resultKeyId" TEXT;
ALTER TABLE "CommandResultReceipt" ADD COLUMN "resultPublicKeyB64" TEXT;
