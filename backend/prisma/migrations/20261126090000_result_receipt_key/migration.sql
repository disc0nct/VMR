-- Preserve the exact public key that authenticated a result receipt. A device
-- may rotate its result key before an unapplied receipt is replayed; the old
-- proof must remain verifiable without retaining the old active key row.
ALTER TABLE "CommandResultReceipt" ADD COLUMN "resultKeyId" TEXT;
ALTER TABLE "CommandResultReceipt" ADD COLUMN "resultPublicKeyB64" TEXT;
