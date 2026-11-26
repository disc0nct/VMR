-- Stage a replacement MFA seed without touching the active factor. A NULL
-- value means there is no reenrollment awaiting confirmation.
ALTER TABLE "User" ADD COLUMN "mfaPendingSecret" TEXT;
