-- PostgreSQL twin of
-- prisma/migrations/20261126163200_user_mfa_pending_secret/migration.sql.
-- Stage a replacement MFA seed without touching the active factor.
ALTER TABLE "User" ADD COLUMN "mfaPendingSecret" TEXT;
