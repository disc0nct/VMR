-- P1 Task 3 / BE-005: current-state session revocation.
-- Adds the durable per-user session version every login JWT carries as `ver`
-- plus the account-level enabled switch. authRequired reloads the user and
-- requires sessionVersion/enabled/role/tenant to match, so a logout, delete,
-- disable or demote invalidates live tokens immediately instead of at expiry.
-- Existing rows start at version 1 / enabled, matching tokens minted before
-- this migration is applied (those legacy tokens carry no `ver` claim and are
-- covered by the bounded migration window documented in lib/session.ts).
ALTER TABLE "User" ADD COLUMN "sessionVersion" INTEGER NOT NULL DEFAULT 1;
ALTER TABLE "User" ADD COLUMN "enabled" BOOLEAN NOT NULL DEFAULT true;
