-- Persist the server-owned, values-free context manifest for one assistant turn.
-- Nullable TEXT preserves every existing message; no JSON column or provider-specific
-- storage is introduced because both schemas already use String for scalar JSON text.

ALTER TABLE "AiThreadMessage" ADD COLUMN "contextPreviewJson" TEXT;
