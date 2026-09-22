-- CreateIndex (W5: audit chain-head read no longer sorts the whole table)
CREATE INDEX "AuditEvent_createdAt_id_idx" ON "AuditEvent"("createdAt", "id");
