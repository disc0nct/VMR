-- F-07: per-finding external ticket links plus their inbound/outbound event log.
CREATE TABLE "TicketLink" (
  "id" TEXT NOT NULL PRIMARY KEY,
  "tenantId" TEXT NOT NULL,
  "findingId" TEXT NOT NULL,
  "provider" TEXT NOT NULL,
  "externalKey" TEXT NOT NULL,
  "externalUrl" TEXT,
  "externalId" TEXT,
  "state" TEXT NOT NULL DEFAULT 'open',
  "lastSyncedAt" DATETIME,
  "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" DATETIME NOT NULL
);

CREATE TABLE "TicketLinkEvent" (
  "id" TEXT NOT NULL PRIMARY KEY,
  "linkId" TEXT NOT NULL,
  "direction" TEXT NOT NULL,
  "kind" TEXT NOT NULL,
  "deliveryId" TEXT,
  "body" TEXT,
  "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "TicketLinkEvent_linkId_fkey" FOREIGN KEY ("linkId") REFERENCES "TicketLink" ("id") ON DELETE CASCADE ON UPDATE CASCADE
);

CREATE UNIQUE INDEX "TicketLink_findingId_provider_key" ON "TicketLink"("findingId", "provider");
CREATE INDEX "TicketLink_tenantId_state_idx" ON "TicketLink"("tenantId", "state");
CREATE INDEX "TicketLink_provider_externalKey_idx" ON "TicketLink"("provider", "externalKey");
CREATE UNIQUE INDEX "TicketLinkEvent_deliveryId_key" ON "TicketLinkEvent"("deliveryId");
CREATE INDEX "TicketLinkEvent_linkId_createdAt_idx" ON "TicketLinkEvent"("linkId", "createdAt");
