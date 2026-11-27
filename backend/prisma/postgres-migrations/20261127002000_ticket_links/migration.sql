-- PostgreSQL twin of
-- prisma/migrations/20261127002000_ticket_links/migration.sql.
-- F-07: per-finding external ticket links plus their inbound/outbound event log.
CREATE TABLE "TicketLink" (
  "id" TEXT NOT NULL,
  "tenantId" TEXT NOT NULL,
  "findingId" TEXT NOT NULL,
  "provider" TEXT NOT NULL,
  "externalKey" TEXT NOT NULL,
  "externalUrl" TEXT,
  "externalId" TEXT,
  "state" TEXT NOT NULL DEFAULT 'open',
  "lastSyncedAt" TIMESTAMP(3),
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL,
  CONSTRAINT "TicketLink_pkey" PRIMARY KEY ("id")
);

CREATE TABLE "TicketLinkEvent" (
  "id" TEXT NOT NULL,
  "linkId" TEXT NOT NULL,
  "direction" TEXT NOT NULL,
  "kind" TEXT NOT NULL,
  "deliveryId" TEXT,
  "body" TEXT,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "TicketLinkEvent_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "TicketLink_findingId_provider_key" ON "TicketLink"("findingId", "provider");
CREATE INDEX "TicketLink_tenantId_state_idx" ON "TicketLink"("tenantId", "state");
CREATE INDEX "TicketLink_provider_externalKey_idx" ON "TicketLink"("provider", "externalKey");
CREATE UNIQUE INDEX "TicketLinkEvent_deliveryId_key" ON "TicketLinkEvent"("deliveryId");
CREATE INDEX "TicketLinkEvent_linkId_createdAt_idx" ON "TicketLinkEvent"("linkId", "createdAt");

ALTER TABLE "TicketLinkEvent" ADD CONSTRAINT "TicketLinkEvent_linkId_fkey"
  FOREIGN KEY ("linkId") REFERENCES "TicketLink"("id") ON DELETE CASCADE ON UPDATE CASCADE;
