-- Latest-only ports/services snapshots from the agent inventory ingest
-- (collectors.ports/services + osquery enrichment), persisted on Device.
-- Each ingest that carries the collectors overwrites the snapshot; cycles
-- that omit them leave the previous snapshot untouched (no history kept).

-- AlterTable
ALTER TABLE "Device" ADD COLUMN "portsJson" TEXT;

-- AlterTable
ALTER TABLE "Device" ADD COLUMN "servicesJson" TEXT;
