-- Agent package-manager capability facts + software arch (E2E follow-ups):
-- collectors.managers ({winget, choco, dism, apt, ...}) persisted on Agent so
-- the pkg_update create/schedule gate can refuse doomed Windows tasks the way
-- the KB gate refuses doomed patch_installs; Software.arch records the
-- reporter-supplied architecture (nullable — old rows and agents that omit
-- it keep NULL).

-- AlterTable
ALTER TABLE "Agent" ADD COLUMN "managersJson" TEXT;

-- AlterTable
ALTER TABLE "Software" ADD COLUMN "arch" TEXT;
