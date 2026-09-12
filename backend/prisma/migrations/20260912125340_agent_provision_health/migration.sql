-- RedefineTables
PRAGMA defer_foreign_keys=ON;
PRAGMA foreign_keys=OFF;
CREATE TABLE "new_Agent" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "deviceId" TEXT NOT NULL,
    "version" TEXT NOT NULL,
    "status" TEXT NOT NULL DEFAULT 'active',
    "lastHeartbeat" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "certExpiry" DATETIME,
    "ipAddress" TEXT,
    "managersJson" TEXT,
    "provisionFailCount" INTEGER NOT NULL DEFAULT 0,
    "lastProvisionFailKind" TEXT,
    "lastProvisionFailureAt" DATETIME,
    CONSTRAINT "Agent_deviceId_fkey" FOREIGN KEY ("deviceId") REFERENCES "Device" ("id") ON DELETE CASCADE ON UPDATE CASCADE
);
INSERT INTO "new_Agent" ("certExpiry", "deviceId", "id", "ipAddress", "lastHeartbeat", "managersJson", "status", "version") SELECT "certExpiry", "deviceId", "id", "ipAddress", "lastHeartbeat", "managersJson", "status", "version" FROM "Agent";
DROP TABLE "Agent";
ALTER TABLE "new_Agent" RENAME TO "Agent";
CREATE UNIQUE INDEX "Agent_deviceId_key" ON "Agent"("deviceId");
CREATE INDEX "Agent_status_lastHeartbeat_idx" ON "Agent"("status", "lastHeartbeat");
PRAGMA foreign_keys=ON;
PRAGMA defer_foreign_keys=OFF;
