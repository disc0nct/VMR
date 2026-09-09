-- EPSS exploit-prediction columns on Vulnerability (nullable: unknown until the
-- daily epss-refresh worker scores the row; scoring treats NULL as 0).
ALTER TABLE "Vulnerability" ADD COLUMN "epss" REAL;
ALTER TABLE "Vulnerability" ADD COLUMN "epssUpdatedAt" DATETIME;
