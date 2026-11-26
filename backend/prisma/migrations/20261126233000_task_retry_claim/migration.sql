-- BE-015: make the retry claim durable. The old claim bumped updatedAt but
-- left status = failed, so a request that read the row after the claim could
-- claim it again and create a second clone. A nullable marker is safe for every
-- existing task and lets the CAS require "never claimed".
ALTER TABLE "RemediationTask" ADD COLUMN "retryClaimedAt" DATETIME;
