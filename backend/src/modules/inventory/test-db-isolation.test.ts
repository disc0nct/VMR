import { describe, it, expect } from "vitest";
import request from "supertest";
import { app } from "../../main.js";
import { prisma } from "../../lib/prisma.js";
import { requireDb } from "../../../tests/require-db.js";
import { defaultTenantId } from "../../../tests/jwt-test-helper.js";

/**
 * Proves TEST-DB ISOLATION: this suite writes fixtures (a CVE-2099-*
 * vulnerability — the exact class that polluted live aggregates in the
 * 2026-09-09 E2E) and they must exist HERE while the live dev.db stays
 * untouched. Runs last alphabetically within its directory for clarity,
 * and the guarantee holds for any suite.
 */
describe("test-DB isolation (fixtures never reach dev.db)", () => {
  it("writes a synthetic CVE-2099 fixture into the ISOLATED test DB", async () => {
    // BE-036: this case used to RETURN EARLY when the probe missed, which meant
    // the suite whose entire job is to prove the canary landed reported success
    // having asserted nothing. requireDb() cannot return a boolean, so there is
    // nothing here to skip with.
    await requireDb("modules/inventory/test-db-isolation.test.ts");
    const vuln = await prisma.vulnerability.create({
      data: {
        cveId: "CVE-2099-ISOLATION",
        description: "isolation-canary — must exist only in test.db",
        cvss: 1.0,
        kev: false,
      } as any,
    });
    // The device is created HERE, not borrowed, and it is filed under the
    // SEEDED tenant — the `t_default` literal is not a row, so it fails the FK.
    //
    // This used to be `prisma.device.findFirst()` with no filter and a comment
    // claiming "the guarantee holds for any suite" — which was false, and the
    // falseness was load-bearing: the assertion only passed while some EARLIER
    // suite had happened to leave a device behind. `settings/reset.test.ts` (the
    // destructive fleet wipe) removes every device in the process, so this test
    // passed or failed purely as a function of the order vitest happened to run
    // the files in. Growing an unrelated suite changed that order and turned it
    // red, which is the only reason the order dependence was ever visible. A
    // test that needs a row another test might delete is not isolated, and this
    // one is the suite whose entire job is to prove isolation.
    const tenantId = (await defaultTenantId()) || "t_default";
    const device = await prisma.device.create({
      data: { tenantId, hostname: `be013-isolation-canary-${Date.now()}`, os: "Linux", osVersion: "0", arch: "x64", criticality: 1, group: "canary" } as any,
    });
    expect(device).not.toBeNull();
    await prisma.finding.create({
      data: { tenantId: (device as any).tenantId, deviceId: (device as any).id, vulnerabilityId: vuln.id, status: "open", riskScore: 1 } as any,
    });
    const inTest = await prisma.vulnerability.findFirst({ where: { cveId: "CVE-2099-ISOLATION" } });
    expect(inTest).not.toBeNull();
  });

  it("is writing to the throwaway test DB, NOT dev.db (DATABASE_URL sanity)", () => {
    // Prisma resolves relative SQLite paths against the schema directory
    // (backend/prisma), so dev.db is untouched. The throwaway name is
    // parameterised by VMR_TEST_DB (default test.db) so parallel runs in one
    // checkout each get their own database; the safety property is that the
    // active URL is that throwaway and never dev.db.
    const url = String(process.env.DATABASE_URL || "");
    const expected = process.env.VMR_TEST_DB || "test.db";
    expect(url).toContain(expected);
    expect(url, "refusing to run the suite against the live dev.db").not.toContain("dev.db");
  });
});
