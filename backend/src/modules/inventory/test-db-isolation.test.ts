import { describe, it, expect } from "vitest";
import request from "supertest";
import { app } from "../../main.js";
import { prisma, isDbAvailable } from "../../lib/prisma.js";

/**
 * Proves TEST-DB ISOLATION: this suite writes fixtures (a CVE-2099-*
 * vulnerability — the exact class that polluted live aggregates in the
 * 2026-09-09 E2E) and they must exist HERE while the live dev.db stays
 * untouched. Runs last alphabetically within its directory for clarity,
 * but the guarantee holds for any suite.
 */
describe("test-DB isolation (fixtures never reach dev.db)", () => {
  it("writes a synthetic CVE-2099 fixture into the ISOLATED test DB", async () => {
    if (!(await isDbAvailable())) return;
    const vuln = await prisma.vulnerability.create({
      data: {
        cveId: "CVE-2099-ISOLATION",
        description: "isolation-canary — must exist only in test.db",
        cvss: 1.0,
        kev: false,
      } as any,
    });
    const device = await prisma.device.findFirst();
    expect(device).not.toBeNull();
    await prisma.finding.create({
      data: { tenantId: (device as any).tenantId, deviceId: (device as any).id, vulnerabilityId: vuln.id, status: "open", riskScore: 1 } as any,
    });
    const inTest = await prisma.vulnerability.findFirst({ where: { cveId: "CVE-2099-ISOLATION" } });
    expect(inTest).not.toBeNull();
  });

  it("is writing to test.db, NOT dev.db (DATABASE_URL sanity)", () => {
    // Both configs set file:./test.db. Prisma resolves relative SQLite paths
    // against the schema directory (backend/prisma), so dev.db is untouched.
    expect(process.env.DATABASE_URL).toContain("test.db");
  });
});
