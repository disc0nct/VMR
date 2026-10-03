/**
 * T11 E2E — EOL lifecycle flow (Task 9, final scenario of the battery)
 * End-to-end proof of the Tasks 1–8 chain:
 *   enroll testos/2099 device → inventory with CVE-2099-60001 →
 *   detector EOL-TESTOS-2099 open at risk 95 / slaDue ≤ 15d →
 *   summary reflects it → accepted-risk quorum (Operator creates,
 *   TenantAdmin approves; same-sub → 403 quorum_self_approval) →
 *   checkOverdue suppresses the overdue finding
 *   (sla.suppressed_eol_exception) → audit chain stays valid →
 *   afterAll cascade-deletes the fixtures in FK order
 *   (exceptions → findings → tasks → scans → device → vulns →
 *   testos/2099 release).
 *
 * Reserved fixtures (vuln/routes.test.ts conventions): hostname
 * eol-e2e-t11-*, product testos / cycle 2099, CVE-2099-60001,
 * detector EOL-TESTOS-2099 — the catalog stays scanner-only between runs.
 *
 * Requires the sqlite DB (DATABASE_URL=file:./dev.db): the lifecycle state
 * machine and the detector have no in-memory fallback.
 * Run: npx vitest run tests/e2e  (from backend/)
 */
import { describe, it, expect, beforeAll, afterAll } from "vitest";
import request from "supertest";
import jwt from "jsonwebtoken";
import { app } from "../../src/main.js";
import { prisma, isDbAvailable } from "../../src/lib/prisma.js";
import { computeRiskScore, applyEolUplift } from "../../src/lib/risk.js";
import { checkOverdue } from "../../src/worker/slaChecker.js";
import { expectAuditChainIntact, expectAuditListScope, verifyEndpoint } from '../audit-chain-assertions.js';

const JWT_SECRET = process.env.JWT_SECRET || "dev_only_change_me_32_chars_min";
function bearer(role: string) {
  const sub = `test-${role.toLowerCase()}`;
  const token = jwt.sign({ sub, email: `${sub}@test.local`, role, tenantId: "t_default" , ver: 1 }, JWT_SECRET, {
    expiresIn: "1h",
  });
  return `Bearer ${token}`;
}

const HOST = `eol-e2e-t11-${Date.now().toString(36)}`;
const PRODUCT = "testos";
const CYCLE = "2099";
const CVE = "CVE-2099-60001";
const DETECTOR = "EOL-TESTOS-2099";
const EOL_DATE_ISO = "2026-01-01"; // past EOL, grace (30d) long over → state 'eol'
const DAY = 86400000;
const REASON = "Compensating controls: network isolation enforced at the firewall";

let deviceId = "";
let detectorFindingId = "";
let cveFindingId = "";
let exceptionId = "";

function parseEv(v: any): any {
  return typeof v === "string" ? JSON.parse(v) : v;
}

// FK order: exceptions → findings → tasks → scans → device → vulns → release
async function sweep() {
  if (!deviceId) return;
  try {
    await prisma.eolException.deleteMany({ where: { deviceId } });
    await prisma.finding.deleteMany({ where: { deviceId } });
    await prisma.remediationTask.deleteMany({ where: { deviceId } });
    await prisma.scan.deleteMany({ where: { deviceId } });
    await prisma.software.deleteMany({ where: { deviceId } });
    await prisma.device.deleteMany({ where: { id: deviceId } });
    // Reserved vuln rows: sweep stray findings (correlation may have matched
    // elsewhere) then the rows themselves — scanner-only between runs.
    const vids = (
      await prisma.vulnerability.findMany({ where: { cveId: { in: [CVE, DETECTOR] } }, select: { id: true } })
    ).map((v: any) => v.id);
    if (vids.length) {
      await prisma.finding.deleteMany({ where: { vulnerabilityId: { in: vids } } });
      await prisma.vulnerability.deleteMany({ where: { id: { in: vids } } });
    }
    await prisma.lifecycleRelease.deleteMany({ where: { product: PRODUCT, cycle: CYCLE } });
  } catch {}
}

async function ingestWithCatalog() {
  // The testos/2099 row is fixture-only (never seeded). Sibling lifecycle
  // suites sweep the same reserved namespace, so re-upsert before each ingest
  // pass — ingest is idempotent by design (refresh evidence, re-anchor SLA).
  await prisma.lifecycleRelease.upsert({
    where: { product_cycle: { product: PRODUCT, cycle: CYCLE } },
    update: { eolDate: new Date(`${EOL_DATE_ISO}T00:00:00.000Z`), extendedDate: null },
    create: { product: PRODUCT, cycle: CYCLE, eolDate: new Date(`${EOL_DATE_ISO}T00:00:00.000Z`), extendedDate: null },
  });
  return request(app)
    .post(`/api/v1/devices/${deviceId}/inventory`)
    .set("Authorization", bearer("SuperAdmin"))
    .send({
      os: PRODUCT,
      osVersion: CYCLE,
      osBuild: CYCLE,
      arch: "x64",
      criticality: 4,
      collectors: {
        software: [{ name: "eoltestpkg", version: "1.0.0", vendor: "TestVendor" }],
        trivy: [{ cve: CVE, pkg: "eoltestpkg", installed: "1.0.0", fixed: "9.9.9", cvss: 9.0, severity: "HIGH", title: "E2E t11 fixture CVE" }],
      },
    });
}

describe("T11 E2E — EOL lifecycle flow", () => {
  beforeAll(async () => {
    const dbOk = await isDbAvailable();
    expect(dbOk, "t11 requires the sqlite DB (DATABASE_URL=file:./dev.db): the lifecycle state machine has no in-memory fallback").toBe(true);

    // Reserved scanner-only vuln, alias can never match a real host
    await prisma.vulnerability.upsert({
      where: { cveId: CVE },
      update: { cvss: 9.0, kev: false },
      create: { cveId: CVE, cvss: 9.0, kev: false, description: "E2E fixture vuln for t11 lifecycle flow", fixedVersion: "9.9.9", aliases: "eoltestpkg" },
    });

    // Enroll the testos/2099 device
    const devRes = await request(app)
      .post("/api/v1/devices")
      .set("Authorization", bearer("SuperAdmin"))
      .send({ hostname: HOST, os: PRODUCT, osVersion: CYCLE, arch: "x64", criticality: 4, group: "servers" });
    expect([200, 201].includes(devRes.status)).toBe(true);
    deviceId = devRes.body.device.id;

    // Inventory with osBuild + CVE-2099-60001 → ingest persists osBuild,
    // creates the CVE finding, then the lifecycle hook classifies the OS and
    // opens the detector. Retry once if a parallel sweep raced the catalog
    // (state stays 'unknown' when the release row vanished mid-ingest).
    await ingestWithCatalog();
    let devGet = await request(app).get(`/api/v1/devices/${deviceId}`).set("Authorization", bearer("Analyst"));
    if (devGet.body.device?.lifecycle?.state !== "eol") {
      await ingestWithCatalog();
      devGet = await request(app).get(`/api/v1/devices/${deviceId}`).set("Authorization", bearer("Analyst"));
    }
    expect(devGet.body.device?.lifecycle?.state).toBe("eol");

    // Locate both findings via the API
    const listRes = await request(app).get(`/api/v1/findings?deviceId=${deviceId}`).set("Authorization", bearer("Analyst"));
    expect(listRes.status).toBe(200);
    const findings: any[] = listRes.body.findings || [];
    const det = findings.find((f: any) => f.vulnerability?.cveId === DETECTOR);
    const cveF = findings.find((f: any) => f.vulnerability?.cveId === CVE);
    expect(det, "detector finding EOL-TESTOS-2099 must exist after ingest").toBeTruthy();
    expect(cveF, "CVE-2099-60001 finding must exist after ingest").toBeTruthy();
    detectorFindingId = det.id;
    cveFindingId = cveF.id;
  }, 30000);

  afterAll(async () => {
    const dbOk = await isDbAvailable();
    if (dbOk) await sweep();
    try {
      await prisma.$disconnect();
    } catch {}
  });

  it("T11.1 device payload carries lifecycle {state:'eol', daysSinceEol, osBuild, exception:null}", async () => {
    const res = await request(app).get(`/api/v1/devices/${deviceId}`).set("Authorization", bearer("Analyst"));
    expect(res.status).toBe(200);
    const lc = res.body.device.lifecycle;
    expect(lc).toBeTruthy();
    expect(Object.keys(lc).sort()).toEqual(["daysSinceEol", "exception", "osBuild", "state"]);
    expect(lc.state).toBe("eol");
    expect(typeof lc.daysSinceEol).toBe("number");
    expect(lc.daysSinceEol).toBeGreaterThanOrEqual(200); // 2026-01-01 EOL, well past grace
    expect(lc.osBuild).toBe(CYCLE);
    expect(lc.exception).toBeNull(); // no exception yet
  });

  it("T11.2 detector EOL-TESTOS-2099 open at risk 95, slaDue ≤ 15d, lifecycle-detector alias", async () => {
    const res = await request(app).get(`/api/v1/findings/${detectorFindingId}`).set("Authorization", bearer("Analyst"));
    let det: any;
    if (res.status === 200 && res.body.finding) det = res.body.finding;
    else {
      const list = await request(app).get(`/api/v1/findings?deviceId=${deviceId}`).set("Authorization", bearer("Analyst"));
      det = list.body.findings.find((f: any) => f.id === detectorFindingId);
    }
    expect(det).toBeTruthy();
    expect(det.status).toBe("open");
    expect(det.riskScore).toBe(95); // pinned DETECTOR_RISK
    const slaH = (new Date(det.slaDue).getTime() - Date.now()) / 3600000;
    expect(slaH).toBeGreaterThan(0); // not overdue
    expect(slaH).toBeLessThanOrEqual(24 * 15 + 1); // EOL_SLA_DAYS=15 (+1h clock slack)
    const vulnRow: any = await prisma.vulnerability.findUnique({ where: { cveId: DETECTOR } });
    expect(vulnRow).toBeTruthy();
    expect(String(vulnRow.aliases)).toContain("lifecycle-detector");
    const ev = parseEv(det.evidenceJson);
    expect(ev.lifecycle.state).toBe("eol");
    expect(ev.lifecycle.eolDate).toBe(EOL_DATE_ISO);
  });

  it("T11.3 CVE-2099-60001 finding uplifted +15 (cap 100), SLA capped at ≤ 15d", async () => {
    const base = computeRiskScore({ cvss: 9.0, isKev: false, criticality: 4 });
    const expected = applyEolUplift(base, "eol");
    expect(expected).toBe(Math.min(100, base + 15));
    const list = await request(app).get(`/api/v1/findings?deviceId=${deviceId}`).set("Authorization", bearer("Analyst"));
    const cveF = list.body.findings.find((f: any) => f.id === cveFindingId);
    expect(cveF).toBeTruthy();
    expect(cveF.status).toBe("open");
    expect(cveF.riskScore).toBe(expected);
    const slaH = (new Date(cveF.slaDue).getTime() - Date.now()) / 3600000;
    expect(slaH).toBeLessThanOrEqual(24 * 15 + 1); // EOL SLA compression ceiling
  });

  it("T11.4 summary reflects the EOL device (byState.eol ≥ 1, fleetPctEol > 0); horizons exclude eol", async () => {
    const res = await request(app).get("/api/v1/lifecycle/summary").set("Authorization", bearer("Analyst"));
    expect(res.status).toBe(200);
    expect(Object.keys(res.body)).toEqual(
      expect.arrayContaining(["fleetPctEol", "meanDaysPastEol", "kevOnEol", "exceptionCoverage", "controlCoverage", "byState", "generatedAt"])
    );
    expect(res.body.byState.eol).toBeGreaterThanOrEqual(1);
    expect(res.body.fleetPctEol).toBeGreaterThan(0);
    expect(res.body.controlCoverage).toBeNull(); // honesty rule: compensating controls unmapped
    const horizons = await request(app).get("/api/v1/lifecycle/horizons?within=365").set("Authorization", bearer("Analyst"));
    expect(horizons.status).toBe(200);
    expect(Array.isArray(horizons.body)).toBe(true);
    // horizons are approaching_eol only — an eol device must not appear
    expect(horizons.body.some((r: any) => r.deviceId === deviceId)).toBe(false);
  });

  it("T11.5 accepted-risk quorum: Operator creates (pending), same-sub 403, TenantAdmin activates", async () => {
    const expiresAt = new Date(Date.now() + 90 * DAY).toISOString();
    const created = await request(app)
      .post("/api/v1/lifecycle/exceptions")
      .set("Authorization", bearer("Operator"))
      .send({ deviceId, state: "accepted-risk", reason: REASON, owner: "infra-team", expiresAt });
    expect(created.status).toBe(201);
    expect(created.body.exception.active).toBe(false); // pending until second approval
    exceptionId = created.body.exception.id;

    const self = await request(app).post(`/api/v1/lifecycle/exceptions/${exceptionId}/approve`).set("Authorization", bearer("Operator"));
    expect(self.status).toBe(403);
    expect(self.body.error).toBe("quorum_self_approval");

    const quorum = await request(app)
      .post(`/api/v1/lifecycle/exceptions/${exceptionId}/approve`)
      .set("Authorization", bearer("TenantAdmin"));
    expect(quorum.status).toBe(200);
    expect(quorum.body.exception.active).toBe(true);
    expect(quorum.body.exception.approvals.length).toBe(2);

    const createdAudit = await prisma.auditEvent.findFirst({ where: { action: "lifecycle.exception_created", targetId: exceptionId } });
    expect(createdAudit).toBeTruthy();
    const approvedAudit = await prisma.auditEvent.findFirst({ where: { action: "lifecycle.exception_approved", targetId: exceptionId } });
    expect(approvedAudit).toBeTruthy();
  });

  it("T11.6 active exception surfaces in summary coverage and the device payload", async () => {
    const summary = await request(app).get("/api/v1/lifecycle/summary").set("Authorization", bearer("Analyst"));
    expect(summary.status).toBe(200);
    expect(summary.body.exceptionCoverage).toBeGreaterThan(0);
    const dev = await request(app).get(`/api/v1/devices/${deviceId}`).set("Authorization", bearer("Analyst"));
    expect(dev.status).toBe(200);
    expect(dev.body.device.lifecycle.exception).toBeTruthy();
    expect(dev.body.device.lifecycle.exception.state).toBe("accepted-risk");
  });

  it("T11.7 checkOverdue suppresses the overdue finding (sla.suppressed_eol_exception)", async () => {
    await prisma.finding.update({ where: { id: cveFindingId }, data: { slaDue: new Date(Date.now() - DAY) } });
    const res = await checkOverdue();
    // the active exception relieves SLA pressure: nothing on our device is overdue
    expect(res.overdue.some((o: any) => o.deviceId === deviceId)).toBe(false);
    const sup = await prisma.auditEvent.findFirst({ where: { action: "sla.suppressed_eol_exception", targetId: cveFindingId } });
    expect(sup).toBeTruthy();
  });

  it("T11.8 audit chain valid with the lifecycle.* events recorded", async () => {
    // The chain claim belongs on the endpoint that can DECIDE it. This file
    // asserted `body.chainValid === true` on the LIST endpoint, which is null BY
    // DESIGN whenever the page cannot be certified as a contiguous slice - and it
    // failed in the full suite for exactly that reason while passing alone. See
    // tests/audit-chain-assertions.ts.
    await expectAuditChainIntact(
      await verifyEndpoint(bearer('Auditor')),
      't11-lifecycle.e2e.test.ts: T11.8 with the lifecycle.* events recorded',
    );
    // The list endpoint keeps the assertion it CAN make.
    expectAuditListScope(
      await request(app).get("/api/v1/audit").set("Authorization", bearer("Auditor")),
      't11-lifecycle.e2e.test.ts: T11.8 list scope',
    );
    const verified = await request(app).get("/api/v1/audit").set("Authorization", bearer("Auditor"));
    const events: any[] = verified.body.events || [];
    expect(events.some((e: any) => e.action === "lifecycle.eol_detected" && e.targetId === detectorFindingId)).toBe(true);
    for (const action of ["lifecycle.exception_created", "lifecycle.exception_approved", "sla.suppressed_eol_exception"]) {
      expect(events.some((e: any) => e.action === action)).toBe(true);
    }
  });
});
