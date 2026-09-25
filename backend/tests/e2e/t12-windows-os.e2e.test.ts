/**
 * T12 E2E — Windows OS correlation flow (Task 5, final scenario of the battery)
 * End-to-end proof of the Tasks 1–4 chain:
 *   enroll Windows 10.0.10240 device → inventory POST persists osBuild
 *   (ingest hook runs evaluateWindowsOs with an empty catalog: nothing created) →
 *   seed CVE-2099-WIN02 KEV vuln + windows_10_1507 sentinel patch →
 *   POST /lifecycle/evaluate/:deviceId → { evaluated: true, created: 1, resolved: 0 } →
 *   finding open at risk ≥70 with evidenceJson.os.cpe === "windows_10_1507" →
 *   inventory re-ingest is idempotent (hook creates no duplicate) →
 *   accepted-risk quorum (Operator creates, TenantAdmin approves) →
 *   afterAll cascade-deletes the fixtures in FK order
 *   (exceptions → findings → tasks → scans → software → device →
 *   sentinel patches → vuln).
 *
 * Ordering note: the inventory POST precedes the catalog seed on purpose. The
 * ingest hook calls evaluateWindowsOs on every inventory ingest, so seeding
 * first would let the hook (not the manual evaluate call) create the finding
 * and T12.1 would observe created: 0. Seeding after the first ingest keeps the
 * manual-trigger assertion deterministic; T12.3 then proves the hook path by
 * re-ingesting over a seeded catalog and observing no duplicate.
 *
 * Reserved fixtures (vuln/routes.test.ts conventions): hostname
 * win-e2e-t12-*, CVE-2099-WIN02 (distinct from Task 3's WIN01), sentinel
 * fixedVersion 10.0.10240.99999 (impossible build, never collides with NVD
 * rows), pkg windows_10_1507 — the catalog stays scanner-only between runs.
 *
 * Requires the sqlite DB (DATABASE_URL=file:./dev.db): the OS evaluation and
 * the exception quorum have no in-memory fallback.
 * Run: npx vitest run tests/e2e/t12-windows-os.e2e.test.ts  (from backend/)
 */
import { describe, it, expect, beforeAll, afterAll } from "vitest";
import request from "supertest";
import jwt from "jsonwebtoken";
import { app } from "../../src/main.js";
import { prisma, isDbAvailable } from "../../src/lib/prisma.js";

const JWT_SECRET = process.env.JWT_SECRET || "dev_only_change_me_32_chars_min";
function bearer(role: string) {
  const sub = `test-${role.toLowerCase()}`;
  const token = jwt.sign({ sub, email: `${sub}@test.local`, role, tenantId: "t_default" , ver: 1 }, JWT_SECRET, {
    expiresIn: "1h",
  });
  return `Bearer ${token}`;
}

const HOST = `win-e2e-t12-${Date.now().toString(36)}`;
const CVE = "CVE-2099-WIN02";
const SENTINEL = "10.0.10240.99999"; // sentinel: impossible build, never collides with NVD rows
const CPE = "windows_10_1507";
const OS = "Windows";
const OS_VERSION = "Microsoft Windows [Version 10.0.10240]";
const OS_BUILD = "10240";
const DAY = 86400000;
const REASON = "Compensating controls: network isolation enforced at the firewall";

let deviceId = "";
let findingId = "";
let exceptionId = "";

function parseEv(v: any): any {
  return typeof v === "string" ? JSON.parse(v) : v;
}

// FK order: exceptions → findings → tasks → scans → software → device →
// patches → vuln. Patch rows carry the vulnerability FK, so the sentinel
// patches go before their vuln rows; stray findings are swept before both.
async function sweep() {
  try {
    if (deviceId) {
      await prisma.eolException.deleteMany({ where: { deviceId } });
      await prisma.finding.deleteMany({ where: { deviceId } });
      await prisma.remediationTask.deleteMany({ where: { deviceId } });
      await prisma.scan.deleteMany({ where: { deviceId } });
      await prisma.software.deleteMany({ where: { deviceId } });
      await prisma.device.deleteMany({ where: { id: deviceId } });
    }
    const vids = (
      await prisma.vulnerability.findMany({ where: { cveId: CVE }, select: { id: true } })
    ).map((v: any) => v.id);
    if (vids.length) {
      await prisma.finding.deleteMany({ where: { vulnerabilityId: { in: vids } } });
    }
    await prisma.patch.deleteMany({ where: { fixedVersion: SENTINEL } });
    if (vids.length) {
      await prisma.vulnerability.deleteMany({ where: { id: { in: vids } } });
    }
  } catch {}
}

async function inventory() {
  return request(app)
    .post(`/api/v1/devices/${deviceId}/inventory`)
    .set("Authorization", bearer("SuperAdmin"))
    .send({ os: OS, osVersion: OS_VERSION, osBuild: OS_BUILD, arch: "x64", criticality: 4 });
}

describe("T12 E2E — Windows OS correlation flow", () => {
  beforeAll(async () => {
    const dbOk = await isDbAvailable();
    expect(dbOk, "t12 requires the sqlite DB (DATABASE_URL=file:./dev.db): OS evaluation has no in-memory fallback").toBe(true);

    // Drop leftovers from an interrupted run before seeding.
    await sweep();

    // Enroll the Windows 10.0.10240 device (POST /devices has no osBuild
    // field — the build arrives via the inventory POST below).
    const devRes = await request(app)
      .post("/api/v1/devices")
      .set("Authorization", bearer("SuperAdmin"))
      .send({ hostname: HOST, os: OS, osVersion: OS_VERSION, arch: "x64", criticality: 4, group: "servers" });
    expect([200, 201].includes(devRes.status)).toBe(true);
    deviceId = devRes.body.device.id;

    // First check-in persists osBuild. The ingest hook runs evaluateWindowsOs
    // here with an empty catalog, so nothing is created yet (see header note).
    const ing = await inventory();
    expect(ing.status).toBe(200);
    expect(ing.body.accepted).toBe(true);

    // Reserved scanner-only catalog rows: KEV vuln + real-CPE sentinel patch.
    await prisma.vulnerability.upsert({
      where: { cveId: CVE },
      update: { cvss: 9.0, kev: true },
      create: { cveId: CVE, cvss: 9.0, kev: true, description: "E2E fixture vuln for t12 windows-os flow", aliases: "" } as any,
    });
    const vuln: any = await prisma.vulnerability.findUnique({ where: { cveId: CVE } });
    await prisma.patch.deleteMany({ where: { fixedVersion: SENTINEL } });
    await prisma.patch.create({
      data: { vulnerabilityId: vuln.id, os: "windows", pkg: CPE, fixedVersion: SENTINEL, source: "nvd-test" } as any,
    });
  }, 120000);

  afterAll(async () => {
    const dbOk = await isDbAvailable();
    if (dbOk) await sweep();
    try {
      await prisma.$disconnect();
    } catch {}
  });

  it("T12.1 POST /lifecycle/evaluate/:deviceId creates exactly one finding", async () => {
    const res = await request(app).post(`/api/v1/lifecycle/evaluate/${deviceId}`).set("Authorization", bearer("SuperAdmin"));
    expect(res.status).toBe(200);
    expect(res.body).toEqual({ evaluated: true, created: 1, resolved: 0 });
  });

  it("T12.2 CVE-2099-WIN02 finding open at risk ≥70 with os evidence cpe windows_10_1507", async () => {
    const list = await request(app).get(`/api/v1/findings?deviceId=${deviceId}`).set("Authorization", bearer("Analyst"));
    expect(list.status).toBe(200);
    const findings: any[] = list.body.findings || [];
    const f = findings.find((x: any) => x.vulnerability?.cveId === CVE);
    expect(f, "CVE-2099-WIN02 finding must exist after evaluate").toBeTruthy();
    findingId = f.id;
    expect(f.status).toBe("open");
    expect(f.riskScore).toBeGreaterThanOrEqual(70);
    const ev = parseEv(f.evidenceJson);
    expect(ev.os.cpe).toBe(CPE);
    expect(ev.os.fixedBuild).toBe(SENTINEL);
  });

  it("T12.3 inventory re-ingest is idempotent (ingest hook creates no duplicate)", async () => {
    const ing = await inventory();
    expect(ing.status).toBe(200);
    expect(ing.body.accepted).toBe(true);
    const re = await request(app).post(`/api/v1/lifecycle/evaluate/${deviceId}`).set("Authorization", bearer("SuperAdmin"));
    expect(re.status).toBe(200);
    expect(re.body).toEqual({ evaluated: true, created: 0, resolved: 0 });
    const list = await request(app).get(`/api/v1/findings?deviceId=${deviceId}`).set("Authorization", bearer("Analyst"));
    expect(list.body.findings.filter((x: any) => x.vulnerability?.cveId === CVE).length).toBe(1);
  });

  it("T12.4 accepted-risk quorum: Operator creates (pending), TenantAdmin approves (active)", async () => {
    const expiresAt = new Date(Date.now() + 90 * DAY).toISOString();
    const created = await request(app)
      .post("/api/v1/lifecycle/exceptions")
      .set("Authorization", bearer("Operator"))
      .send({ deviceId, state: "accepted-risk", reason: REASON, owner: "infra-team", expiresAt });
    expect(created.status).toBe(201);
    expect(created.body.exception.active).toBe(false); // pending until second approval
    exceptionId = created.body.exception.id;

    const quorum = await request(app)
      .post(`/api/v1/lifecycle/exceptions/${exceptionId}/approve`)
      .set("Authorization", bearer("TenantAdmin"));
    expect(quorum.status).toBe(200);
    expect(quorum.body.exception.active).toBe(true);
    expect(quorum.body.exception.approvals.length).toBe(2);
  });
});
