/**
 * Task 1 (H4) — evidence-write ownership: POST /reports/evidence must verify
 * the finding belongs to a device in the caller's tenant before writing, and
 * bundle.zip ?deviceId must be tenant-scoped (no deviceId + non-SuperAdmin
 * must not dump every tenant's evidence).
 *
 * Fixtures use tev-* ids in the isolated test.db copy (never dev.db).
 * Evidence files written under backend/data/evidence/<dev> are removed in
 * afterAll.
 */
import { describe, it, expect, beforeAll, afterAll } from "vitest";
import request from "supertest";
import jwt from "jsonwebtoken";
import fs from "node:fs";
import path from "node:path";
import { app } from "../src/main.js";
import { prisma, isDbAvailable } from "../src/lib/prisma.js";

const JWT_SECRET = process.env.JWT_SECRET || "dev_only_change_me_32_chars_min";
function bearer(role: string, tenantId: string, sub: string) {
  return `Bearer ${jwt.sign({ sub, email: `${sub}@test.local`, role, tenantId , ver: 1 }, JWT_SECRET, { expiresIn: "1h" })}`;
}

const T_B = "t_tev_b";
const DEV_B = "dev_tev_b";
const DEV_A = "dev_tev_a";
const VULN = "v_tev_001";
const CVE = "CVE-2099-09012";
const F_B = "f_tev_b";
const F_A = "f_tev_a";

let defaultTenantId = "t_default";
let opA = "";
let superAdmin = "";

function evidenceRoot(): string {
  return path.resolve(__dirname, "../data/evidence");
}
function scrubEvidence() {
  for (const d of [DEV_A, DEV_B]) {
    try { fs.rmSync(path.join(evidenceRoot(), d), { recursive: true, force: true }); } catch {}
  }
}

beforeAll(async () => {
  expect(await isDbAvailable(), 'test.db required — refusing vacuous green').toBe(true);
  await prisma.finding.deleteMany({ where: { id: { in: [F_A, F_B] } } }).catch(() => {});
  await prisma.device.deleteMany({ where: { id: { in: [DEV_A, DEV_B] } } }).catch(() => {});
  await prisma.vulnerability.deleteMany({ where: { id: VULN } }).catch(() => {});
  await prisma.tenant.deleteMany({ where: { id: T_B } }).catch(() => {});
  const dflt = await prisma.tenant.findFirst({ where: { name: "default" } });
  defaultTenantId = dflt?.id || "t_default";
  await prisma.tenant.create({ data: { id: T_B, name: "tenant-tev-b" } as any });
  await prisma.device.create({ data: { id: DEV_B, tenantId: T_B, hostname: "tev-b", os: "Linux", osVersion: "22.04", arch: "x64" } as any });
  await prisma.device.create({ data: { id: DEV_A, tenantId: defaultTenantId, hostname: "tev-a", os: "Linux", osVersion: "22.04", arch: "x64" } as any });
  const vuln = await prisma.vulnerability.create({ data: { id: VULN, cveId: CVE, cvss: 5.0, kev: false, description: "tev fixture" } as any });
  await prisma.finding.create({ data: { id: F_B, tenantId: T_B, deviceId: DEV_B, vulnerabilityId: vuln.id, status: "open", riskScore: 40, evidenceJson: JSON.stringify({ software: { name: "tev-pkg", version: "1.0" } }) } as any });
  await prisma.finding.create({ data: { id: F_A, tenantId: defaultTenantId, deviceId: DEV_A, vulnerabilityId: vuln.id, status: "open", riskScore: 40, evidenceJson: JSON.stringify({ software: { name: "tev-pkg", version: "1.0" } }) } as any });
  opA = bearer("Operator", defaultTenantId, "tev-opa");
  superAdmin = bearer("SuperAdmin", defaultTenantId, "tev-super");
  scrubEvidence();
}, 60000);

afterAll(async () => {
  scrubEvidence();
  expect(await isDbAvailable(), 'test.db required — refusing vacuous green').toBe(true);
  await prisma.finding.deleteMany({ where: { id: { in: [F_A, F_B] } } }).catch(() => {});
  await prisma.device.deleteMany({ where: { id: { in: [DEV_A, DEV_B] } } }).catch(() => {});
  await prisma.vulnerability.deleteMany({ where: { id: VULN } }).catch(() => {});
  await prisma.tenant.deleteMany({ where: { id: T_B } }).catch(() => {});
});

describe("evidence ownership (H4)", () => {
  it("tenant-A operator cannot write evidence for a tenant-B finding", async () => {
    expect(await isDbAvailable(), 'test.db required — refusing vacuous green').toBe(true);
    const r = await request(app).post("/api/v1/reports/evidence").set("Authorization", opA).send({
      deviceId: DEV_B, findingId: F_B, preJson: { a: 1 }, postJson: { a: 2 },
    });
    expect(r.status).toBe(404);
  }, 30000);

  it("tenant-A operator cannot write evidence mixing their device with a foreign finding", async () => {
    expect(await isDbAvailable(), 'test.db required — refusing vacuous green').toBe(true);
    const r = await request(app).post("/api/v1/reports/evidence").set("Authorization", opA).send({
      deviceId: DEV_A, findingId: F_B, preJson: { a: 1 }, postJson: { a: 2 },
    });
    expect(r.status).toBe(404);
  }, 30000);

  it("tenant-A operator cannot bundle another tenant's device evidence", async () => {
    expect(await isDbAvailable(), 'test.db required — refusing vacuous green').toBe(true);
    const r = await request(app).get(`/api/v1/reports/evidence/bundle.zip?deviceId=${DEV_B}`).set("Authorization", opA);
    expect(r.status).toBe(404);
  }, 30000);

  it("non-SuperAdmin cannot dump the unscoped (all-tenant) evidence bundle", async () => {
    expect(await isDbAvailable(), 'test.db required — refusing vacuous green').toBe(true);
    const r = await request(app).get("/api/v1/reports/evidence/bundle.zip").set("Authorization", opA);
    expect([400, 404]).toContain(r.status);
  }, 30000);

  it("same-tenant evidence write still works (no over-blocking)", async () => {
    expect(await isDbAvailable(), 'test.db required — refusing vacuous green').toBe(true);
    const r = await request(app).post("/api/v1/reports/evidence").set("Authorization", opA).send({
      deviceId: DEV_A, findingId: F_A, preJson: { a: 1 }, postJson: { a: 2 },
    });
    expect(r.status).toBe(201);
  }, 30000);

  it("same-tenant bundle download still works (no over-blocking)", async () => {
    expect(await isDbAvailable(), 'test.db required — refusing vacuous green').toBe(true);
    const r = await request(app).get(`/api/v1/reports/evidence/bundle.zip?deviceId=${DEV_A}`).set("Authorization", opA);
    expect(r.status).toBe(200);
  }, 30000);

  it("SuperAdmin keeps the whole-bundle export", async () => {
    expect(await isDbAvailable(), 'test.db required — refusing vacuous green').toBe(true);
    const r = await request(app).get("/api/v1/reports/evidence/bundle.zip").set("Authorization", superAdmin);
    expect(r.status).toBe(200);
  }, 30000);
});
