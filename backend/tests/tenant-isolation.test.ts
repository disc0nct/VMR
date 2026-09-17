/**
 * Task 1 (H1/S1) + Task 5 backend tenant hardening — TDD RED first.
 *
 * Cross-tenant IDOR: every per-task remediation route (GET /:id, approve,
 * reject, delete/bulk, schedule, result, rollback), the single-finding read,
 * enroll-token minting, and the intel risk-recompute path must scope to the
 * caller's tenant (SuperAdmin bypasses). Tenant-B fixtures below must be
 * invisible (404) to a tenant-A operator.
 *
 * Fixtures use tiso-* ids in the isolated test.db copy (never dev.db).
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
  return `Bearer ${jwt.sign({ sub, email: `${sub}@test.local`, role, tenantId }, JWT_SECRET, { expiresIn: "1h" })}`;
}

const T_B = "t_tiso_b";
const DEV_B = "dev_tiso_b";
const DEV_A = "dev_tiso_a";
const VULN = "v_tiso_001";
const CVE = "CVE-2099-09011";
const F_B = "f_tiso_b";
const F_A = "f_tiso_a";
const T = {
  get: "t_tiso_b_get",
  approve: "t_tiso_b_approve",
  approveOwn: "t_tiso_b_approve_own",
  reject: "t_tiso_b_reject",
  sched: "t_tiso_b_sched",
  result: "t_tiso_b_result",
  rollback: "t_tiso_b_rollback",
  del: "t_tiso_b_del",
  own: "t_tiso_a_get",
};

let defaultTenantId = "t_default";
let opA = "";
let opB = "";
let superAdmin = "";

async function mkTask(id: string, tenantId: string, deviceId: string, findingId: string, extra: any = {}) {
  return prisma.remediationTask.create({
    data: {
      id, tenantId, deviceId, findingId,
      action: "pkg_update",
      paramsJson: JSON.stringify({ pkg: "tiso-pkg", targetVersion: "2.0" }),
      payloadHash: "tiso-hash",
      status: "pending_approval",
      ...extra,
    } as any,
  });
}

beforeAll(async () => {
  if (!(await isDbAvailable())) return;
  // Idempotent fixture setup (RED run mutates rows; re-runs must rebuild).
  await prisma.remediationTask.deleteMany({ where: { id: { in: Object.values(T) } } }).catch(() => {});
  await prisma.finding.deleteMany({ where: { id: { in: [F_A, F_B] } } }).catch(() => {});
  await prisma.device.deleteMany({ where: { id: { in: [DEV_A, DEV_B] } } }).catch(() => {});
  await prisma.vulnerability.deleteMany({ where: { id: VULN } }).catch(() => {});
  await prisma.tenant.deleteMany({ where: { id: T_B } }).catch(() => {});

  const dflt = await prisma.tenant.findFirst({ where: { name: "default" } });
  defaultTenantId = dflt?.id || "t_default";
  await prisma.tenant.create({ data: { id: T_B, name: "tenant-tiso-b" } as any });
  await prisma.device.create({ data: { id: DEV_B, tenantId: T_B, hostname: "tiso-b", os: "Linux", osVersion: "22.04", arch: "x64" } as any });
  await prisma.device.create({ data: { id: DEV_A, tenantId: defaultTenantId, hostname: "tiso-a", os: "Linux", osVersion: "22.04", arch: "x64" } as any });
  const vuln = await prisma.vulnerability.create({ data: { id: VULN, cveId: CVE, cvss: 9.0, kev: false, description: "tiso fixture" } as any });
  await prisma.finding.create({ data: { id: F_B, tenantId: T_B, deviceId: DEV_B, vulnerabilityId: vuln.id, status: "open", riskScore: 50, evidenceJson: JSON.stringify({ software: { name: "tiso-pkg", version: "1.0" } }) } as any });
  await prisma.finding.create({ data: { id: F_A, tenantId: defaultTenantId, deviceId: DEV_A, vulnerabilityId: vuln.id, status: "open", riskScore: 50, evidenceJson: JSON.stringify({ software: { name: "tiso-pkg", version: "1.0" } }) } as any });
  await mkTask(T.get, T_B, DEV_B, F_B);
  await mkTask(T.approve, T_B, DEV_B, F_B);
  await mkTask(T.approveOwn, T_B, DEV_B, F_B);
  await mkTask(T.reject, T_B, DEV_B, F_B);
  await mkTask(T.sched, T_B, DEV_B, F_B);
  await mkTask(T.result, T_B, DEV_B, F_B);
  await mkTask(T.rollback, T_B, DEV_B, F_B, { status: "success", rollbackJson: JSON.stringify({ preState: { pkg: "tiso-pkg" } }) });
  await mkTask(T.del, T_B, DEV_B, F_B);
  await mkTask(T.own, defaultTenantId, DEV_A, F_A);

  opA = bearer("Operator", defaultTenantId, "tiso-opa");
  opB = bearer("Operator", T_B, "tiso-opb");
  superAdmin = bearer("SuperAdmin", defaultTenantId, "tiso-super");
}, 60000);

afterAll(async () => {
  if (!(await isDbAvailable())) return;
  await prisma.remediationTask.deleteMany({ where: { id: { in: Object.values(T) } } }).catch(() => {});
  await prisma.finding.deleteMany({ where: { id: { in: [F_A, F_B] } } }).catch(() => {});
  await prisma.device.deleteMany({ where: { id: { in: [DEV_A, DEV_B] } } }).catch(() => {});
  await prisma.vulnerability.deleteMany({ where: { id: VULN } }).catch(() => {});
  await prisma.tenant.deleteMany({ where: { id: T_B } }).catch(() => {});
});

describe("tenant isolation (H1/S1)", () => {
  it("tenant-A operator cannot read a tenant-B remediation task", async () => {
    if (!(await isDbAvailable())) return;
    const r = await request(app).get(`/api/v1/remediations/${T.get}`).set("Authorization", opA);
    expect(r.status).toBe(404);
  }, 30000);

  it("tenant-A operator cannot approve a tenant-B task", async () => {
    if (!(await isDbAvailable())) return;
    const r = await request(app).post(`/api/v1/remediations/${T.approve}/approve`).set("Authorization", opA).send({ reason: "tiso approval probe" });
    expect(r.status).toBe(404);
  }, 30000);

  it("tenant-A operator cannot reject a tenant-B task", async () => {
    if (!(await isDbAvailable())) return;
    const r = await request(app).post(`/api/v1/remediations/${T.reject}/reject`).set("Authorization", opA).send({ reason: "not needed at this time" });
    expect(r.status).toBe(404);
  }, 30000);

  it("tenant-A operator cannot schedule a tenant-B task", async () => {
    if (!(await isDbAvailable())) return;
    const r = await request(app).post(`/api/v1/remediations/${T.sched}/schedule`).set("Authorization", opA).send({});
    expect(r.status).toBe(404);
  }, 30000);

  it("tenant-A operator JWT cannot post a result for a tenant-B task", async () => {
    if (!(await isDbAvailable())) return;
    const r = await request(app).post(`/api/v1/remediations/${T.result}/result`).set("Authorization", opA).send({ exitCode: 0, stdout: "tiso ok" });
    expect(r.status).toBe(404);
  }, 30000);

  it("tenant-A operator cannot roll back a tenant-B task", async () => {
    if (!(await isDbAvailable())) return;
    const r = await request(app).post(`/api/v1/remediations/${T.rollback}/rollback`).set("Authorization", opA).send({ reason: "tiso rollback probe" });
    expect(r.status).toBe(404);
  }, 30000);

  it("tenant-A operator cannot delete a tenant-B task via bulk", async () => {
    if (!(await isDbAvailable())) return;
    const r = await request(app).post("/api/v1/remediations/bulk").set("Authorization", opA).send({ action: "delete", ids: [T.del] });
    expect(r.body.results?.[0]?.ok).toBe(false);
    expect(r.body.results?.[0]?.code).toBe("NOT_FOUND");
  }, 30000);

  it("tenant-A operator cannot read a tenant-B finding", async () => {
    if (!(await isDbAvailable())) return;
    const r = await request(app).get(`/api/v1/findings/${F_B}`).set("Authorization", opA);
    expect(r.status).toBe(404);
  }, 30000);

  it("enroll-token minting pins non-SuperAdmin callers to their own tenant (H2)", async () => {
    if (!(await isDbAvailable())) return;
    const r = await request(app).post("/api/v1/auth/enroll-token").set("Authorization", opA).send({ tenantId: T_B });
    expect(r.status).toBe(200);
    const decoded: any = jwt.decode(r.body.enrollToken);
    expect(String(decoded?.tenantId)).toBe(String(defaultTenantId));
  }, 30000);

  it("SuperAdmin keeps the cross-tenant enroll-token override (H2)", async () => {
    if (!(await isDbAvailable())) return;
    const r = await request(app).post("/api/v1/auth/enroll-token").set("Authorization", superAdmin).send({ tenantId: T_B });
    expect(r.status).toBe(200);
    const decoded: any = jwt.decode(r.body.enrollToken);
    expect(String(decoded?.tenantId)).toBe(String(T_B));
  }, 30000);

  it("SuperAdmin can still read cross-tenant tasks (no over-blocking)", async () => {
    if (!(await isDbAvailable())) return;
    const r = await request(app).get(`/api/v1/remediations/${T.get}`).set("Authorization", superAdmin);
    expect(r.status).toBe(200);
  }, 30000);

  it("same-tenant operator can read their own task (no over-blocking)", async () => {
    if (!(await isDbAvailable())) return;
    const r = await request(app).get(`/api/v1/remediations/${T.own}`).set("Authorization", opA);
    expect(r.status).toBe(200);
  }, 30000);

  it("tenant-B operator can approve their own task (no over-blocking)", async () => {
    if (!(await isDbAvailable())) return;
    const r = await request(app).post(`/api/v1/remediations/${T.approveOwn}/approve`).set("Authorization", opB).send({ reason: "tiso own-tenant approval" });
    expect(r.status).toBe(200);
  }, 30000);

  it("intel risk recompute scopes to the caller tenant for non-SuperAdmin (S2)", async () => {
    if (!(await isDbAvailable())) return;
    const mod: any = await import("../src/modules/intel/ingestor.js");
    expect(typeof mod.recomputeFindingRisks).toBe("function");
    // Seed one stale finding per tenant; scope the recompute to tenant B.
    const staleA = "f_tiso_s2_a";
    const staleB = "f_tiso_s2_b";
    try {
      await prisma.finding.deleteMany({ where: { id: { in: [staleA, staleB] } } }).catch(() => {});
      const vuln = await prisma.vulnerability.findUnique({ where: { cveId: CVE } });
      const mk = (id: string, tenantId: string, deviceId: string) =>
        prisma.finding.create({ data: { id, tenantId, deviceId, vulnerabilityId: vuln!.id, status: "open", riskScore: 1, slaDue: new Date("2020-01-01"), evidenceJson: JSON.stringify({ software: { name: "tiso-pkg", version: "1.0" } }) } as any });
      // Unique (deviceId, vulnerabilityId): S2 findings need their own devices.
      await prisma.device.deleteMany({ where: { id: { in: ["dev_tiso_s2_a", "dev_tiso_s2_b"] } } }).catch(() => {});
      await prisma.device.create({ data: { id: "dev_tiso_s2_a", tenantId: defaultTenantId, hostname: "tiso-s2-a", os: "Linux", osVersion: "22.04", arch: "x64" } as any });
      await prisma.device.create({ data: { id: "dev_tiso_s2_b", tenantId: T_B, hostname: "tiso-s2-b", os: "Linux", osVersion: "22.04", arch: "x64" } as any });
      await mk(staleA, defaultTenantId, "dev_tiso_s2_a");
      await mk(staleB, T_B, "dev_tiso_s2_b");
      const out = await mod.recomputeFindingRisks(T_B);
      expect(out.scoped).toBe(T_B);
      const afterA: any = await prisma.finding.findUnique({ where: { id: staleA } });
      const afterB: any = await prisma.finding.findUnique({ where: { id: staleB } });
      expect(afterA.riskScore).toBe(1); // untouched: outside the caller tenant
      expect(afterB.riskScore).not.toBe(1); // recomputed through the canonical derivation
    } finally {
      await prisma.finding.deleteMany({ where: { id: { in: [staleA, staleB] } } }).catch(() => {});
      await prisma.device.deleteMany({ where: { id: { in: ["dev_tiso_s2_a", "dev_tiso_s2_b"] } } }).catch(() => {});
    }
  }, 60000);

  it("every loadTask site in remediation routes enforces the tenant guard", async () => {
    const src = fs.readFileSync(path.resolve(__dirname, "../src/modules/remediation/routes.ts"), "utf8");
    // Route-level assertTaskInTenant (GET /:id, schedule, result, rollback,
    // retry, verify) + core-level assertTaskTenantForUser (approve, reject,
    // delete — shared by single + bulk paths).
    const guardUses = (src.match(/assertTaskInTenant/g) || []).length
      + (src.match(/assertTaskTenantForUser/g) || []).length;
    expect(guardUses).toBeGreaterThanOrEqual(11);
  });
});
