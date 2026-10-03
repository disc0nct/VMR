/**
 * A remediation verify must write a compliance snapshot for ITS OWN TENANT ONLY.
 *
 * P1 Task 14 made `persistComplianceSnapshot` scope-aware (it takes a TenantScope
 * and refuses an unresolved one) but left the default as ROLLUP_SCOPE for the
 * scheduled platform-wide run. The verify endpoint in
 * `modules/remediation/routes.ts` called it with NO scope, so every remediation
 * verify fanned out one report per tenant.
 *
 * That is invisible on single-tenant on-prem (N=1) and is 50 tenants x 5 rollup
 * queries per verify on a real install - a load problem that only appears in
 * production, which is the worst place to find it.
 *
 * Behavioural, not structural: this drives the real verify endpoint with two
 * tenants present and asserts on the rows that actually land. A source-text
 * assertion that the call passes a scope would pass while the amplification was
 * still live, which is the failure mode this campaign has hit repeatedly.
 */
import { describe, it, expect, beforeAll, afterAll } from "vitest";
import request from "supertest";
import { testToken, ensureTestUser } from "../../../tests/jwt-test-helper.js";
import { prisma, isDbAvailable } from "../../lib/prisma.js";
import { requireDb } from "../../../tests/require-db.js";
import type { Express } from "express";

let app: Express;
const uid = () => Math.random().toString(36).slice(2, 10);

const TENANT_A = "t_snap_a";
const TENANT_B = "t_snap_b";
let deviceA = "";
let findingA = "";
let cveA = "";
const cveExtra: string[] = [];
let taskA = "";

// The verify route is tenant-scoped, so the token must carry the TASK's tenant.
// `tenantId` is deliberately not part of the session-revocation tuple
// (lib/session.ts), so the signed claim is used verbatim for tenant scoping.
const auth = () => `Bearer ${testToken({ sub: "test-operator", role: "Operator", tenantId: TENANT_A })}`;

beforeAll(async () => {
  ({ app } = await import("../../main.js"));
  if (!(await isDbAvailable())) return;
  await ensureTestUser("test-operator", "Operator");
  for (const [id, name] of [[TENANT_A, "snap-a"], [TENANT_B, "snap-b"]] as const) {
    await prisma.tenant.upsert({ where: { id }, update: {}, create: { id, name: `${name}-${uid()}` } as any });
  }
  // BOTH tenants get a device, a finding and a CVE.
  //
  // This is load-bearing and it was the first version's fatal flaw: with tenant B
  // left empty, an unscoped ROLLUP produced no row for it either (it has nothing
  // to report on), so the "no foreign snapshot" assertion passed WITH the
  // amplification present. The test was green while the bug was live. A
  // cross-tenant leak can only be observed when the foreign tenant has something
  // to leak.
  for (const tenant of [TENANT_A, TENANT_B]) {
    const cve = `CVE-2099-SNAP${uid().toUpperCase()}`;
    if (tenant === TENANT_A) cveA = cve;
    const vuln = await prisma.vulnerability.create({ data: { cveId: cve, cvss: 5.0, kev: false, description: "snapshot-scope fixture" } as any });
    const dev = `dev_snap_${uid()}`;
    if (tenant === TENANT_A) deviceA = dev;
    await prisma.device.create({ data: { id: dev, tenantId: tenant, hostname: `snap-${uid()}`, os: "Linux", osVersion: "22.04", arch: "x64" } as any });
    const fnd = `f_snap_${uid()}`;
    if (tenant === TENANT_A) findingA = fnd;
    await prisma.finding.create({
      data: { id: fnd, tenantId: tenant, deviceId: dev, vulnerabilityId: vuln.id, status: "open", riskScore: 40, evidenceJson: JSON.stringify({ software: { name: "snap-pkg", version: "1.0" } }) } as any,
    });
    if (tenant === TENANT_A) cveExtra.push(cve);
  }
  taskA = "cmhsnap" + uid();
  await prisma.remediationTask.create({
    data: {
      id: taskA, tenantId: TENANT_A, deviceId: deviceA, findingId: findingA, action: "pkg_update",
      paramsJson: JSON.stringify({ pkg: "snap-pkg", targetVersion: "2.0" }),
      payloadHash: "sha256:" + "0".repeat(64), signature: "ed25519:fixture", status: "success", dryRun: false,
    } as any,
  });
});

afterAll(async () => {
  if (!(await isDbAvailable())) return;
  // Tenants are shared seed-style rows keyed by a reserved prefix; remove only
  // the rows this file created, never a tenant another suite may be using.
  await prisma.complianceReport.deleteMany({ where: { tenantId: { in: [TENANT_A, TENANT_B] } } });
  if (taskA) await prisma.remediationTask.deleteMany({ where: { id: taskA } });
  // Clean by TENANT, not by remembered id: the fixture now creates a device and
  // a finding for BOTH tenants and the ids are generated per run.
  await prisma.finding.deleteMany({ where: { tenantId: { in: [TENANT_A, TENANT_B] } } });
  await prisma.device.deleteMany({ where: { tenantId: { in: [TENANT_A, TENANT_B] } } });
  const cves = [cveA, ...cveExtra].filter(Boolean);
  if (cves.length) await prisma.vulnerability.deleteMany({ where: { cveId: { in: cves as string[] } } });
  await prisma.tenant.deleteMany({ where: { id: { in: [TENANT_A, TENANT_B] } } });
});

describe("compliance snapshot scope on verify", () => {
  it("writes a snapshot for the verifying task's tenant and for no other tenant", async () => {
    // BE-036: this was an `isDbAvailable()` early return, commented "environment-
    // gated, like its siblings". Those siblings are requireDb() now and so is
    // this one, which is the point: "environment-gated, like its siblings" is how
    // a silent skip propagates from file to file. The beforeAll/afterAll hooks in
    // this file keep isDbAvailable() deliberately - they set up and tear down, and
    // a teardown that throws is worse than a teardown that does nothing. The guard
    // is spelled out in tests/silent-skip.test.ts rather than here, because the
    // ratchet counts matched lines and does not skip comments.
    await requireDb('modules/remediation/compliance-snapshot-scope.test.ts');

    const before = await prisma.complianceReport.count({ where: { tenantId: { in: [TENANT_A, TENANT_B] } } });

    const res = await request(app).post(`/api/v1/remediations/${taskA}/verify`).set("Authorization", auth()).send({});
    expect([200, 201]).toContain(res.status);

    // The snapshot is fire-and-forget on the verify path, so poll briefly for
    // the row rather than assuming it has landed when the response returns.
    let rows: any[] = [];
    for (let i = 0; i < 40; i++) {
      rows = await prisma.complianceReport.findMany({ where: { tenantId: { in: [TENANT_A, TENANT_B] } } });
      if (rows.length > before) break;
      await new Promise((r) => setTimeout(r, 50));
    }

    const fresh = rows.filter((r) => new Date(r.generatedAt).getTime() >= Date.now() - 60_000);
    expect(fresh.length, "the verify should have produced at least one snapshot").toBeGreaterThan(0);

    // THE ASSERTION. With no scope the call fanned out to every tenant, so
    // tenant B - which has nothing to do with this verify - also got a row.
    const foreign = fresh.filter((r) => r.tenantId === TENANT_B);
    expect(foreign.map((r) => r.tenantId), "verify must not write a snapshot for an unrelated tenant").toEqual([]);

    const own = fresh.filter((r) => r.tenantId === TENANT_A);
    expect(own.length, "the verifying task's own tenant should get its snapshot").toBeGreaterThan(0);
  }, 60_000);
});
