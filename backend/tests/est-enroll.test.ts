/**
 * Task 2 (mTLS rollout) — EST simpleenroll endpoint.
 * TDD RED first: POST /api/v1/agent/est/simpleenroll does not exist yet.
 *
 * Contract under test (plan Task 2 + implementer brief):
 *  - valid enroll-token + bound device + strict CSR -> 200 + 1y device cert PEM
 *  - missing token -> 401; expired/invalid token -> 401 (same token contract
 *    as /enroll: HS256 with the enroll secret, scope=enroll)
 *  - weak key (RSA<2048) rejected; wrong-subject CSR rejected (CN must equal
 *    the enrolling device id); wildcards / empty subjects rejected
 *  - no mTLS material configured (MTLS_CA_PATH unset) -> 503, never crash
 *  - no new DB columns: the issued cert binds by REPLACING the device's
 *    already-enrolled certFingerprint (+ agent certExpiry); the request must
 *    carry the currently-pinned fingerprint header (existing pinning)
 *  - issuance emits an audit event (device.cert_issued)
 *
 * AG-029 RELOCATED ONE ASSERTION IN THIS FILE, and the reason is recorded
 * because the reason IS the fix. This case used to assert that
 * `Device.certFingerprint` equals the NEW fingerprint immediately after a 200 —
 * which is the defect: a rotation is a two-party transition, and the server was
 * rebinding the device before the agent had persisted anything. It now asserts
 * both halves. A device that already holds a pin gets a PENDING transition (the
 * old pin and the old `certExpiry` survive the reply, and the event says so);
 * a device with a NULL pin — which has no old pin to strand, so deferring
 * would leave it with no identity at all — is still promoted immediately, and
 * that distinction is asserted here rather than assumed.
 *
 * Isolation: uses the vitest isolated test.db copy (globalSetup), never
 * dev.db. One enroll per run (enrollIpGuard is 10/5min per IP).
 */
import { describe, it, expect, beforeAll, beforeEach, afterAll } from "vitest";
import request from "supertest";
import jwt from "jsonwebtoken";
import forge from "node-forge";
import crypto from "node:crypto";
import { app } from "../src/main.js";
import { prisma } from "../src/lib/prisma.js";
import { __resetEnrollLimiterForTests } from "../src/modules/auth/routes.js";
import { requireDb } from "./require-db.js";

const ENROLL_SECRET = process.env.ENROLL_TOKEN_SECRET || "dev_enroll_secret_change_me";
const SAVED_MTLS_CA = process.env.MTLS_CA_PATH;
const EST = "/api/v1/agent/est/simpleenroll";

function enrollJwt(expiresIn: string = "15m") {
  return jwt.sign({ scope: "enroll", tenantId: "t_default" }, ENROLL_SECRET, { expiresIn } as any);
}
function expiredEnrollJwt() {
  return jwt.sign(
    { scope: "enroll", tenantId: "t_default", exp: Math.floor(Date.now() / 1000) - 10 },
    ENROLL_SECRET,
  );
}

function makeCsr(cn: string | null, bits = 2048): string {
  const keys = forge.pki.rsa.generateKeyPair(bits);
  const csr = forge.pki.createCertificationRequest();
  csr.publicKey = keys.publicKey;
  csr.setSubject(cn === null ? [] : [{ name: "commonName", value: cn }]);
  csr.sign(keys.privateKey, forge.md.sha256.create());
  return forge.pki.certificationRequestToPem(csr);
}

async function cleanupDevice(deviceId: string) {
  try { await prisma.software.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.agent.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.finding.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.remediationTask.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.scan.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.device.delete({ where: { id: deviceId } }); } catch {}
}

let deviceId = "";
let boundFingerprint = "";

beforeAll(async () => {
  process.env.MTLS_CA_PATH = "test-lab-bundle";
  await requireDb("est-enroll beforeAll");
  const host = "est-test-" + Math.random().toString(36).slice(2, 8);
  const r = await request(app).post("/api/v1/auth/enroll").send({
    enrollToken: enrollJwt(), csr: makeCsr(host),
    hostname: host, os: "Linux", osVersion: "22.04", arch: "x64",
  });
  expect(r.status).toBe(200);
  deviceId = r.body.deviceId as string;
  boundFingerprint = r.body.certFingerprint as string;
  expect(deviceId).toBeTruthy();
  expect(boundFingerprint).toBeTruthy();
}, 60000);

afterAll(async () => {
  if (SAVED_MTLS_CA === undefined) delete process.env.MTLS_CA_PATH;
  else process.env.MTLS_CA_PATH = SAVED_MTLS_CA;
  if (deviceId) await cleanupDevice(deviceId);
});

// The enroll/EST IP bucket is shared per process: reset before each case so
// assertions never depend on execution order (10/5min anti-abuse budget).
beforeEach(() => { __resetEnrollLimiterForTests(); });

function estBody(csrPem: string, opts: { token?: string; device?: string } = {}) {
  return {
    ...(opts.token !== undefined ? { enrollToken: opts.token } : {}),
    deviceId: opts.device !== undefined ? opts.device : deviceId,
    csr: csrPem,
  };
}
function postEst(csrPem: string, opts: { token?: string; device?: string; fp?: string | null } = {}) {
  let r = request(app).post(EST).send(estBody(csrPem, opts));
  if (opts.fp !== null) r = r.set("X-VMR-Cert-Fingerprint", opts.fp ?? boundFingerprint);
  return r;
}

describe("EST simpleenroll (RFC 7030, migration-mode)", () => {
  it("valid token + bound device + strict CSR -> 200 with a 1y device cert PEM", async () => {
    const csr = makeCsr(deviceId);
    const r = await postEst(csr, { token: enrollJwt() });
    expect(r.status).toBe(200);
    expect(typeof r.body.deviceCert).toBe("string");
    expect(r.body.deviceCert).toContain("BEGIN CERTIFICATE");
    expect(typeof r.body.certFingerprint).toBe("string");
    // Issued cert parses: CN == device id, ~1y validity, fingerprint matches.
    const cert = new crypto.X509Certificate(r.body.deviceCert as string);
    expect(cert.subject).toContain(deviceId);
    const days = (new Date(cert.validTo).getTime() - Date.now()) / 86400000;
    expect(days).toBeGreaterThan(360);
    expect(days).toBeLessThan(370);
    const fpHex = String(cert.fingerprint256).replace(/:/g, "").toLowerCase();
    expect(fpHex).toBe(String(r.body.certFingerprint).toLowerCase());
    // AG-029, phase 1: this device already holds a pin, so the binding is a
    // PENDING transition. The enrolled pin and its expiry both survive the
    // reply — a 200 that had already rebound the device is the defect.
    expect(r.body.pinTransition).toBe("pending");
    const dev: any = await prisma.device.findUnique({ where: { id: deviceId } });
    expect(String(dev.certFingerprint).toLowerCase()).toBe(boundFingerprint.toLowerCase());
    const agentBefore: any = await prisma.agent.findUnique({ where: { deviceId } });
    expect(agentBefore?.certExpiry).not.toBeNull();
    const expiryBefore = agentBefore?.certExpiry;

    // AG-029, phase 2: the agent persists the pair and presents the new pin, so
    // pin AND expiry move together. Acknowledged through the DEVICE GATE
    // (main.ts `deviceIdentityCheck`) rather than the result-key route, because
    // this is the request every agent makes on its own next beat — the roll
    // forward a device with no result key depends on.
    const promoted = await request(app)
      .post(`/api/v1/agents/${deviceId}/heartbeat`)
      .set("X-VMR-Cert-Fingerprint", String(r.body.certFingerprint))
      .send({ status: "online" });
    expect(promoted.status, `roll-forward failed: ${JSON.stringify(promoted.body).slice(0, 300)}`).toBe(200);
    const devAfter: any = await prisma.device.findUnique({ where: { id: deviceId } });
    expect(String(devAfter.certFingerprint).toLowerCase()).toBe(String(r.body.certFingerprint).toLowerCase());
    const agent: any = await prisma.agent.findUnique({ where: { deviceId } });
    expect(new Date(agent.certExpiry).getTime()).toBe(new Date(r.body.expiresAt).getTime());
    // The expiry really moved: it is not the value the device had before.
    expect(new Date(agent.certExpiry).getTime()).not.toBe(new Date(expiryBefore).getTime());
    boundFingerprint = r.body.certFingerprint as string; // rotation: old pin is dead
    // Issuance audit event exists, and says which phase it describes.
    const audit: any = await prisma.auditEvent.findFirst({
      where: { action: "device.cert_issued", targetId: deviceId },
      orderBy: { createdAt: "desc" },
    });
    expect(audit).not.toBeNull();
    const rawAfter: any = (audit as any).afterJson;
    const after = typeof rawAfter === "string" ? JSON.parse(rawAfter) : rawAfter;
    expect(after?.pinTransition).toBe("pending");
  }, 60000);

  it("a NULL-pin (dashboard-created) device is promoted immediately, not deferred", async () => {
    // The other half of the two-phase decision, asserted rather than assumed: a
    // device with no enrolled pin has no old pin to strand, and deferring would
    // hand it a certificate it cannot authenticate with and no pin to fall back
    // on. The pending claim machinery must stay out of that path entirely.
    const tenant = await prisma.tenant.create({ data: { name: `est-enroll-null-${Math.random().toString(36).slice(2, 8)}` } });
    const dev = await prisma.device.create({
      data: {
        tenantId: tenant.id, hostname: `est-enroll-null-${tenant.id}`, os: "Linux",
        osVersion: "22.04", arch: "x64", criticality: 2, group: "default", certFingerprint: null,
      },
    });
    try {
      const token = jwt.sign({ scope: "enroll", tenantId: tenant.id }, ENROLL_SECRET, { expiresIn: "15m" } as any);
      const r = await request(app).post(EST).send({ enrollToken: token, deviceId: dev.id, csr: makeCsr(dev.id) });
      expect(r.status).toBe(200);
      expect(r.body.pinTransition).toBe("promoted");
      const after: any = await prisma.device.findUnique({ where: { id: dev.id } });
      expect(String(after.certFingerprint).toLowerCase()).toBe(String(r.body.certFingerprint).toLowerCase());
      const agent: any = await prisma.agent.findUnique({ where: { deviceId: dev.id } });
      expect(new Date(agent.certExpiry).getTime()).toBe(new Date(r.body.expiresAt).getTime());
      // No claim was opened, so there is nothing that could promote it later.
      expect(await prisma.enrollmentClaim.count({ where: { deviceId: dev.id } })).toBe(0);
    } finally {
      await cleanupDevice(dev.id);
      try { await prisma.tenant.delete({ where: { id: tenant.id } }); } catch {}
    }
  }, 60000);

  it("missing enroll-token -> 401", async () => {
    const r = await postEst(makeCsr(deviceId));
    expect(r.status).toBe(401);
  }, 30000);

  it("expired enroll-token -> 401", async () => {
    const r = await postEst(makeCsr(deviceId), { token: expiredEnrollJwt() });
    expect(r.status).toBe(401);
  }, 30000);

  it("wrong-scope token -> 401 (same contract as /enroll)", async () => {
    const bad = jwt.sign({ scope: "not-enroll", tenantId: "t_default" }, ENROLL_SECRET, { expiresIn: "15m" });
    const r = await postEst(makeCsr(deviceId), { token: bad });
    expect(r.status).toBe(401);
  }, 30000);

  it("weak key (RSA-1024) rejected", async () => {
    const r = await postEst(makeCsr(deviceId, 1024), { token: enrollJwt() });
    expect(r.status).toBe(400);
  }, 30000);

  it("wrong-subject CSR rejected (CN must equal the enrolling device id)", async () => {
    const r = await postEst(makeCsr("someone-elses-device"), { token: enrollJwt() });
    expect(r.status).toBe(400);
  }, 30000);

  it("wildcard CN rejected", async () => {
    const r = await postEst(makeCsr("*.example.com"), { token: enrollJwt() });
    expect(r.status).toBe(400);
  }, 30000);

  it("empty subject rejected", async () => {
    const r = await postEst(makeCsr(null), { token: enrollJwt() });
    expect(r.status).toBe(400);
  }, 30000);

  it("garbage CSR rejected with 400, never 500", async () => {
    const r = await postEst("not-a-real-csr", { token: enrollJwt() });
    expect(r.status).toBe(400);
  }, 30000);

  it("unknown device -> 404 (Task-1 gate contract)", async () => {
    const r = await postEst(makeCsr("dev_doesnotexist"), {
      token: enrollJwt(), device: "dev_doesnotexist", fp: "00".repeat(32),
    });
    expect(r.status).toBe(404);
  }, 30000);

  it("fingerprint mismatch -> 401 (binding to the enrolled pin)", async () => {
    const r = await postEst(makeCsr(deviceId), {
      token: enrollJwt(), fp: "ff".repeat(32),
    });
    expect(r.status).toBe(401);
  }, 30000);

  it("no CA configured -> 503 with a clear message, never crash", async () => {
    delete process.env.MTLS_CA_PATH;
    try {
      const r = await postEst(makeCsr(deviceId), { token: enrollJwt() });
      expect(r.status).toBe(503);
      expect(String(r.body.error || "")).toMatch(/mTLS|MTLS_CA_PATH|not configured/i);
    } finally {
      process.env.MTLS_CA_PATH = "test-lab-bundle";
    }
  }, 30000);
});

describe("EST simpleenroll tenant pinning (HOLD fix)", () => {
  // Tenant-A token must never rotate/replace certFingerprint on a tenant-B
  // device (cross-tenant takeover + pin DoS). Guard must fire BEFORE any CSR
  // validation / fingerprint comparison / issuance. Sibling-guard parity
  // (remediation assertTaskInTenant): SuperAdmin bypasses, all others 403.
  const pinDevices: string[] = [];
  const pinTenants: string[] = [];
  const suffix = Math.random().toString(36).slice(2, 8);

  function tenantToken(tenantId: string, extra: any = {}) {
    return jwt.sign({ scope: "enroll", tenantId, ...extra }, ENROLL_SECRET, { expiresIn: "15m" } as any);
  }

  async function makeTenantDevice(tag: string) {
    const tenant = await prisma.tenant.create({ data: { name: `est-pin-${tag}-${suffix}` } });
    pinTenants.push(tenant.id);
    // Dashboard-created style: NULL pin — the enroll-token alone is the proof.
    const dev = await prisma.device.create({
      data: {
        tenantId: tenant.id, hostname: `est-pin-${tag}-${suffix}`, os: "Linux",
        osVersion: "22.04", arch: "x64", criticality: 2, group: "default",
        certFingerprint: null,
      },
    });
    pinDevices.push(dev.id);
    return { tenant, deviceId: dev.id };
  }

  afterAll(async () => {
    for (const id of pinDevices) await cleanupDevice(id);
    for (const id of pinTenants) { try { await prisma.tenant.delete({ where: { id } }); } catch {} }
  });

  it("tenant-A token + tenant-B device -> 403 with no certFingerprint rotation", async () => {
    const { deviceId: foreignId } = await makeTenantDevice("b");
    const before: any = await prisma.device.findUnique({ where: { id: foreignId } });
    expect(before?.certFingerprint).toBeNull();
    // enrollJwt() is tenant-scoped to the default tenant; the device lives in
    // a freshly-created foreign tenant -> must 403, row untouched.
    const r = await postEst(makeCsr(foreignId), { token: enrollJwt(), device: foreignId, fp: null });
    expect(r.status).toBe(403);
    expect(String(r.body.code || "")).toMatch(/TENANT/i);
    const after: any = await prisma.device.findUnique({ where: { id: foreignId } });
    expect(after?.certFingerprint).toBeNull();
  }, 30000);

  it("cross-tenant guard fires BEFORE CSR validation (garbage CSR still 403, not 400)", async () => {
    const { deviceId: foreignId } = await makeTenantDevice("b2");
    const r = await postEst("not-a-real-csr", { token: enrollJwt(), device: foreignId, fp: null });
    expect(r.status).toBe(403);
  }, 30000);

  it("SuperAdmin enroll token bypasses the guard cross-tenant (sibling parity)", async () => {
    const { deviceId: foreignId } = await makeTenantDevice("b3");
    const sa = tenantToken("t_default", { role: "SuperAdmin" });
    const r = await postEst(makeCsr(foreignId), { token: sa, device: foreignId, fp: null });
    expect(r.status).toBe(200);
    expect(typeof r.body.deviceCert).toBe("string");
    expect(r.body.deviceCert).toContain("BEGIN CERTIFICATE");
  }, 60000);

  it("same-tenant (non-default) token + device -> 200, unaffected", async () => {
    const { tenant, deviceId: ownId } = await makeTenantDevice("a");
    const r = await postEst(makeCsr(ownId), { token: tenantToken(tenant.id), device: ownId, fp: null });
    expect(r.status).toBe(200);
    expect(typeof r.body.deviceCert).toBe("string");
  }, 60000);

  it("REGRESSION LOCK: non-default-tenant enroll audits to t_default (never the foreign id)", async () => {
    const { tenant, deviceId: ownId } = await makeTenantDevice("lock");
    const r = await postEst(makeCsr(ownId), { token: tenantToken(tenant.id), device: ownId, fp: null });
    expect(r.status).toBe(200);
    // API contract still returns the real device tenant.
    expect(String(r.body.tenantId)).toBe(String(tenant.id));
    const audit: any = await prisma.auditEvent.findFirst({
      where: { action: "device.cert_issued", targetId: ownId },
      orderBy: { createdAt: "desc" },
    });
    expect(audit).not.toBeNull();
    expect(audit.tenantId).toBe("t_default");
    const rawAfter: any = (audit as any).afterJson;
    const after = typeof rawAfter === "string" ? JSON.parse(rawAfter) : rawAfter;
    expect(String(after?.deviceTenant)).toBe(String(tenant.id));
  }, 60000);
});
