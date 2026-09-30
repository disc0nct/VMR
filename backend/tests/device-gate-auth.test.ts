/**
 * Task 4 Steps 1-2 (code) + deferred device-gate wiring — device-gate authMethod.
 *
 * Contract under test:
 *  A. authMethod audit field: the device gate stamps how the device
 *     authenticated on its audit path — one of `cert` (verified TLS client
 *     cert matching the enrolled pin), `fingerprint` (X-VMR-Cert-Fingerprint
 *     pin, today's dominant path), `jwt` (write-role-JWT fallback). Additive
 *     string on a `device.authenticated` audit event (details JSON, no schema
 *     change); gate status codes/paths unchanged (Task-1 403/404/401/503).
 *  B. Async CRL-DP wiring: ONLY when a TLS client cert was actually presented
 *     AND verified AND VMR_CRL_DP_URL is set — consult isClientCertRevokedAsync;
 *     revoked serial -> 401 (same { error } envelope as the gate's other 401s);
 *     DP outage/unset/no-cert -> existing behavior exactly (never denial,
 *     never throws into the gate).
 *
 * Isolation: isolated test.db copy (globalSetup), never dev.db. Audit rows are
 * append-only (never deleted in cleanup); device+agent rows are removed.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import request from "supertest";
import jwt from "jsonwebtoken";
import http from "node:http";
import { app, deviceIdentityCheck, getVerifiedPeerCert } from "../src/main.js";
import { prisma, isDbAvailable } from "../src/lib/prisma.js";
import { parseJsonField } from "../src/lib/db.js";
import { __resetCrlDpCacheForTests } from "../src/lib/mtls.js";

const JWT_SECRET = process.env.JWT_SECRET || "dev_only_change_me_32_chars_min";
const SAVED_DP_URL = process.env.VMR_CRL_DP_URL;
const uid = () => Math.random().toString(36).slice(2, 8);
// Stable enrolled pin (64 lowercase hex, EST-issuance shape).
const FP = "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";
const colonFp = FP.toUpperCase().replace(/(..)(?=.)/g, "$1:");

function op() {
  return `Bearer ${jwt.sign({ sub: "gate-op", email: "gate-op@test.local", role: "Operator", tenantId: "t_default" , ver: 1 }, JWT_SECRET, { expiresIn: "1h" })}`;
}

async function createDevice(hostname: string, certFingerprint: string | null) {
  let tenant = await prisma.tenant.findFirst({ where: { name: "default" } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: "default" } as any });
  const dev: any = await prisma.device.create({
    data: { id: "dev_gate_" + uid(), tenantId: tenant.id, hostname, os: "Windows", osVersion: "10.0.19045", arch: "x64", criticality: 2, group: "lab", certFingerprint } as any,
  });
  await prisma.agent.create({ data: { deviceId: dev.id, version: "0.1.0", status: "active", lastHeartbeat: new Date() } as any });
  return dev;
}

async function cleanupDevice(deviceId: string) {
  try { await prisma.agent.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.device.delete({ where: { id: deviceId } }); } catch {}
  // Audit rows are append-only: valid chain links, never deleted.
}

async function latestGateAudit(deviceId: string) {
  const row: any = await prisma.auditEvent.findFirst({
    where: { action: "device.authenticated", targetId: deviceId },
    orderBy: [{ createdAt: "desc" }, { id: "desc" }],
  });
  return row ? parseJsonField(row.afterJson) : null;
}

/** Fake express req carrying a (possibly verified) TLS peer cert. No egress. */
function fakeReq(opts: { fpHeader?: string; jwt?: string; cert?: any; authorized?: boolean } = {}) {
  const headers: Record<string, string> = {};
  if (opts.fpHeader !== undefined) headers["x-vmr-cert-fingerprint"] = opts.fpHeader;
  if (opts.jwt !== undefined) headers["authorization"] = opts.jwt;
  return {
    headers,
    socket: {
      authorized: opts.authorized === true,
      getPeerCertificate: () => (opts.cert === undefined ? {} : opts.cert),
    },
  } as any;
}

function startDpServer(list: unknown) {
  return new Promise<{ url: string; close: () => Promise<void> }>((resolve) => {
    const srv = http.createServer((_req, res) => {
      res.setHeader("content-type", "application/json");
      res.end(JSON.stringify(list));
    });
    srv.listen(0, "127.0.0.1", () => {
      const addr: any = srv.address();
      resolve({ url: `http://127.0.0.1:${addr.port}/vmr-crl.json`, close: () => new Promise((r) => srv.close(() => r())) });
    });
  });
}

beforeEach(() => {
  __resetCrlDpCacheForTests();
  delete process.env.VMR_CRL_DP_URL;
});

afterEach(() => {
  __resetCrlDpCacheForTests();
  if (SAVED_DP_URL === undefined) delete process.env.VMR_CRL_DP_URL;
  else process.env.VMR_CRL_DP_URL = SAVED_DP_URL;
});

describe("device gate authMethod audit field (Task 4, additive)", () => {
  it("fingerprint path: heartbeat 200 + audit authMethod=fingerprint", async () => {
    expect(await isDbAvailable(), 'test.db required — refusing vacuous green').toBe(true);
    const dev = await createDevice("gate-fp-" + uid(), FP);
    try {
      const r = await request(app).post(`/api/v1/agents/${dev.id}/heartbeat`)
        .set("X-VMR-Cert-Fingerprint", FP).send({ status: "online" });
      expect(r.status).toBe(200);
      expect(await latestGateAudit(dev.id)).toMatchObject({ authMethod: "fingerprint" });
    } finally { await cleanupDevice(dev.id); }
  }, 30000);

  it("jwt path: heartbeat 200 + audit authMethod=jwt (dashboard-created, null pin)", async () => {
    expect(await isDbAvailable(), 'test.db required — refusing vacuous green').toBe(true);
    const dev = await createDevice("gate-jwt-" + uid(), null);
    try {
      const r = await request(app).post(`/api/v1/agents/${dev.id}/heartbeat`)
        .set("Authorization", op()).send({ status: "online" });
      expect(r.status).toBe(200);
      expect(await latestGateAudit(dev.id)).toMatchObject({ authMethod: "jwt" });
    } finally { await cleanupDevice(dev.id); }
  }, 30000);

  it("A TENANT READ THAT FAILS answers 503, not 404 — a failed read is not a mismatch", async () => {
    expect(await isDbAvailable(), 'test.db required — refusing vacuous green').toBe(true);
    const dev = await createDevice("gate-tfail-" + uid(), null);
    let fired = 0;
    try {
      // The single statement `resolveJwtTenantStrict` issues. Injected with
      // `vi.spyOn` at that call rather than `vi.mock`: under vitest 4.1.11 an error
      // thrown by a `vi.mock`-module function is reported as a TEST ERROR even when
      // production code catches it, so it cannot prove what a catch does.
      const spy = vi.spyOn(prisma.tenant, "findFirst").mockImplementation((async () => {
        fired += 1;
        throw Object.assign(new Error("injected: the tenant table is locked"), { code: "P1001" });
      }) as never);

      const r = await request(app)
        .post(`/api/v1/agents/${dev.id}/heartbeat`)
        .set("Authorization", op())
        .send({ status: "online" });
      const calls = fired;
      spy.mockRestore();

      expect(calls, "the injection never fired, so this case proves nothing").toBeGreaterThan(0);
      // EXACT status. 404 here is the defect: it is the most confident and most
      // cacheable lie available - it tells the operator their device id is wrong
      // while the real fault is the database, and a cached 404 keeps saying it
      // after the database recovers. Never `not.toBe(404)`: a 401 or a 403 would
      // satisfy that while still being the wrong answer.
      expect(
        r.status,
        `a failed tenant read must be retryable, got ${r.status} ${JSON.stringify(r.body).slice(0, 200)}`,
      ).toBe(503);
    } finally { await cleanupDevice(dev.id); }
  }, 30000);

  it("a GENUINE tenant MISMATCH still answers 404 — the non-disclosure property must not weaken", async () => {
    expect(await isDbAvailable(), 'test.db required — refusing vacuous green').toBe(true);
    // A real second tenant, so the JWT claim resolves to something real that is
    // simply NOT this device's tenant. A claim that resolves to nothing would test
    // the unresolvable path instead, and would be satisfied by the 503 above.
    const other = await prisma.tenant.create({ data: { name: "gate-other-" + uid() } as any });
    const dev = await createDevice("gate-mismatch-" + uid(), null);
    try {
      const token = `Bearer ${jwt.sign(
        { sub: "gate-op", email: "gate-op@test.local", role: "Operator", tenantId: other.id, ver: 1 },
        JWT_SECRET,
        { expiresIn: "1h" },
      )}`;
      const r = await request(app)
        .post(`/api/v1/agents/${dev.id}/heartbeat`)
        .set("Authorization", token)
        .send({ status: "online" });
      // 404 and not 403 is the documented convention here: a mismatch must not
      // disclose that the device exists in another tenant. This case exists to fail
      // if the 503 change above ever widens into the mismatch path.
      expect(
        r.status,
        `a cross-tenant mismatch must stay 404 to avoid disclosing existence, got ${r.status}`,
      ).toBe(404);
    } finally {
      await cleanupDevice(dev.id);
      await prisma.tenant.delete({ where: { id: other.id } }).catch(() => {});
    }
  }, 30000);

  it("cert path: verified client cert matching the pin -> ok + authMethod=cert (+device authority)", async () => {
    expect(await isDbAvailable(), 'test.db required — refusing vacuous green').toBe(true);
    const dev = await createDevice("gate-cert-" + uid(), FP);
    try {
      const req: any = fakeReq({ cert: { fingerprint256: colonFp, serialNumber: "GATE-CLEAN-01" }, authorized: true });
      const chk = await deviceIdentityCheck(req, dev.id);
      expect(chk).toBe("ok");
      expect(req.authMethod).toBe("cert");
      expect(req.authDeviceId).toBe(dev.id);
      expect(await latestGateAudit(dev.id)).toMatchObject({ authMethod: "cert" });
    } finally { await cleanupDevice(dev.id); }
  }, 30000);

  it("cert takes precedence when both cert and header pin are present (dual-trust evidence)", async () => {
    expect(await isDbAvailable(), 'test.db required — refusing vacuous green').toBe(true);
    const dev = await createDevice("gate-dual-" + uid(), FP);
    try {
      const req: any = fakeReq({ fpHeader: FP, cert: { fingerprint256: colonFp, serialNumber: "GATE-CLEAN-02" }, authorized: true });
      expect(await deviceIdentityCheck(req, dev.id)).toBe("ok");
      expect(req.authMethod).toBe("cert");
    } finally { await cleanupDevice(dev.id); }
  }, 30000);

  it("unverified client cert is ignored: fingerprint still wins, no cert authority", async () => {
    expect(await isDbAvailable(), 'test.db required — refusing vacuous green').toBe(true);
    const dev = await createDevice("gate-unver-" + uid(), FP);
    try {
      const req: any = fakeReq({ fpHeader: FP, cert: { fingerprint256: colonFp, serialNumber: "GATE-UNVER-01" }, authorized: false });
      expect(await deviceIdentityCheck(req, dev.id)).toBe("ok");
      expect(req.authMethod).toBe("fingerprint");
      // Unverified cert alone (no header, no JWT) is today's 401, never a pass.
      const bare: any = fakeReq({ cert: { fingerprint256: colonFp, serialNumber: "GATE-UNVER-02" }, authorized: false });
      expect(await deviceIdentityCheck(bare, dev.id)).toEqual({ status: 401, error: "Invalid or missing client cert fingerprint" });
    } finally { await cleanupDevice(dev.id); }
  }, 30000);

  it("unknown device: fallthrough 404 with NO gate audit row (no phantom auth)", async () => {
    expect(await isDbAvailable(), 'test.db required — refusing vacuous green').toBe(true);
    const ghost = "dev_ghost_" + uid();
    const r = await request(app).post(`/api/v1/agents/${ghost}/heartbeat`)
      .set("X-VMR-Cert-Fingerprint", FP).send({ status: "online" });
    expect(r.status).toBe(404);
    expect(await latestGateAudit(ghost)).toBeNull();
  }, 30000);
});

describe("getVerifiedPeerCert (TLS nowy only, never headers)", () => {
  it("null unless a verified non-empty peer cert exists on the socket", () => {
    expect(getVerifiedPeerCert({ headers: {}, socket: undefined } as any)).toBeNull();
    expect(getVerifiedPeerCert({ headers: {}, socket: {} } as any)).toBeNull();
    expect(getVerifiedPeerCert(fakeReq({ cert: { fingerprint256: colonFp }, authorized: false }))).toBeNull();
    expect(getVerifiedPeerCert(fakeReq({ authorized: true }))).toBeNull(); // empty {} cert
    const cert = { fingerprint256: colonFp, serialNumber: "X1" };
    expect(getVerifiedPeerCert(fakeReq({ cert, authorized: true }))).toBe(cert);
  });
});

describe("CRL-DP wiring in the device gate (default-off, never denial on outage)", () => {
  it("revoked serial via a live DP -> 401 Device certificate revoked (same envelope)", async () => {
    expect(await isDbAvailable(), 'test.db required — refusing vacuous green').toBe(true);
    const dp = await startDpServer(["dp-revoked-01", "other-serial"]);
    const dev = await createDevice("gate-dprev-" + uid(), FP);
    try {
      process.env.VMR_CRL_DP_URL = dp.url;
      const req: any = fakeReq({ fpHeader: FP, cert: { fingerprint256: colonFp, serialNumber: "DP-REVOKED-01" }, authorized: true });
      expect(await deviceIdentityCheck(req, dev.id)).toEqual({ status: 401, error: "Device certificate revoked" });
      // Denied: no success audit row for the revoked presentation.
      expect(await latestGateAudit(dev.id)).toBeNull();
    } finally { await cleanupDevice(dev.id); await dp.close(); }
  }, 30000);

  it("clean serial via a live DP -> ok (DP consult passes through)", async () => {
    expect(await isDbAvailable(), 'test.db required — refusing vacuous green').toBe(true);
    const dp = await startDpServer(["someone-else-revoked"]);
    const dev = await createDevice("gate-dpok-" + uid(), FP);
    try {
      process.env.VMR_CRL_DP_URL = dp.url;
      const req: any = fakeReq({ fpHeader: FP, cert: { fingerprint256: colonFp, serialNumber: "GATE-CLEAN-03" }, authorized: true });
      expect(await deviceIdentityCheck(req, dev.id)).toBe("ok");
      expect(req.authMethod).toBe("cert");
    } finally { await cleanupDevice(dev.id); await dp.close(); }
  }, 30000);

  it("DP outage -> existing behavior exactly (ok, never denial, never throw)", async () => {
    expect(await isDbAvailable(), 'test.db required — refusing vacuous green').toBe(true);
    const dev = await createDevice("gate-dpout-" + uid(), FP);
    try {
      process.env.VMR_CRL_DP_URL = "http://127.0.0.1:9/vmr-crl.json"; // refused: outage
      const req: any = fakeReq({ fpHeader: FP, cert: { fingerprint256: colonFp, serialNumber: "GATE-OUTAGE-01" }, authorized: true });
      expect(await deviceIdentityCheck(req, dev.id)).toBe("ok");
      expect(req.authMethod).toBe("cert");
    } finally { await cleanupDevice(dev.id); }
  }, 30000);

  it("default (no DP URL, no client cert) leaves the gate untouched: fp + jwt + 401 shapes hold", async () => {
    expect(await isDbAvailable(), 'test.db required — refusing vacuous green').toBe(true);
    const dev = await createDevice("gate-dflt-" + uid(), FP);
    try {
      const fpOk: any = fakeReq({ fpHeader: FP });
      expect(await deviceIdentityCheck(fpOk, dev.id)).toBe("ok");
      expect(fpOk.authMethod).toBe("fingerprint");
      const jwtOk: any = fakeReq({ jwt: op() });
      expect(await deviceIdentityCheck(jwtOk, dev.id)).toBe("ok");
      expect(jwtOk.authMethod).toBe("jwt");
      // Fingerprint-mismatch 401 shape is byte-identical (the DP 401 mirrors it).
      expect(await deviceIdentityCheck(fakeReq({ fpHeader: "00".repeat(32) }), dev.id))
        .toEqual({ status: 401, error: "Invalid or missing client cert fingerprint" });
    } finally { await cleanupDevice(dev.id); }
  }, 30000);
});
