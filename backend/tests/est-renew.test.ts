/**
 * Task 6 (mTLS rollout) — EST simplereenroll (renewal automation).
 * TDD RED first: POST /api/v1/agent/est/simplereenroll does not exist yet.
 *
 * Contract under test (implementer brief):
 *  - valid enroll-token (same contract as simpleenroll) + bound device +
 *    strict CSR -> 200 + fresh 1y cert, fingerprint+expiry rotated in place,
 *    audit event device.cert_renewed (NOT device.cert_issued)
 *  - ALSO accepts a still-valid device client cert bound to the device as the
 *    credential (renewing agents hold no fresh enroll-token): presented cert
 *    MUST verify against the CA AND its fingerprint must equal the device's
 *    currently enrolled pin, else 401
 *  - expired/forged-cert credential -> 401; unknown device -> 404
 *  - weak/wrong-subject CSR -> 400 with the SAME codes as simpleenroll
 *    (CSR_WEAK_KEY / CSR_SUBJECT_MISMATCH / ...)
 *  - simpleenroll itself is untouched (enroll-token path still works)
 *
 * AG-029 RELOCATED THREE ASSERTIONS IN THIS FILE, and the reason is recorded
 * because the reason IS the fix. These cases used to assert that
 * `Device.certFingerprint` equals the NEW fingerprint IMMEDIATELY after a 200 —
 * which is precisely the defect: a rotation is a two-party transition and the
 * server was rebinding the device before the agent had written a single byte.
 * They now assert the two-phase contract instead — the previous pin AND the
 * previous `certExpiry` survive the 200, a pending claim names the transition,
 * and the pin moves only when the agent presents the new one. Nothing was moved
 * to dodge a failure: the behaviour the old assertion named was the bug, and the
 * pin comparison it made is still made, now in BOTH directions (retained before
 * the acknowledgement, promoted after it, old pin refused once promoted).
 *
 * Isolation: isolated test.db copy (globalSetup), never dev.db. The shared
 * enroll/EST IP bucket is reset before each case.
 */
import { describe, it, expect, beforeAll, beforeEach, afterAll } from "vitest";
import request from "supertest";
import jwt from "jsonwebtoken";
import forge from "node-forge";
import crypto from "node:crypto";
import { app } from "../src/main.js";
import { prisma } from "../src/lib/prisma.js";
import { getOrCreateCa } from "../src/lib/pki.js";
import { __resetEnrollLimiterForTests } from "../src/modules/auth/routes.js";
import { requireDb } from "./require-db.js";

const ENROLL_SECRET = process.env.ENROLL_TOKEN_SECRET || "dev_enroll_secret_change_me";
const SAVED_MTLS_CA = process.env.MTLS_CA_PATH;
const RENEW = "/api/v1/agent/est/simplereenroll";
const ENROLL = "/api/v1/agent/est/simpleenroll";

function enrollJwt(expiresIn: string = "15m") {
  return jwt.sign({ scope: "enroll", tenantId: "t_default" }, ENROLL_SECRET, { expiresIn } as any);
}

function makeCsr(cn: string | null, bits = 2048): string {
  const keys = forge.pki.rsa.generateKeyPair(bits);
  const csr = forge.pki.createCertificationRequest();
  csr.publicKey = keys.publicKey;
  csr.setSubject(cn === null ? [] : [{ name: "commonName", value: cn }]);
  csr.sign(keys.privateKey, forge.md.sha256.create());
  return forge.pki.certificationRequestToPem(csr);
}

/** Self-signed attacker cert (NOT from the VMR CA) with CN=deviceId. */
function makeAttackerCert(cn: string): { pem: string; fp: string } {
  const keys = forge.pki.rsa.generateKeyPair(2048);
  const cert = forge.pki.createCertificate();
  cert.publicKey = keys.publicKey;
  cert.serialNumber = crypto.randomBytes(8).toString("hex");
  cert.validity.notBefore = new Date(Date.now() - 3600_000);
  cert.validity.notAfter = new Date(Date.now() + 30 * 86400_000);
  cert.setSubject([{ name: "commonName", value: cn }]);
  cert.setIssuer([{ name: "commonName", value: "attacker" }]);
  cert.sign(keys.privateKey, forge.md.sha256.create());
  const pem = forge.pki.certificateToPem(cert);
  const der = forge.asn1.toDer(forge.pki.certificateToAsn1(cert)).getBytes();
  const fp = forge.md.sha256.create().update(der).digest().toHex();
  return { pem, fp };
}

/** Expired cert genuinely signed by the VMR CA (isolates the validity check). */
function makeExpiredCaCert(cn: string): { pem: string; fp: string } {
  const ca = getOrCreateCa();
  const keys = forge.pki.rsa.generateKeyPair(2048);
  const cert = forge.pki.createCertificate();
  cert.publicKey = keys.publicKey;
  cert.serialNumber = crypto.randomBytes(8).toString("hex");
  cert.validity.notBefore = new Date(Date.now() - 400 * 86400_000);
  cert.validity.notAfter = new Date(Date.now() - 30 * 86400_000); // expired
  cert.setSubject([
    { name: "commonName", value: cn },
    { name: "organizationName", value: "VMR" },
    { name: "organizationalUnitName", value: "device" },
  ]);
  cert.setIssuer((ca.cert.subject as any).attributes);
  cert.sign(ca.key as any, forge.md.sha256.create());
  const pem = forge.pki.certificateToPem(cert);
  const der = forge.asn1.toDer(forge.pki.certificateToAsn1(cert)).getBytes();
  const fp = forge.md.sha256.create().update(der).digest().toHex();
  return { pem, fp };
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
let currentPin = "";
let currentCert = "";

beforeAll(async () => {
  process.env.MTLS_CA_PATH = "test-lab-bundle";
  __resetEnrollLimiterForTests();
  await requireDb("est-renew beforeAll");
  const host = "est-renew-" + Math.random().toString(36).slice(2, 8);
  const r = await request(app).post("/api/v1/auth/enroll").send({
    enrollToken: enrollJwt(), csr: makeCsr(host),
    hostname: host, os: "Linux", osVersion: "22.04", arch: "x64",
  });
  expect(r.status).toBe(200);
  deviceId = r.body.deviceId as string;
  let pin = r.body.certFingerprint as string;
  // First EST issuance so the device holds a real CA-signed device cert.
  __resetEnrollLimiterForTests();
  const e = await request(app).post(ENROLL).set("X-VMR-Cert-Fingerprint", pin).send({
    enrollToken: enrollJwt(), deviceId, csr: makeCsr(deviceId),
  });
  expect(e.status).toBe(200);
  // AG-029: this first EST issuance is itself a two-phase transition, so the
  // device row still pins the /auth/enroll certificate. Acknowledge it the way
  // the agent does before using the new pin as a credential — otherwise every
  // case below would start from a device whose stored pin and held pin differ.
  expect(e.body.pinTransition).toBe("pending");
  const enrolled: any = await prisma.device.findUnique({ where: { id: deviceId } });
  expect(String(enrolled.certFingerprint).toLowerCase()).toBe(String(pin).toLowerCase());
  const ack = await request(app)
    .post("/api/v1/agent/result-key/challenge")
    .set("X-VMR-Cert-Fingerprint", e.body.certFingerprint)
    .send({ deviceId });
  expect(ack.status, `fixture acknowledgement failed: ${JSON.stringify(ack.body).slice(0, 300)}`).toBe(200);
  currentPin = e.body.certFingerprint as string;
  currentCert = e.body.deviceCert as string;
  const promoted: any = await prisma.device.findUnique({ where: { id: deviceId } });
  expect(String(promoted.certFingerprint).toLowerCase()).toBe(String(currentPin).toLowerCase());
  expect(currentPin).toBeTruthy();
  expect(currentCert).toContain("BEGIN CERTIFICATE");
}, 90000);

afterAll(async () => {
  if (SAVED_MTLS_CA === undefined) delete process.env.MTLS_CA_PATH;
  else process.env.MTLS_CA_PATH = SAVED_MTLS_CA;
  if (deviceId) await cleanupDevice(deviceId);
});

beforeEach(() => { __resetEnrollLimiterForTests(); });

function postRenew(body: any, fpHeader?: string | null) {
  let r = request(app).post(RENEW).send(body);
  if (fpHeader !== null) r = r.set("X-VMR-Cert-Fingerprint", fpHeader ?? currentPin);
  return r;
}

/**
 * AG-029: THE ACKNOWLEDGEMENT, driven exactly as the agent makes it.
 *
 * `agent/supervisor/est.go` calls `ensureResultKeyRegistered` the moment
 * `persistIssuedPair` returns nil — the new certificate, chain, key and
 * fingerprint are all on disk by then — and its HTTP client stamps
 * `X-VMR-Cert-Fingerprint` from that on-disk file. So this POST carries the NEW
 * pin while the device row still pins the OLD one, and a 200 here is the
 * platform learning that the device really did persist the pair.
 */
function acknowledge(pin: string) {
  return request(app)
    .post("/api/v1/agent/result-key/challenge")
    .set("X-VMR-Cert-Fingerprint", pin)
    .send({ deviceId });
}

const readPin = async () => String((await prisma.device.findUnique({ where: { id: deviceId } }))?.certFingerprint || "");
const readExpiry = async () => (await prisma.agent.findUnique({ where: { deviceId } }))?.certExpiry ?? null;

/**
 * Run a rotation the way the agent does and observe BOTH halves of it: the
 * renewal, during which the previous pin and expiry are retained, and then the
 * acknowledgement, which promotes them. No caller gets only the deferred half,
 * so no case in this file can pass against a server that never promotes at all.
 */
async function renewAndAcknowledge(body: any, fpHeader?: string | null) {
  const previousPin = await readPin();
  const previousExpiry = await readExpiry();
  const r = await postRenew(body, fpHeader);
  expect(r.status, `renew failed: ${JSON.stringify(r.body).slice(0, 300)}`).toBe(200);
  expect(r.body.pinTransition).toBe("pending");
  // The old pin AND the old expiry both survive the reply. A server that had
  // already rebound the device is the whole defect.
  expect(await readPin()).toBe(previousPin);
  expect(await readExpiry()).toEqual(previousExpiry);
  const newPin = String(r.body.certFingerprint);
  expect(newPin.toLowerCase()).not.toBe(previousPin.toLowerCase());
  return { response: r, previousPin, previousExpiry, newPin };
}

describe("EST simplereenroll (Task 6 renewal)", () => {
  it("token-credential renew -> 200, PENDING pin, audits device.cert_renewed, promotes on acknowledgement", async () => {
    const issuedBefore = await prisma.auditEvent.count({ where: { action: "device.cert_issued", targetId: deviceId } });
    // AG-029 phase 1: the 200 arrives with the previous pin and expiry intact.
    const { response: r, previousPin, newPin } = await renewAndAcknowledge({ enrollToken: enrollJwt(), deviceId, csr: makeCsr(deviceId) });
    expect(typeof r.body.deviceCert).toBe("string");
    expect(r.body.deviceCert).toContain("BEGIN CERTIFICATE");
    const cert = new crypto.X509Certificate(r.body.deviceCert as string);
    expect(cert.subject).toContain(deviceId);
    const days = (new Date(cert.validTo).getTime() - Date.now()) / 86400000;
    expect(days).toBeGreaterThan(360);
    expect(days).toBeLessThan(370);
    const fpHex = String(cert.fingerprint256).replace(/:/g, "").toLowerCase();
    expect(fpHex).toBe(String(r.body.certFingerprint).toLowerCase());
    expect(String(r.body.certFingerprint).toLowerCase()).not.toBe(currentPin.toLowerCase());
    // Distinct audit event — renew must NOT mint another cert_issued.
    const issuedAfter = await prisma.auditEvent.count({ where: { action: "device.cert_issued", targetId: deviceId } });
    expect(issuedAfter).toBe(issuedBefore);
    const audit: any = await prisma.auditEvent.findFirst({
      where: { action: "device.cert_renewed", targetId: deviceId },
      orderBy: { createdAt: "desc" },
    });
    expect(audit).not.toBeNull();
    // The issuance event says the transition is pending, and names the pin that
    // is still in force — a 200 that silently meant "rotated" is what the row
    // is about, so the event has to distinguish the two.
    const rawAfter: any = (audit as any).afterJson;
    const after = typeof rawAfter === "string" ? JSON.parse(rawAfter) : rawAfter;
    expect(after?.pinTransition).toBe("pending");
    expect(String(after?.retainedFingerprint || "").toLowerCase()).toBe(previousPin.toLowerCase());

    // AG-029 phase 2: the agent persists the pair and presents the new pin. The
    // pin and the expiry move together, and the old pin is retired with them.
    const ack = await acknowledge(newPin);
    expect(ack.status, `acknowledgement failed: ${JSON.stringify(ack.body).slice(0, 300)}`).toBe(200);
    expect(ack.body.pinTransition).toBe("promoted");
    expect(String(ack.body.challenge || "").length).toBeGreaterThan(8);
    expect(String(await readPin()).toLowerCase()).toBe(newPin.toLowerCase());
    const expiry = await readExpiry();
    expect(expiry).toBeInstanceOf(Date);
    expect(new Date(expiry as Date).getTime()).toBe(new Date(r.body.expiresAt).getTime());
    // POSITIVE CONTROL for the retirement claim: the pin that was just promoted
    // authenticates and the one it replaced does not. Without the first half,
    // the second would be satisfied by a gate that rejects everything.
    expect((await acknowledge(newPin)).status).toBe(200);
    expect((await acknowledge(previousPin)).status).toBe(401);
    // The promotion is audited, so the second phase is visible to an operator
    // and not only in a log line.
    const promoted: any = await prisma.auditEvent.findFirst({
      where: { action: "device.cert_pin_promoted", targetId: deviceId },
      orderBy: { createdAt: "desc" },
    });
    expect(promoted).not.toBeNull();
    currentPin = newPin;
    currentCert = r.body.deviceCert as string;
  }, 60000);

  it("cert-credential renew (no token) -> 200 + PENDING pin, promoted on acknowledgement", async () => {
    const { response: r, newPin } = await renewAndAcknowledge({ deviceId, csr: makeCsr(deviceId), clientCert: currentCert });
    expect(typeof r.body.deviceCert).toBe("string");
    expect(String(r.body.certFingerprint).toLowerCase()).not.toBe(currentPin.toLowerCase());
    const audit: any = await prisma.auditEvent.findFirst({
      where: { action: "device.cert_renewed", targetId: deviceId },
      orderBy: { createdAt: "desc" },
    });
    expect(audit).not.toBeNull();
    const ack = await acknowledge(newPin);
    expect(ack.status).toBe(200);
    expect(String(await readPin()).toLowerCase()).toBe(newPin.toLowerCase());
    currentPin = newPin;
    currentCert = r.body.deviceCert as string;
  }, 60000);

  it("stale cert replay (a pin already retired) -> 401, rotation holds", async () => {
    // AG-029: the premise of this case had to be rebuilt, because the fix
    // removes it. It used to rotate once and immediately call the PREVIOUS
    // certificate "stale" — which was only true because the server had rebound
    // the device before the agent acknowledged. Now the previous certificate is
    // NOT stale until the new one is presented, so the rotation is completed
    // (acknowledged) first and only then is the old cert genuinely retired. The
    // negative case is preserved; its setup is what the fix invalidated.
    const retiredCert = currentCert;
    const { newPin } = await renewAndAcknowledge({ enrollToken: enrollJwt(), deviceId, csr: makeCsr(deviceId) });
    currentPin = newPin;
    // Acknowledged: the pin has moved, so `retiredCert` is now provably stale.
    expect((await acknowledge(newPin)).status).toBe(200);
    const r = await postRenew({ deviceId, csr: makeCsr(deviceId), clientCert: retiredCert });
    expect(r.status).toBe(401);
    expect(String(await readPin()).toLowerCase()).toBe(currentPin.toLowerCase());
  }, 60000);

  it("forged self-signed cert credential -> 401", async () => {
    const attacker = makeAttackerCert(deviceId);
    const r = await postRenew({ deviceId, csr: makeCsr(deviceId), clientCert: attacker.pem });
    expect(r.status).toBe(401);
  }, 30000);

  it("CA-signature check is real: pin matches but issuer is foreign -> 401", async () => {
    // Pin the device row to the ATTACKER cert fingerprint directly: pin-equality
    // alone would pass, so a 401 isolates the CA-bundle verification.
    const attacker = makeAttackerCert(deviceId);
    await prisma.device.update({ where: { id: deviceId }, data: { certFingerprint: attacker.fp } });
    try {
      const r = await postRenew({ deviceId, csr: makeCsr(deviceId), clientCert: attacker.pem });
      expect(r.status).toBe(401);
      expect(String(r.body.code || "")).toMatch(/UNTRUSTED|CREDENTIAL/i);
    } finally {
      await prisma.device.update({ where: { id: deviceId }, data: { certFingerprint: currentPin } });
    }
  }, 30000);

  it("expired CA-signed cert credential -> 401", async () => {
    const expired = makeExpiredCaCert(deviceId);
    await prisma.device.update({ where: { id: deviceId }, data: { certFingerprint: expired.fp } });
    try {
      const r = await postRenew({ deviceId, csr: makeCsr(deviceId), clientCert: expired.pem });
      expect(r.status).toBe(401);
      expect(String(r.body.code || "")).toMatch(/EXPIRED|CREDENTIAL/i);
    } finally {
      await prisma.device.update({ where: { id: deviceId }, data: { certFingerprint: currentPin } });
    }
  }, 30000);

  it("unknown device -> 404", async () => {
    const r = await postRenew(
      { enrollToken: enrollJwt(), deviceId: "dev_doesnotexist", csr: makeCsr("dev_doesnotexist") },
      "00".repeat(32),
    );
    expect(r.status).toBe(404);
  }, 30000);

  it("weak key (RSA-1024) rejected with the simpleenroll code", async () => {
    const r = await postRenew({ enrollToken: enrollJwt(), deviceId, csr: makeCsr(deviceId, 1024) });
    expect(r.status).toBe(400);
    expect(String(r.body.code || "")).toBe("CSR_WEAK_KEY");
  }, 30000);

  it("wrong-subject CSR rejected with the simpleenroll code", async () => {
    const r = await postRenew({ enrollToken: enrollJwt(), deviceId, csr: makeCsr("someone-elses-device") });
    expect(r.status).toBe(400);
    expect(String(r.body.code || "")).toBe("CSR_SUBJECT_MISMATCH");
  }, 30000);

  it("no credential at all -> 401 (never 500)", async () => {
    const r = await postRenew({ deviceId, csr: makeCsr(deviceId) }, null);
    expect(r.status).toBe(401);
  }, 30000);

  it("cross-tenant token still 403 on renew (simpleenroll parity)", async () => {
    const tenant = await prisma.tenant.create({ data: { name: `est-renew-pin-${Math.random().toString(36).slice(2, 8)}` } });
    const dev = await prisma.device.create({
      data: {
        tenantId: tenant.id, hostname: `est-renew-pin-${tenant.id}`, os: "Linux",
        osVersion: "22.04", arch: "x64", criticality: 2, group: "default", certFingerprint: null,
      },
    });
    try {
      const r = await postRenew({ enrollToken: enrollJwt(), deviceId: dev.id, csr: makeCsr(dev.id) }, null);
      expect(r.status).toBe(403);
      const after: any = await prisma.device.findUnique({ where: { id: dev.id } });
      expect(after?.certFingerprint).toBeNull();
    } finally {
      await cleanupDevice(dev.id);
      try { await prisma.tenant.delete({ where: { id: tenant.id } }); } catch {}
    }
  }, 30000);

  it("enroll-token simpleenroll path still works (not weakened)", async () => {
    const previousPin = await readPin();
    const r = await request(app).post(ENROLL).set("X-VMR-Cert-Fingerprint", currentPin).send({
      enrollToken: enrollJwt(), deviceId, csr: makeCsr(deviceId),
    });
    expect(r.status).toBe(200);
    expect(typeof r.body.deviceCert).toBe("string");
    // AG-029: simpleenroll is the same issuance tail, so it defers identically.
    expect(r.body.pinTransition).toBe("pending");
    expect(await readPin()).toBe(previousPin);
    const newPin = String(r.body.certFingerprint);
    expect((await acknowledge(newPin)).status).toBe(200);
    expect(String(await readPin()).toLowerCase()).toBe(newPin.toLowerCase());
    currentPin = newPin;
    currentCert = r.body.deviceCert as string;
  }, 60000);

  it("REGRESSION LOCK: non-default-tenant renew audits to t_default (never the foreign id)", async () => {
    const tenant = await prisma.tenant.create({ data: { name: `est-renew-lock-${Math.random().toString(36).slice(2, 8)}` } });
    const dev = await prisma.device.create({
      data: {
        tenantId: tenant.id, hostname: `est-renew-lock-${tenant.id}`, os: "Linux",
        osVersion: "22.04", arch: "x64", criticality: 2, group: "default", certFingerprint: null,
      },
    });
    try {
      const sameTenantToken = jwt.sign({ scope: "enroll", tenantId: tenant.id }, ENROLL_SECRET, { expiresIn: "15m" } as any);
      __resetEnrollLimiterForTests();
      // First EST issuance (NULL pin: token alone is the proof).
      const e = await request(app).post(ENROLL).send({
        enrollToken: sameTenantToken, deviceId: dev.id, csr: makeCsr(dev.id),
      });
      expect(e.status).toBe(200);
      const pin = e.body.certFingerprint as string;
      __resetEnrollLimiterForTests();
      const r = await postRenew({ enrollToken: sameTenantToken, deviceId: dev.id, csr: makeCsr(dev.id) }, pin);
      expect(r.status).toBe(200);
      // API contract still returns the real device tenant.
      expect(String(r.body.tenantId)).toBe(String(tenant.id));
      const audit: any = await prisma.auditEvent.findFirst({
        where: { action: "device.cert_renewed", targetId: dev.id },
        orderBy: { createdAt: "desc" },
      });
      expect(audit).not.toBeNull();
      expect(audit.tenantId).toBe("t_default");
      const rawAfter: any = (audit as any).afterJson;
      const after = typeof rawAfter === "string" ? JSON.parse(rawAfter) : rawAfter;
      expect(String(after?.deviceTenant)).toBe(String(tenant.id));
    } finally {
      await cleanupDevice(dev.id);
      try { await prisma.tenant.delete({ where: { id: tenant.id } }); } catch {}
    }
  }, 90000);

  it("no CA configured -> 503 with a clear message, never crash", async () => {
    delete process.env.MTLS_CA_PATH;
    try {
      const r = await postRenew({ enrollToken: enrollJwt(), deviceId, csr: makeCsr(deviceId) });
      expect(r.status).toBe(503);
      expect(String(r.body.error || "")).toMatch(/mTLS|MTLS_CA_PATH|not configured/i);
    } finally {
      process.env.MTLS_CA_PATH = "test-lab-bundle";
    }
  }, 30000);
});
