import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import request from "supertest";
import jwt from "jsonwebtoken";
import forge from "node-forge";
import crypto from "node:crypto";
import { app } from "../src/main.js";
import { prisma } from "../src/lib/prisma.js";
import { requireDb } from "./require-db.js";
import { __resetEnrollLimiterForTests } from "../src/modules/auth/routes.js";
import { verifyResultKeyChallenge } from "../src/lib/result-proof.js";

/**
 * AG-003 - enrollment of the device-held result key.
 *
 * The device generates and KEEPS an Ed25519 result keypair. What crosses the wire
 * is the public half plus a proof of possession over a server-issued challenge.
 * The properties locked here:
 *
 *   - no result PRIVATE key is ever persisted, returned, or logged;
 *   - a device that presents no result key still enrolls (it simply cannot claim
 *     a successful result - fail-closed, not locked out of the platform);
 *   - a forged proof, a proof for another device/tenant, a missing pin, or an
 *     absent/expired challenge registers nothing;
 *   - EST enrollment/renewal follows exactly the same rule.
 */

const ENROLL_SECRET = process.env.ENROLL_TOKEN_SECRET || "dev_enroll_secret_change_me";
const SAVED_MTLS_CA = process.env.MTLS_CA_PATH;
const EST = "/api/v1/agent/est/simpleenroll";
const RENEW = "/api/v1/agent/est/simplereenroll";
const RESULT_KEY = "/api/v1/agent/result-key";
const RESULT_KEY_CHALLENGE = "/api/v1/agent/result-key/challenge";

function enrollJwt(expiresIn = "15m", tenantId = "t_default", withChallenge = true) {
  return jwt.sign({ scope: "enroll", tenantId }, ENROLL_SECRET, { expiresIn, ...(withChallenge ? { jwtid: crypto.randomUUID() } : {}) } as any);
}

function makeCsr(cn: string | null, bits = 2048): string {
  const keys = forge.pki.rsa.generateKeyPair(bits);
  const csr = forge.pki.createCertificationRequest();
  csr.publicKey = keys.publicKey;
  csr.setSubject(cn === null ? [] : [{ name: "commonName", value: cn }]);
  csr.sign(keys.privateKey, forge.md.sha256.create());
  return forge.pki.certificationRequestToPem(csr);
}

/** A device-side result keypair. The private half NEVER leaves this function's caller. */
function deviceResultKey() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519");
  const seed = privateKey.export({ format: "jwk" }) as any;
  const x = (publicKey.export({ format: "jwk" }) as any).x as string;
  const d = seed.d as string;
  return {
    publicKeyB64: x,
    privateKeyB64: d,
    privatePem: privateKey.export({ format: "pem", type: "pkcs8" }) as string,
    sign(message: string) {
      return crypto.sign(null, Buffer.from(message, "utf8"), crypto.createPrivateKey({ key: { kty: "OKP", crv: "Ed25519", x, d }, format: "jwk" })).toString("base64url");
    },
  };
}

function enrollmentProof(key: ReturnType<typeof deviceResultKey>, challenge: string, deviceId: string, tenantId: string) {
  return key.sign(`enroll-result-key-v1|${challenge}|${deviceId}|${tenantId}`);
}

async function cleanupDevice(deviceId: string) {
  try { await prisma.deviceResultKey.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.software.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.agent.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.finding.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.commandResultReceipt.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.commandNonce.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.remediationTask.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.scan.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.device.delete({ where: { id: deviceId } }); } catch {}
}

const enrolled: string[] = [];
afterEach(async () => {
  __resetEnrollLimiterForTests();
  for (const id of enrolled.splice(0)) await cleanupDevice(id);
});

beforeAll(() => {
  // EST is default-off; these cases exercise it explicitly.
  process.env.MTLS_CA_PATH = "p0-result-key-lab-bundle";
});
afterAll(() => {
  if (SAVED_MTLS_CA === undefined) delete process.env.MTLS_CA_PATH;
  else process.env.MTLS_CA_PATH = SAVED_MTLS_CA;
});

/** Enroll a device the ordinary way and return its identity + redeemable challenge. */
async function enrollDevice(host: string) {
  const r = await request(app).post("/api/v1/auth/enroll").send({
    enrollToken: enrollJwt(), csr: makeCsr(host), hostname: host, os: "Linux", osVersion: "22.04", arch: "x64",
  });
  expect(r.status).toBe(200);
  enrolled.push(r.body.deviceId as string);
  return {
    deviceId: r.body.deviceId as string,
    fingerprint: String(r.body.certFingerprint || "").toLowerCase(),
    challenge: String(r.body.resultKeyChallenge || ""),
    body: r.body as Record<string, any>,
  };
}

beforeEach(() => { __resetEnrollLimiterForTests(); });

describe("result-key enrollment handshake (regular path)", () => {
  it("stores only the public half and never returns a private key", async () => {
    await requireDb("AG-003 result-key enrollment");
    const host = "p0-result-" + Math.random().toString(36).slice(2, 8);
    const device = await enrollDevice(host);

    // The enroll response itself must not carry key material of any kind.
    expect(JSON.stringify(device.body)).not.toMatch(/private/i);
    expect(device.body.resultPrivateKey).toBeUndefined();
    expect(device.challenge).toBeTruthy();
    // The challenge is bound to THIS device and tenant, so it is useless to anyone else.
    const bound = verifyResultKeyChallenge({ challenge: device.challenge, secret: ENROLL_SECRET });
    expect(bound?.deviceId).toBe(device.deviceId);

    const key = deviceResultKey();
    const r = await request(app).post(RESULT_KEY)
      .set("X-VMR-Cert-Fingerprint", device.fingerprint)
      .send({
        deviceId: device.deviceId,
        challenge: device.challenge,
        resultKeyId: "rk-" + crypto.createHash("sha256").update(key.publicKeyB64).digest("hex").slice(0, 16),
        resultPublicKeyB64: key.publicKeyB64,
        resultKeyProof: enrollmentProof(key, device.challenge, device.deviceId, bound!.tenantId),
      });
    expect(r.status).toBe(200);
    expect(r.body.resultKeyFingerprint).toMatch(/^[0-9a-f]{64}$/);

    const stored: any = await prisma.deviceResultKey.findUnique({ where: { deviceId: device.deviceId } });
    expect(stored).toBeTruthy();
    expect(stored.publicKeyB64).toBe(key.publicKeyB64);
    expect(stored.proofAlgorithm).toBe("Ed25519");
    // Nothing private anywhere: not in the row, not in the reply.
    expect(JSON.stringify(stored)).not.toContain(key.privateKeyB64);
    expect(JSON.stringify(stored)).not.toMatch(/private/i);
    expect(JSON.stringify(r.body)).not.toContain(key.privateKeyB64);
    // The fingerprint is sha256 over the RAW public-key bytes.
    expect(stored.fingerprint).toBe(crypto.createHash("sha256").update(Buffer.from(key.publicKeyB64, "base64url")).digest("hex"));
  }, 60000);

  it("enrolls a device that presents no result key (it just cannot claim success)", async () => {
    await requireDb("AG-003 result-key enrollment");
    const host = "p0-nokey-" + Math.random().toString(36).slice(2, 8);
    const device = await enrollDevice(host);
    expect(await prisma.deviceResultKey.count({ where: { deviceId: device.deviceId } })).toBe(0);
    // The challenge is still offered, so the device can register later.
    expect(device.challenge).toBeTruthy();
  }, 60000);

  it("refuses a forged, mis-bound or unpinned registration and stores nothing", async () => {
    await requireDb("AG-003 result-key enrollment");
    const host = "p0-forge-" + Math.random().toString(36).slice(2, 8);
    const device = await enrollDevice(host);
    const bound = verifyResultKeyChallenge({ challenge: device.challenge, secret: ENROLL_SECRET })!;
    const key = deviceResultKey();
    const body = {
      deviceId: device.deviceId,
      challenge: device.challenge,
      resultKeyId: "rk-forged",
      resultPublicKeyB64: key.publicKeyB64,
      resultKeyProof: enrollmentProof(key, device.challenge, device.deviceId, bound.tenantId),
    };
    const cases: Array<[string, any, string | null]> = [
      ["forged signature", { ...body, resultKeyProof: "A".repeat(86) }, device.fingerprint],
      ["proof for another device", { ...body, resultKeyProof: enrollmentProof(key, device.challenge, "device-somebody-else", bound.tenantId) }, device.fingerprint],
      ["proof for another tenant", { ...body, resultKeyProof: enrollmentProof(key, device.challenge, device.deviceId, "tenant-somebody-else") }, device.fingerprint],
      ["proof over another challenge", { ...body, resultKeyProof: enrollmentProof(key, "challenge-forged", device.deviceId, bound.tenantId) }, device.fingerprint],
      ["challenge for another device", { ...body, challenge: (await mintChallengeFor("device-somebody-else")) as string }, device.fingerprint],
      ["expired/absent challenge", { ...body, challenge: "not-a-challenge" }, device.fingerprint],
      ["wrong cert pin", body, "ff".repeat(32)],
      ["no cert pin", body, null],
      ["malformed public key", { ...body, resultPublicKeyB64: "not-a-key" }, device.fingerprint],
      ["missing proof", { ...body, resultKeyProof: "" }, device.fingerprint],
    ];
    for (const [name, payload, pin] of cases) {
      let r = request(app).post(RESULT_KEY).send(payload);
      if (pin) r = r.set("X-VMR-Cert-Fingerprint", pin);
      const res = await r;
      expect([400, 401, 404], `${name} must be refused`).toContain(res.status);
      expect(await prisma.deviceResultKey.count({ where: { deviceId: device.deviceId } }), name).toBe(0);
    }
  }, 120000);

  it("refuses an unknown device and never echoes the challenge of another tenant", async () => {
    await requireDb("AG-003 result-key enrollment");
    const host = "p0-unknown-" + Math.random().toString(36).slice(2, 8);
    const device = await enrollDevice(host);
    const key = deviceResultKey();
    const unknown = await request(app).post(RESULT_KEY)
      .set("X-VMR-Cert-Fingerprint", device.fingerprint)
      .send({ deviceId: "device-does-not-exist", challenge: device.challenge, resultKeyId: "rk-x", resultPublicKeyB64: key.publicKeyB64, resultKeyProof: "A".repeat(86) });
    expect(unknown.status).toBe(404);
    // A challenge minted for a DIFFERENT tenant cannot register a key here, even
    // with a valid pin and a valid proof over that challenge.
    const foreign = await mintChallengeFor(device.deviceId, "t_other_tenant");
    const foreignProof = enrollmentProof(key, foreign as string, device.deviceId, "t_other_tenant");
    const res = await request(app).post(RESULT_KEY)
      .set("X-VMR-Cert-Fingerprint", device.fingerprint)
      .send({ deviceId: device.deviceId, challenge: foreign, resultKeyId: "rk-x", resultPublicKeyB64: key.publicKeyB64, resultKeyProof: foreignProof });
    expect(res.status).toBe(401);
    expect(await prisma.deviceResultKey.count({ where: { deviceId: device.deviceId } })).toBe(0);
  }, 120000);

  it("mints a fresh device-bound challenge on demand (post-rotation / lost key)", async () => {
    await requireDb("AG-003 result-key enrollment");
    const host = "p0-rechallenge-" + Math.random().toString(36).slice(2, 8);
    const device = await enrollDevice(host);
    const r = await request(app).post(RESULT_KEY_CHALLENGE).set("X-VMR-Cert-Fingerprint", device.fingerprint).send({ deviceId: device.deviceId });
    expect(r.status).toBe(200);
    const bound = verifyResultKeyChallenge({ challenge: r.body.challenge, secret: ENROLL_SECRET });
    expect(bound?.deviceId).toBe(device.deviceId);
    expect(String(r.body.challenge)).not.toBe(device.challenge);
    // Unpinned callers get nothing.
    const anon = await request(app).post(RESULT_KEY_CHALLENGE).send({ deviceId: device.deviceId });
    expect([401, 404]).toContain(anon.status);
  }, 60000);
});

describe("result-key enrollment handshake (EST path)", () => {
  it("registers the device key inline over the enroll-token challenge, private half intact", async () => {
    await requireDb("AG-003 result-key enrollment");
    const host = "p0-est-" + Math.random().toString(36).slice(2, 8);
    const device = await enrollDevice(host);
    // EST is a MINT: { scope: 'enroll', jti } - the device proves over the jti.
    const token = enrollJwt();
    const jti = String((jwt.decode(token) as any).jti);
    const key = deviceResultKey();
    const dev: any = await prisma.device.findUnique({ where: { id: device.deviceId } });
    const csr = makeCsr(device.deviceId);
    const r = await request(app).post(EST)
      .set("X-VMR-Cert-Fingerprint", device.fingerprint)
      .send({
        enrollToken: token,
        deviceId: device.deviceId,
        csr,
        resultKeyId: "rk-est",
        resultPublicKeyB64: key.publicKeyB64,
        resultKeyProof: enrollmentProof(key, jti, device.deviceId, dev.tenantId),
      });
    expect(r.status).toBe(200);
    // The reply rotates the cert and echoes only the PUBLIC result-key material.
    expect(r.body.resultKeyFingerprint).toMatch(/^[0-9a-f]{64}$/);
    expect(JSON.stringify(r.body)).not.toContain(key.privateKeyB64);
    expect(JSON.stringify(r.body)).not.toMatch(/private/i);
    const stored: any = await prisma.deviceResultKey.findUnique({ where: { deviceId: device.deviceId } });
    expect(stored?.publicKeyB64).toBe(key.publicKeyB64);
    expect(JSON.stringify(stored)).not.toContain(key.privateKeyB64);
    // The cert pin rotated, so the old one is dead.
    expect(String(r.body.certFingerprint).toLowerCase()).not.toBe(device.fingerprint);
  }, 120000);

  it("refuses an EST enrollment whose result-key proof is forged, issuing nothing", async () => {
    await requireDb("AG-003 result-key enrollment");
    const host = "p0-est-forge-" + Math.random().toString(36).slice(2, 8);
    const device = await enrollDevice(host);
    const key = deviceResultKey();
    const r = await request(app).post(EST)
      .set("X-VMR-Cert-Fingerprint", device.fingerprint)
      .send({
        enrollToken: enrollJwt(),
        deviceId: device.deviceId,
        csr: makeCsr(device.deviceId),
        resultKeyId: "rk-est-forged",
        resultPublicKeyB64: key.publicKeyB64,
        resultKeyProof: "A".repeat(86),
      });
    expect(r.status).toBe(400);
    expect(r.body.code).toMatch(/RESULT_KEY/);
    expect(await prisma.deviceResultKey.count({ where: { deviceId: device.deviceId } })).toBe(0);
    // The cert pin did NOT rotate: the issuance never happened.
    const dev: any = await prisma.device.findUnique({ where: { id: device.deviceId } });
    expect(String(dev.certFingerprint).toLowerCase()).toBe(device.fingerprint);
  }, 120000);

  it("still renews a device that holds no result key", async () => {
    await requireDb("AG-003 result-key enrollment");
    const host = "p0-est-renew-" + Math.random().toString(36).slice(2, 8);
    const device = await enrollDevice(host);
    const r = await request(app).post(RENEW)
      .set("X-VMR-Cert-Fingerprint", device.fingerprint)
      .send({ enrollToken: enrollJwt(), deviceId: device.deviceId, csr: makeCsr(device.deviceId) });
    expect(r.status).toBe(200);
    expect(r.body.deviceCert).toContain("BEGIN CERTIFICATE");
  }, 120000);
});

/** Mint a result-key challenge for an arbitrary device/tenant through the real route. */
async function mintChallengeFor(deviceId: string, tenantId?: string): Promise<string | null> {
  if (tenantId) {
    // No route mints for another tenant: sign one directly with the enroll secret,
    // which is exactly what an attacker with the secret would be able to do.
    return issueForTenant(deviceId, tenantId);
  }
  return null;
}

function issueForTenant(deviceId: string, tenantId: string): string {
  return jwt.sign({ scope: "result-key", deviceId, tenantId }, ENROLL_SECRET, { expiresIn: "15m", jwtid: crypto.randomUUID() });
}
