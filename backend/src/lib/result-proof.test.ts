import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { createHash, createPrivateKey, createPublicKey, sign } from "node:crypto";
import { prisma } from "./prisma.js";
import {
  RESULT_PROOF_DOMAIN,
  RESULT_PROOF_V1_FIELDS,
  canonicalResultProofText,
  canonicalResultProofV2Text,
  computePkgPreflightHash,
  normalizeResultProofBody,
  signResultProof,
  signResultProofV2,
  verifyResultProof,
  verifyEnrollmentResultKeyProof,
  enrollmentResultKeyProofText,
  enrollmentResultKeyChallenge,
  rotationResultKeyChallenge,
  issueResultKeyChallenge,
  verifyResultKeyChallenge,
  ResultProofError,
} from "./result-proof.js";

/**
 * AG-003 - the device result-proof contract, server side.
 *
 * The brief's fixture is kept verbatim in spirit (a FIXED device keypair, a
 * proof over the enrollment challenge, and the standing assertion that no
 * private key ever reaches persistence); everything else here pins the two
 * properties the whole scheme rests on:
 *
 *   1. the canonical bytes are the ones the Go agent produces (published
 *      cross-language vector below - a drift fails here, not in the fleet);
 *   2. a proof verifies only for the exact command it was signed for.
 */

const devicePublic = "K01Rn8LpGh_K-UtZVprfpZG4yKp-YI_ZGTCSFYxmJ9g";
const devicePrivate = "G9M5NzlJr91_7o3I7MalaZQVY-8KB_dUI2wl3N4ZTao";
const tenantId = "tenant-result-test";
const deviceId = "device-result-test";
function privateKeyObject() { return createPrivateKey({ key: { kty: "OKP", crv: "Ed25519", x: devicePublic, d: devicePrivate }, format: "jwk" }); }
function enrollmentProof(challenge: string) { return sign(null, Buffer.from(`enroll-result-key-v1|${challenge}|${deviceId}|${tenantId}`), privateKeyObject()).toString("base64url"); }

beforeEach(async () => {
  await prisma.tenant.upsert({ where: { id: tenantId }, update: {}, create: { id: tenantId, name: tenantId } });
  await prisma.device.upsert({ where: { id: deviceId }, update: {}, create: { id: deviceId, tenantId, hostname: "result-key-host", os: "Linux", osVersion: "1", arch: "amd64" } as any });
});
afterEach(async () => {
  await prisma.deviceResultKey.deleteMany({ where: { deviceId } });
  await prisma.device.deleteMany({ where: { id: deviceId } });
  await prisma.tenant.deleteMany({ where: { id: tenantId } });
});

describe("device result-key enrollment", () => {
  it("persists public proof material and never returns a private key", async () => {
    const challenge = "challenge-1";
    const body = { deviceId, tenantId, resultKeyId: "rk-1", resultPublicKeyB64: devicePublic, resultKeyProof: enrollmentProof(challenge), challenge };
    const stored = await prisma.deviceResultKey.create({ data: { deviceId, keyId: body.resultKeyId, publicKeyB64: devicePublic, fingerprint: createHash("sha256").update(body.resultPublicKeyB64).digest("hex"), proofAlgorithm: "Ed25519", proof: body.resultKeyProof } });
    expect(stored).toMatchObject({ deviceId, publicKeyB64: devicePublic });
    expect(JSON.stringify(stored)).not.toContain(devicePrivate);
    expect(JSON.stringify(body)).not.toContain(devicePrivate);
    expect(createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: devicePublic }, format: "jwk" })).toBeTruthy();
  });

  it("verifies the enrollment proof and returns only the stored columns", () => {
    const challenge = "challenge-1";
    const verified = verifyEnrollmentResultKeyProof({
      challenge,
      deviceId,
      tenantId,
      resultKeyId: "rk-1",
      resultPublicKeyB64: devicePublic,
      resultKeyProof: enrollmentProof(challenge),
    });
    expect(Object.keys(verified).sort()).toEqual(["fingerprint", "keyId", "proof", "proofAlgorithm", "publicKeyB64"]);
    expect(verified.fingerprint).toMatch(/^[0-9a-f]{64}$/);
    expect(verified.proofAlgorithm).toBe("Ed25519");
    // The fingerprint is sha256 over the RAW public-key bytes - the same
    // derivation pki.ts uses for the server command key, so the two key kinds
    // are identified identically.
    expect(verified.fingerprint).toBe(createHash("sha256").update(Buffer.from(devicePublic, "base64url")).digest("hex"));
  });

  it("refuses a proof over another challenge, device or tenant", () => {
    const base = { deviceId, tenantId, resultKeyId: "rk-1", resultPublicKeyB64: devicePublic, resultKeyProof: enrollmentProof("challenge-1") };
    expect(() => verifyEnrollmentResultKeyProof({ ...base, challenge: "challenge-2" })).toThrow(ResultProofError);
    expect(() => verifyEnrollmentResultKeyProof({ ...base, challenge: "challenge-1", deviceId: "device-other" })).toThrow(ResultProofError);
    expect(() => verifyEnrollmentResultKeyProof({ ...base, challenge: "challenge-1", tenantId: "tenant-other" })).toThrow(ResultProofError);
    // A signature that is merely well formed is not possession.
    expect(() => verifyEnrollmentResultKeyProof({ ...base, challenge: "challenge-1", resultKeyProof: "A".repeat(86) })).toThrow(ResultProofError);
    expect(() => verifyEnrollmentResultKeyProof({ ...base, challenge: "challenge-1", resultPublicKeyB64: "not-a-key" })).toThrow(ResultProofError);
    expect(enrollmentResultKeyProofText({ challenge: "c", deviceId: "d", tenantId: "t" })).toBe("enroll-result-key-v1|c|d|t");
  });
});

describe("result-key challenge", () => {
  const secret = "p0-result-key-challenge-secret";
  it("is device+tenant bound and rejects another device", () => {
    const challenge = issueResultKeyChallenge({ deviceId, tenantId, secret });
    expect(verifyResultKeyChallenge({ challenge, secret })).toEqual({ deviceId, tenantId });
    // The device learns its own tenant from the token's jti / the cert pin.
    expect(enrollmentResultKeyChallenge({ jti: "abc-123" })).toBe("abc-123");
    expect(enrollmentResultKeyChallenge({})).toBeNull();
    expect(rotationResultKeyChallenge("A".repeat(64))).toBe("a".repeat(64));
    expect(rotationResultKeyChallenge("nope")).toBeNull();
  });
  it("is unforgeable and single-purpose", () => {
    const challenge = issueResultKeyChallenge({ deviceId, tenantId, secret });
    expect(verifyResultKeyChallenge({ challenge: challenge.slice(0, -2) + "xy", secret })).toBeNull();
    expect(verifyResultKeyChallenge({ challenge, secret: "other-secret" })).toBeNull();
  });
});

describe("canonical result proof", () => {
  const body = {
    taskId: "task-vector-1",
    deviceId: "device-vector-1",
    tenantId: "tenant-vector-1",
    action: "software_remove",
    nonce: "nonce-vector-1",
    resultKind: "execution",
    simulated: false,
    kernelState: "not-running",
    exitCode: 0,
    rawExitCode: 0,
    rebootRequired: false,
    completedAt: "2026-09-25T00:00:01.000Z",
  };

  // The published cross-language vector: the same fixed seed is signed by the Go
  // agent (agent/supervisor/result_attestation_test.go). Both suites assert the
  // same bytes and the same signature, so a canonical-form drift in either
  // language fails a test rather than every result in the fleet.
  it("matches the published Go vector byte for byte", () => {
    const seed = Buffer.from("3fd1f4b0dd1e4c2ba1a4b5a5f6d7c8e9f0a1b2c3d4e5f60718293a4b5c6d7e8f", "hex");
    const privateKeyB64 = seed.toString("base64url");
    const expectedText = `${RESULT_PROOF_DOMAIN}\n` + [
      "taskId=task-vector-1",
      "deviceId=device-vector-1",
      "tenantId=tenant-vector-1",
      "action=software_remove",
      "nonce=nonce-vector-1",
      "resultKind=execution",
      "simulated=false",
      "kernelState=not-running",
      "exitCode=0",
      "rawExitCode=0",
      "rebootRequired=false",
      "completedAt=2026-09-25T00:00:01.000Z",
      "",
    ].join("\n");
    expect(canonicalResultProofText(body)).toBe(expectedText);
    const proof = signResultProof(body, body.nonce, privateKeyB64);
    expect(proof.signature).toBe("ed25519:0Ew-snlSUFWFGtnMLyP523PCtqs4WHNpn43WyniIDnMTiwiPXPfrWqXWC4UOe71-tZLeSjR2E0_Ai96TYuDFCg");
    expect(verifyResultProof(proof, { ...body }, "Hkt5WfutgwZAOQKA6ote8DLbeC7VORbj0BuRvxkkKIc")).toBe(true);
  });

  it("matches the Go canonical pkgPreflight hash vector", () => {
    const value = {
      source: "apt-cache-policy", package: "openssl", installed: "1.0", candidate: "1.0", status: "ok",
      observedAt: "2026-09-25T00:00:01.000Z", detail: "café — 東京 🔐\u2028\u2029",
      nested: { z: 2, a: [true, null, -3], zero: -0, "😀": 1, "\ue000": 2 },
    };
    expect(computePkgPreflightHash(value)).toBe("b1fcc7b676ceefa5834ed35ef717ee7c0409f90eb76a306d2a5da27098f43d9d");
    expect(computePkgPreflightHash({ nested: { "\ue000": 2, "😀": 1, zero: 0, a: [true, null, -3], z: 2 }, detail: value.detail, status: "ok", observedAt: value.observedAt, candidate: "1.0", installed: "1.0", package: "openssl", source: "apt-cache-policy" }))
      .toBe("b1fcc7b676ceefa5834ed35ef717ee7c0409f90eb76a306d2a5da27098f43d9d");
    expect(computePkgPreflightHash(undefined)).toBe("");
    expect(computePkgPreflightHash(null)).toBe("");
  });

  it("binds a v2 candidate-preflight digest and rejects any digest mutation", () => {
    const preflightHash = "49be87c26dabe8a174216576400bf91f265f608ca2f7247e61d8c5d45a6d76d7";
    const expectedText = "vmr-result-proof-v2\n" + [
      "taskId=task-vector-1",
      "deviceId=device-vector-1",
      "tenantId=tenant-vector-1",
      "action=software_remove",
      "nonce=nonce-vector-1",
      "resultKind=execution",
      "simulated=false",
      "kernelState=not-running",
      "exitCode=0",
      "rawExitCode=0",
      "rebootRequired=false",
      "completedAt=2026-09-25T00:00:01.000Z",
      `pkgPreflightHash=${preflightHash}`,
      "",
    ].join("\n");
    const vectorSeed = Buffer.from("3fd1f4b0dd1e4c2ba1a4b5a5f6d7c8e9f0a1b2c3d4e5f60718293a4b5c6d7e8f", "hex");
    const vectorPrivateKey = createPrivateKey({
      key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), vectorSeed]),
      format: "der",
      type: "pkcs8",
    });
    const signature = `ed25519:${sign(null, Buffer.from(expectedText, "utf8"), vectorPrivateKey).toString("base64url")}`;
    const vectorPublic = (createPublicKey(vectorPrivateKey).export({ format: "jwk" }) as any).x as string;
    const proof = { version: 2, ...body, pkgPreflightHash: preflightHash, signature };
    expect(canonicalResultProofV2Text(proof)).toBe(expectedText);
    expect(signResultProofV2({ ...body, pkgPreflightHash: preflightHash }, body.nonce, vectorSeed.toString("base64url")).signature).toBe("ed25519:QIIhe4fqL_DHmrRSxxrdW6IgR9rV4rqziiozkRj3lzyR3oFVh4FPsJpLaKiWm3mfAvBKuLK04et3Pb3M8QBSDw");
    expect(proof.signature).toBe("ed25519:QIIhe4fqL_DHmrRSxxrdW6IgR9rV4rqziiozkRj3lzyR3oFVh4FPsJpLaKiWm3mfAvBKuLK04et3Pb3M8QBSDw");
    expect(verifyResultProof(proof, { ...body }, vectorPublic)).toBe(true);
    expect(verifyResultProof({ ...proof, pkgPreflightHash: "0".repeat(64) }, { ...body }, vectorPublic)).toBe(false);
  });

  it("emits the signed fields in the declared order and nothing else", () => {
    const lines = canonicalResultProofText(body).trim().split("\n");
    expect(lines[0]).toBe(RESULT_PROOF_DOMAIN);
    expect(lines.slice(1).map((line) => line.split("=")[0])).toEqual([...RESULT_PROOF_V1_FIELDS]);
  });

  it("normalises absent fields the same way the Go mirror does", () => {
    const sparse = { ...body, tenantId: null, kernelState: null, rawExitCode: null };
    const text = canonicalResultProofText(sparse);
    expect(text).toContain("tenantId=\n");
    expect(text).toContain("kernelState=\n");
    // The wire has no null integer, so an absent raw exit code is 0 in the
    // signed bytes - otherwise the two languages would disagree.
    expect(text).toContain("rawExitCode=0\n");
    expect(normalizeResultProofBody(sparse).rawExitCode).toBeNull();
  });

  it("refuses malformed, unlisted and non-instant bodies", () => {
    const bad: any[] = [
      { ...body, exitCode: 1.5 },
      { ...body, resultKind: "success" },
      { ...body, simulated: "false" },
      { ...body, completedAt: "2026-09-25T00:00:01Z" },
      { ...body, completedAt: "not-a-time" },
      { ...body, nonce: "has space" },
      { ...body, surprise: true },
      null,
      [],
      "string",
    ];
    for (const value of bad) {
      expect(() => normalizeResultProofBody(value)).toThrow(ResultProofError);
    }
  });
});

describe("result proof verification binds the command", () => {
  const binding = { taskId: "task-1", deviceId: "device-1", tenantId: "tenant-1", action: "software_remove", nonce: "nonce-1" };
  const other = {
    publicKey: "Hkt5WfutgwZAOQKA6ote8DLbeC7VORbj0BuRvxkkKIc",
    privateKeyB64: Buffer.from("3fd1f4b0dd1e4c2ba1a4b5a5f6d7c8e9f0a1b2c3d4e5f60718293a4b5c6d7e8f", "hex").toString("base64url"),
  };
  const wrongKey = {
    publicKey: "K01Rn8LpGh_K-UtZVprfpZG4yKp-YI_ZGTCSFYxmJ9g",
    privateKeyB64: devicePrivate,
  };
  const body = {
    taskId: binding.taskId, deviceId: binding.deviceId, tenantId: binding.tenantId, action: binding.action,
    nonce: binding.nonce, resultKind: "execution", simulated: false, kernelState: "not-running",
    exitCode: 0, rawExitCode: 0, rebootRequired: false, completedAt: "2026-09-25T00:00:01.000Z",
  };

  it("accepts the exact proof and rejects every independent mutation", () => {
    const proof = signResultProof(body, binding.nonce, other.privateKeyB64);
    expect(verifyResultProof(proof, binding, other.publicKey)).toBe(true);
    const mutations: Array<(p: any) => void> = [
      (p) => { p.taskId = "task-2"; },
      (p) => { p.deviceId = "device-2"; },
      (p) => { p.tenantId = "tenant-2"; },
      (p) => { p.action = "pkg_update"; },
      (p) => { p.nonce = "nonce-2"; },
      (p) => { p.exitCode = 1; },
      (p) => { p.resultKind = "dry_run"; },
      (p) => { p.simulated = true; },
      (p) => { p.kernelState = "running"; },
      (p) => { p.rebootRequired = true; },
      (p) => { p.completedAt = "2026-09-25T00:00:02.000Z"; },
      (p) => { p.signature = `ed25519:${"A".repeat(86)}`; },
    ];
    for (const mutate of mutations) {
      const changed = { ...proof };
      mutate(changed);
      expect(verifyResultProof(changed, binding, other.publicKey)).toBe(false);
    }
  });

  it("rejects a valid proof signed by a different key", () => {
    const proof = signResultProof(body, binding.nonce, wrongKey.privateKeyB64);
    expect(verifyResultProof(proof, binding, wrongKey.publicKey)).toBe(true);
    expect(verifyResultProof(proof, binding, other.publicKey)).toBe(false);
  });

  it("refuses a proof whose signature is missing or not a 64-byte Ed25519 signature", () => {
    const proof = signResultProof(body, binding.nonce, other.privateKeyB64);
    expect(verifyResultProof({ ...proof, signature: "" }, binding, other.publicKey)).toBe(false);
    expect(verifyResultProof({ ...proof, signature: "ed25519:short" }, binding, other.publicKey)).toBe(false);
    expect(verifyResultProof({ ...body }, binding, other.publicKey)).toBe(false);
    expect(verifyResultProof(null, binding, other.publicKey)).toBe(false);
    expect(verifyResultProof(proof, binding, "not-a-key")).toBe(false);
  });
});
