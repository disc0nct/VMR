import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { networkInterfaces, tmpdir } from "node:os";
import { join } from "node:path";
import { createServer, type Server } from "node:http";
import { createHash, createPrivateKey, generateKeyPairSync, randomUUID, sign } from "node:crypto";
import request from "supertest";
import { app } from "../src/main.js";
import { prisma } from "../src/lib/prisma.js";
import { signCommandEnvelope, verifyCommandEnvelope } from "../src/lib/command-envelope.js";
import { signResultProof, verifyResultProof, issueResultKeyChallenge } from "../src/lib/result-proof.js";
import { signArtifactManifest } from "../src/lib/artifact-manifest.js";
import { registerDeviceResultKey, issueCommandEnvelope } from "../src/lib/command-store.js";
import { getEnrollSecret } from "../src/lib/vault.js";
import { __setCommandKeyForTests, __clearTrustMaterialForTests } from "../src/lib/pki.js";

/**
 * P0 hostile-probe gate - the executable campaign contract.
 *
 * Every probe below runs the REAL production path: the real Express app, the
 * real command store, the real signature verifiers, and a real loopback HTTP
 * service for the installer/manifest origin. There is no stub of the thing
 * under test and no TypeScript stand-in for the Go kernel mutator - that seam
 * (TestKernelPurgeRefusesUnknownRunningState and friends in
 * agent/supervisor/kernel_state_contract_test.go) owns the mutator decision,
 * and the 422 case here asserts only the server's response to a claim.
 *
 * Two deliberate deviations from the plan's sketch, both forced by the shipped
 * implementation and neither weakening what is asserted:
 *
 *  1. NO frozen clock. The sketch pinned 2026-09-25T00:00:00Z; every nonce this
 *     file mints expires five minutes after that, so the moment real time passes
 *     the fixture the "valid result" probe would expire with it. Instants are
 *     derived from the real clock instead, and the DEVICE_AGENT_CERT_TTL keeps
 *     the device cert from expiring mid-run.
 *  2. Specific refusal codes instead of one blanket 401. The command store
 *     answers the EXACT reason a proof was rejected (RESULT_PROOF_REQUIRED,
 *     COMMAND_RESULT_PROOF_INVALID, COMMAND_RESULT_CONFLICT,
 *     COMMAND_RESERVATION_EXPIRED, ...) and result-attestation.test.ts pins those
 *     codes. Collapsing them into a single RESULT_ATTESTATION_INVALID would
 *     weaken an existing contract, so each probe asserts its own code plus the
 *     invariants that matter: the status class, no state change, and no receipt.
 *     The exact-body contracts the implementation DOES honor (400
 *     BOOTSTRAP_ORIGIN_CONFLICT, 422 ARTIFACT_SIGNATURE_INVALID, 422
 *     KERNEL_STATE_UNKNOWN) are asserted with toEqual.
 *
 * The cross-origin redirect probe is not here on purpose: it is a property of
 * the Go production transport and is proven by
 * TestCrossOriginRedirectNeverLeaksIdentityOrBody with two loopback httptest
 * servers, where the privileged request actually is.
 */

// Real matching Ed25519 fixtures from the plan. Tests only - never trust material.
function fixtureHost(): string {
  for (const addresses of Object.values(networkInterfaces())) {
    const ipv4 = (addresses || []).find((a) => a && a.family === "IPv4" && !a.internal);
    if (ipv4) return ipv4.address;
  }
  throw new Error("no non-loopback local address available for the manifest fixture");
}

const SERVER_PRIVATE_KEY_B64 = "auxpTW1kpnWTDgBAw0HWjMj3vxef8iHuWmjfrlB4RUY";
const SERVER_PUBLIC_KEY_B64 = "FIrj6K8kYE_GRsZYe-WeDJVOCe2uOUVwz4sQdyFZB0M";
const DEVICE_PUBLIC_KEY_B64 = "K01Rn8LpGh_K-UtZVprfpZG4yKp-YI_ZGTCSFYxmJ9g";
const DEVICE_PRIVATE_KEY_B64 = "G9M5NzlJr91_7o3I7MalaZQVY-8KB_dUI2wl3N4ZTao";

const FINGERPRINT = "p0-probe-fingerprint";
const ARTIFACT_FILE = "vmr-agent-linux-amd64";
const ARTIFACT_BYTES = "p0-agent-bytes";
const DEVICE_AGENT_CERT_TTL_MS = 3_600_000;
const DELIVERY_TTL_MS = 300_000;
const KERNEL_PURGE_PACKAGE = "linux-image-5.15.0-139-generic";

const ids: Record<string, string> = {};
const cases: Record<string, { taskId: string; nonce: string; envelope: any }> = {};
let root = "";
let fixture: Server | undefined;
let fixtureUrl = "";
type FixtureMode = "valid" | "sha256" | "sizeBytes" | "origin" | "keyId" | "signature";
let fixtureMode: FixtureMode = "valid";
let fixtureHits = 0;

const originalEnv: Record<string, string | undefined> = {
  VMR_PUBLIC_URL: process.env.VMR_PUBLIC_URL,
  NODE_ENV: process.env.NODE_ENV,
  VMR_P0_PROBE_ROOT: process.env.VMR_P0_PROBE_ROOT,
};

function sha256(value: string): string {
  return createHash("sha256").update(value).digest("hex");
}

function deviceKeyObject() {
  return createPrivateKey({ key: { kty: "OKP", crv: "Ed25519", x: DEVICE_PUBLIC_KEY_B64, d: DEVICE_PRIVATE_KEY_B64 }, format: "jwk" });
}

function foreignDeviceKey() {
  return (generateKeyPairSync("ed25519").privateKey.export({ format: "jwk" }) as any).d as string;
}

/** The device's own proof of possession, over the challenge the store issued. */
function enrollmentProof(challenge: string): string {
  return sign(null, Buffer.from(`enroll-result-key-v1|${challenge}|${ids.device}|${ids.tenant}`, "utf8"), deviceKeyObject()).toString("base64url");
}

function validEnvelope(taskId: string, nonce: string) {
  const now = Date.now();
  return signCommandEnvelope(
    {
      version: 1,
      taskId,
      deviceId: ids.device,
      tenantId: ids.tenant,
      action: "software_remove",
      params: { name: KERNEL_PURGE_PACKAGE, purge: true },
      dryRun: false,
      nonce,
      issuedAt: new Date(now).toISOString(),
      expiresAt: new Date(now + DELIVERY_TTL_MS).toISOString(),
      artifacts: [],
    },
    SERVER_PRIVATE_KEY_B64,
  );
}

function resultFor(taskId: string, nonce: string, kernelState: string | null = "not-running") {
  return {
    taskId,
    deviceId: ids.device,
    tenantId: ids.tenant,
    action: "software_remove",
    nonce,
    resultKind: "execution",
    simulated: false,
    kernelState,
    exitCode: 0,
    rawExitCode: 0,
    rebootRequired: false,
    completedAt: new Date().toISOString().replace(/(\.\d{3})\d*$/, "$1"),
  };
}

function signedResult(result: Record<string, any>, privateKeyB64: string = DEVICE_PRIVATE_KEY_B64): any {
  return signResultProof(result as any, String(result.nonce), privateKeyB64);
}

function postResult(taskId: string, result: Record<string, any>, signature: any) {
  return request(app)
    .post(`/api/v1/remediations/${taskId}/result`)
    .set("X-VMR-Cert-Fingerprint", FINGERPRINT)
    .send({ exitCode: 0, stdout: "p0 probe", preHash: "sha256:pre", postHash: "sha256:post", resultKind: "execution", simulated: false, nonce: result.nonce, resultProof: signature });
}

function manifestFor(mode: FixtureMode) {
  const manifest = signArtifactManifest(
    { origin: fixtureUrl, file: ARTIFACT_FILE, sizeBytes: Buffer.byteLength(ARTIFACT_BYTES), sha256: sha256(ARTIFACT_BYTES), keyId: "p0-test-key" },
    SERVER_PRIVATE_KEY_B64,
  ) as any;
  // One independent mutation at a time: the digest, the size, the origin, the
  // key id, or the signature itself.
  if (mode === "sha256") manifest.sha256 = "b".repeat(64);
  if (mode === "sizeBytes") manifest.sizeBytes = manifest.sizeBytes + 1;
  if (mode === "origin") manifest.origin = "https://attacker.example";
  if (mode === "keyId") manifest.keyId = "p0-other-key";
  if (mode === "signature") manifest.signature = `ed25519:${"A".repeat(86)}`;
  return manifest;
}

/**
 * The PERSISTED row shape, exactly as command-store writes it.
 *
 * This fixture used to store `JSON.stringify(envelope)` - the full WIRE form,
 * including the plaintext nonce, with no nonceHash and no dispatchable flag.
 * That is not the shape production writes, so it was not testing what it
 * claimed to: the nonce-redaction invariant (a stored row must never contain
 * the plaintext wire nonce) was untested, and a `dispatchable: false` check
 * would have failed on this fixture rather than on a real bug. Mirroring
 * canonicalPersistedEnvelopeJson means these probes now exercise the actual
 * persistence contract.
 */
function persistedEnvelopeJson(wire: any, nonceHash: string): string {
  const redacted: Record<string, unknown> = {};
  // Sorted keys, nonce removed and replaced by its digest, dispatchable false -
  // canonicalPersistedEnvelopeJson's exact projection.
  for (const key of Object.keys(wire).sort()) {
    if (key === "nonce") continue;
    redacted[key] = wire[key];
  }
  redacted.nonceHash = nonceHash;
  redacted.dispatchable = false;
  return JSON.stringify(redacted);
}

/**
 * One live command: a real task row, a real ready nonce attempt, and the exact
 * signed envelope the device would have received. The nonce row is the ONLY
 * thing that makes a result acceptable, so each probe mints its own.
 */
async function createCase(name: string, ttlMs = DELIVERY_TTL_MS): Promise<{ taskId: string; nonce: string; envelope: any }> {
  const taskId = `p0-${name}-${randomUUID()}`;
  const nonce = `nonce-${name}-${randomUUID()}`;
  const envelope = validEnvelope(taskId, nonce);
  const nonceHash = sha256(nonce);
  const now = new Date();
  await prisma.remediationTask.create({
    data: {
      id: taskId,
      tenantId: ids.tenant,
      deviceId: ids.device,
      action: "software_remove",
      paramsJson: JSON.stringify({ name: KERNEL_PURGE_PACKAGE, purge: true }),
      payloadHash: envelope.payloadHash,
      signature: envelope.signature,
      status: "dispatched",
    } as any,
  });
  await prisma.commandNonce.create({
    data: {
      taskId,
      deviceId: ids.device,
      tenantId: ids.tenant,
      action: "software_remove",
      nonceHash,
      // sha256 over the WIRE bytes, which is what commitSignedEnvelope stores -
      // not the body's payloadHash.
      envelopeHash: sha256(JSON.stringify(envelope)),
      // The redacted, non-dispatchable projection. No plaintext nonce.
      envelopeJson: persistedEnvelopeJson(envelope, nonceHash),
      dryRun: false,
      attempt: 1,
      state: "ready",
      claimToken: randomUUID(),
      issuedAt: now,
      expiresAt: new Date(now.getTime() + ttlMs),
      envelopePersistedAt: now,
    } as any,
  });
  cases[name] = { taskId, nonce, envelope };
  return cases[name];
}

beforeAll(async () => {
  // Runs AFTER vitest globalSetup, which copies dev.db to the throwaway test
  // database and points DATABASE_URL at it. Never abort on a parent URL.
  const dbUrl = String(process.env.DATABASE_URL || "");
  expect(dbUrl, "vitest must run against an isolated test database").toMatch(/\.db$/);
  expect(dbUrl).not.toMatch(/dev\.db/);
  expect(dbUrl).toContain("test");

  root = await mkdtemp(join(tmpdir(), "vmr-p0-probe-"));
  await writeFile(join(root, ARTIFACT_FILE), ARTIFACT_BYTES);
  fixture = createServer((req, res) => {
    fixtureHits += 1;
    if (req.url === "/health") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true }));
      return;
    }
    if (req.url === "/manifest") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify(manifestFor(fixtureMode)));
      return;
    }
    res.writeHead(404);
    res.end();
  });
  const host = fixtureHost();
  await new Promise<void>((resolve, reject) => {
    fixture!.once("error", reject);
    fixture!.listen(0, host, resolve);
  });
  const address = fixture.address();
  if (!address || typeof address === "string") throw new Error("probe fixture did not bind");
  fixtureUrl = `http://${host}:${address.port}`;

  __setCommandKeyForTests(SERVER_PUBLIC_KEY_B64, SERVER_PRIVATE_KEY_B64, "p0-test-key");
  process.env.VMR_P0_PROBE_ROOT = root;
  process.env.VMR_PUBLIC_URL = fixtureUrl;
  process.env.NODE_ENV = "test";

  const tenant: any = await prisma.tenant.create({ data: { id: (ids.tenant = `p0-tenant-${randomUUID()}`), name: "p0 hostile probe" } as any });
  const device: any = await prisma.device.create({
    data: {
      id: (ids.device = `p0-device-${randomUUID()}`),
      tenantId: tenant.id,
      hostname: "p0-probe-host",
      os: "Linux",
      osVersion: "22.04",
      arch: "x86_64",
      certFingerprint: FINGERPRINT,
    } as any,
  });
  // The REAL enrollment path (challenge -> proof -> store), not a hand-inserted
  // row: a result key the platform never vouched for is not proof.
  const challenge = issueResultKeyChallenge({ deviceId: device.id, tenantId: String(tenant.id), secret: getEnrollSecret() });
  const registered = await registerDeviceResultKey({
    deviceId: device.id,
    tenantId: String(tenant.id),
    challenge,
    resultKeyId: "p0-device-key",
    resultPublicKeyB64: DEVICE_PUBLIC_KEY_B64,
    resultKeyProof: enrollmentProof(challenge),
  });
  expect(registered.fingerprint).toBeTruthy();
  expect(registered).not.toHaveProperty("resultPrivateKey");
  await prisma.agent.create({
    data: { id: (ids.agent = `p0-agent-${randomUUID()}`), deviceId: device.id, version: "p0-test", status: "online", lastHeartbeat: new Date(), certExpiry: new Date(Date.now() + DEVICE_AGENT_CERT_TTL_MS) } as any,
  });

  for (const name of ["valid", "replay", "forged", "wrongKey", "wrongTask", "wrongNonce", "expired", "kernel"]) {
    await createCase(name, name === "expired" ? -1_000 : DELIVERY_TTL_MS);
  }
  // A second, independent delivery: the envelope launder test needs a live
  // command it must NOT be able to answer.
  const foreign = await issueCommandEnvelope({
    persistence: "delivery",
    taskId: cases.valid.taskId,
    deviceId: ids.device,
    tenantId: ids.tenant,
    action: "software_remove",
    dryRun: false,
    params: { name: KERNEL_PURGE_PACKAGE, purge: true },
    artifacts: [],
  });
  cases.foreign = { taskId: cases.valid.taskId, nonce: foreign.envelope.nonce, envelope: foreign.envelope };
});

afterAll(async () => {
  for (const c of Object.values(cases)) {
    await prisma.commandResultReceipt.deleteMany({ where: { taskId: c.taskId } });
    await prisma.commandNonce.deleteMany({ where: { taskId: c.taskId } });
  }
  await prisma.remediationTask.deleteMany({ where: { id: { in: Object.values(cases).map((c) => c.taskId) } } });
  if (ids.device) await prisma.deviceResultKey.deleteMany({ where: { deviceId: ids.device } });
  if (ids.agent) await prisma.agent.deleteMany({ where: { id: ids.agent } });
  if (ids.device) await prisma.device.deleteMany({ where: { id: ids.device } });
  if (ids.tenant) await prisma.tenant.deleteMany({ where: { id: ids.tenant } });
  __clearTrustMaterialForTests();
  if (fixture) await new Promise<void>((resolve) => fixture!.close(() => resolve()));
  if (root) await rm(root, { recursive: true, force: true });
  for (const [key, value] of Object.entries(originalEnv)) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
});

/** Everything a refused result must leave untouched. */
async function snapshot(taskId: string) {
  const task: any = await prisma.remediationTask.findUnique({ where: { id: taskId } });
  return {
    status: String(task?.status),
    resultJson: JSON.stringify(task?.resultJson ?? null),
    receipts: await prisma.commandResultReceipt.count({ where: { taskId } }),
    unconsumedNonces: await prisma.commandNonce.count({ where: { taskId, consumedAt: null } }),
  };
}

describe("P0 hostile HTTP probes", () => {
  it("rejects a foreign installer origin through the real install endpoint", async () => {
    const previousUrl = process.env.VMR_PUBLIC_URL;
    const previousEnv = process.env.NODE_ENV;
    process.env.NODE_ENV = "production";
    process.env.VMR_PUBLIC_URL = "https://vmr.example";
    try {
      const res = await request(app).get("/api/v1/agent/install.sh").query({ serverUrl: "https://attacker.example/evil" });
      expect(res.status).toBe(400);
      expect(res.body).toEqual({ error: "bootstrap origin is operator-configured", code: "BOOTSTRAP_ORIGIN_CONFLICT" });
      expect(res.text).not.toContain("attacker.example");
    } finally {
      process.env.VMR_PUBLIC_URL = previousUrl;
      process.env.NODE_ENV = previousEnv;
    }
  });

  it("uses the real manifest endpoint, installer, and loopback origin fixture", async () => {
    const health = await fetch(`${fixtureUrl}/health`);
    expect(health.status).toBe(200);
    expect(await health.json()).toMatchObject({ ok: true });

    const manifest = await request(app).get("/api/v1/agent/install-manifest").query({ artifact: ARTIFACT_FILE });
    expect(manifest.status).toBe(200);
    expect(manifest.body).toMatchObject({ origin: fixtureUrl, file: ARTIFACT_FILE, keyId: "p0-test-key" });
    expect(manifest.body.sha256).toBe(sha256(ARTIFACT_BYTES));

    const install = await request(app).get("/api/v1/agent/install.sh").query({ manifestUrl: `${fixtureUrl}/manifest` });
    expect(install.status).toBe(200);
    expect(install.text).toContain(`${fixtureUrl}/manifest`);
    expect(install.text).toContain(String(manifest.body.keyFingerprint));
    expect(install.text).not.toContain("attacker.example");

    // A manifest served from a foreign origin never reaches the pinned fetcher.
    const foreign = await request(app).get("/api/v1/agent/install.sh").query({ manifestUrl: "https://attacker.example/manifest" });
    expect(foreign.status).toBe(422);
    expect(foreign.body).toEqual({ error: "artifact verification failed", code: "ARTIFACT_SIGNATURE_INVALID" });
  });

  it("returns the exact artifact verification error for a tampered manifest from the loopback server", async () => {
    fixtureMode = "sha256";
    try {
      const before = fixtureHits;
      const res = await request(app).get("/api/v1/agent/install.sh").query({ manifestUrl: `${fixtureUrl}/manifest` });
      expect(res.status).toBe(422);
      expect(res.body).toEqual({ error: "artifact verification failed", code: "ARTIFACT_SIGNATURE_INVALID" });
      // The manifest WAS fetched and then refused: the failure is verification,
      // not a request that never happened.
      expect(fixtureHits).toBeGreaterThan(before);
    } finally {
      fixtureMode = "valid";
    }
  });

  for (const mode of ["sizeBytes", "origin", "keyId", "signature"] as const) {
    it(`refuses a signed manifest whose ${mode} was changed after signing`, async () => {
      fixtureMode = mode;
      try {
        const res = await request(app).get("/api/v1/agent/install.sh").query({ manifestUrl: `${fixtureUrl}/manifest` });
        expect(res.status, `${mode} answer: ${JSON.stringify(res.body)}`).toBe(422);
        expect(res.body).toEqual({ error: "artifact verification failed", code: "ARTIFACT_SIGNATURE_INVALID" });
      } finally {
        fixtureMode = "valid";
      }
    });
  }

  it("rejects an independently mutated envelope and accepts the delivered one", () => {
    const mutated = structuredClone(cases.valid.envelope);
    mutated.params.name = "linux-image-9.9.9-1-generic";
    expect(verifyCommandEnvelope(mutated, SERVER_PUBLIC_KEY_B64)).toBe(false);
    expect(verifyCommandEnvelope(cases.valid.envelope, SERVER_PUBLIC_KEY_B64)).toBe(true);
    // A second, independently issued delivery is signed for its OWN nonce and
    // cannot be re-pointed at the first one.
    expect(cases.foreign.envelope.nonce).not.toBe(cases.valid.nonce);
    const repointed = structuredClone(cases.foreign.envelope);
    repointed.nonce = cases.valid.nonce;
    expect(verifyCommandEnvelope(repointed, SERVER_PUBLIC_KEY_B64)).toBe(false);
  });

  it.each([
    ["forged", 401, /PROOF|CONFLICT/],
    ["wrongKey", 401, /PROOF|CONFLICT/],
    ["wrongTask", 401, /PROOF|CONFLICT/],
    ["wrongNonce", 409, /UNKNOWN_NONCE|CONFLICT|PROOF/],
    ["expired", 409, /EXPIRED/],
  ] as const)("rejects the %s result without changing task state or minting a receipt", async (kind, status, code) => {
    const row = cases[kind];
    const before = await snapshot(row.taskId);
    let result = resultFor(row.taskId, row.nonce);
    let signature: any = signedResult(result);
    if (kind === "forged") signature = { ...signature, signature: `ed25519:${"A".repeat(86)}` };
    if (kind === "wrongKey") signature = signedResult(result, foreignDeviceKey());
    if (kind === "wrongTask") {
      result = resultFor(cases.valid.taskId, row.nonce);
      signature = signedResult(result);
    }
    if (kind === "wrongNonce") {
      result = resultFor(row.taskId, "nonce-never-issued");
      signature = signedResult(result);
    }
    const res = await postResult(row.taskId, result, signature);
    expect(res.status, `${kind} answer: ${JSON.stringify(res.body)}`).toBe(status);
    expect(String(res.body?.code || "")).toMatch(code);
    expect(await snapshot(row.taskId)).toEqual(before);
  });

  it("stores the redacted, non-dispatchable projection and never the wire nonce", async () => {
    // The nonce-redaction invariant, asserted against the REAL row shape. This
    // was previously untested: the fixture stored the full wire envelope
    // including the plaintext nonce, so any redaction bug would have been
    // invisible here.
    for (const name of ["valid", "replay", "forged", "expired"] as const) {
      const row = cases[name];
      const attempt: any = await prisma.commandNonce.findFirst({ where: { taskId: row.taskId } });
      expect(attempt, name).toBeTruthy();
      const stored = String(attempt.envelopeJson);
      expect(stored, `${name}: the persisted row must not contain the plaintext wire nonce`).not.toContain(row.nonce);
      // The digest is there instead, and the row is explicitly non-dispatchable.
      expect(stored, name).toContain(sha256(row.nonce));
      expect(JSON.parse(stored).dispatchable, name).toBe(false);
      // A non-dispatchable projection has no `nonce` key at all, so a
      // re-delivery cannot replay the stored value; it must mint a fresh one.
      expect(Object.prototype.hasOwnProperty.call(JSON.parse(stored), "nonce"), name).toBe(false);
      // The signed body is intact, so the row remains auditable.
      expect(JSON.parse(stored).payloadHash, name).toBe(row.envelope.payloadHash);
      expect(JSON.parse(stored).signature, name).toBe(row.envelope.signature);
    }
  });

  it("accepts exactly one device-signed result and refuses its replay", async () => {
    const row = cases.replay;
    const result = resultFor(row.taskId, row.nonce);
    const proof = signedResult(result);
    // The proof is genuine for THIS delivery before it is ever posted.
    expect(verifyResultProof(proof, row.envelope, DEVICE_PUBLIC_KEY_B64)).toBe(true);

    const first = await postResult(row.taskId, result, proof);
    expect(first.status).toBe(200);
    expect(first.body.task.status).toBe("success");
    expect(first.body.task.resultJson.attestation).toBe("device");
    const receipt: any = await prisma.commandResultReceipt.findFirst({ where: { taskId: row.taskId } });
    expect(receipt).toBeTruthy();
    expect(receipt.kernelState).toBe("not-running");
    expect(receipt.signature).toMatch(/^ed25519:/);
    // The wire nonce itself is never persisted: only its hash.
    expect(receipt.nonceHash).toMatch(/^[0-9a-f]{64}$/);
    expect(JSON.stringify(receipt)).not.toContain(row.nonce);

    const after = await snapshot(row.taskId);
    const replay = await postResult(row.taskId, result, proof);
    expect(replay.status).toBe(409);
    expect(replay.body.code).toBe("RESULT_REPLAY");
    expect(replay.body.receiptId).toBe(receipt.id);
    expect(await snapshot(row.taskId)).toEqual(after);
    expect(await prisma.commandResultReceipt.count({ where: { taskId: row.taskId } })).toBe(1);
  });

  it("returns the exact unknown-kernel contract and records no fix", async () => {
    const row = cases.kernel;
    const before = await snapshot(row.taskId);
    const result = resultFor(row.taskId, row.nonce, "unknown");
    const res = await postResult(row.taskId, result, signedResult(result));
    expect(res.status).toBe(422);
    expect(res.body).toEqual({ error: "kernel state is unknown; purge refused", code: "KERNEL_STATE_UNKNOWN" });
    // The refusal precedes the nonce consumption: the device keeps its one
    // shot at that delivery, and no receipt exists for a claim nobody proved.
    expect(await snapshot(row.taskId)).toEqual(before);
    expect(await prisma.commandNonce.count({ where: { taskId: row.taskId, consumedAt: { not: null } } })).toBe(0);
  });

  it("refuses a purge success whose signed state is the running kernel", async () => {
    const row = cases.valid;
    const result = resultFor(row.taskId, row.nonce, "running");
    const res = await postResult(row.taskId, result, signedResult(result));
    expect([409, 422]).toContain(res.status);
    expect(String(res.body?.code || "")).toMatch(/KERNEL_STATE/);
    expect(await prisma.commandResultReceipt.count({ where: { taskId: row.taskId } })).toBe(0);
  });
});
