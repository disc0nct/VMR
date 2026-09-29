/**
 * I3 regression: the server must never manufacture a verification signature.
 *
 * backend/src/modules/report/evidence.ts accepted ANY non-empty caller string as
 * `attestationSig` (no format validation at all), and when the caller supplied
 * none the SERVER signed the hash pair itself with signEvidencePair. So
 * `computedVerified` could be true with ZERO device proof - the exact pattern P0
 * removed from the remediation module and left live in report.
 *
 * Reachable from report/routes.ts (POST /reports/evidence, a caller-supplied
 * string), inventory/routes.ts (two scanner-absence resolvers that ask for
 * verified:true with no proof at all) and remediation/routes.ts (the verify
 * path).
 *
 * The rule enforced here: a `verified` evidence row requires a real,
 * format-validated DEVICE signature. Rows without device proof are recorded as
 * unverified, and the value the server writes instead is a distinct,
 * unmistakably-server marker that no "verified" predicate can be satisfied by.
 */
import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createPrivateKey, generateKeyPairSync, sign } from "node:crypto";
import { prisma, isDbAvailable } from "../../lib/prisma.js";
import { signResultProof, issueResultKeyChallenge } from "../../lib/result-proof.js";
import { registerDeviceResultKey } from "../../lib/command-store.js";
import { getEnrollSecret } from "../../lib/vault.js";
import { randomUUID } from "node:crypto";
import { requireDb } from '../../../tests/require-db.js';

// EVIDENCE_ROOT is read at module load, so it has to be set before evidence.ts
// is imported.
let evidenceRoot = "";

const DEVICE_PUBLIC_KEY_B64 = "K01Rn8LpGh_K-UtZVprfpZG4yKp-YI_ZGTCSFYxmJ9g";
const DEVICE_PRIVATE_KEY_B64 = "G9M5NzlJr91_7o3I7MalaZQVY-8KB_dUI2wl3N4ZTao";
const FOREIGN_PRIVATE_KEY_B64 = (generateKeyPairSync("ed25519").privateKey.export({ format: "jwk" }) as any).d as string;

const uid = () => randomUUID().slice(0, 8);

function deviceKeyObject() {
  return createPrivateKey({ key: { kty: "OKP", crv: "Ed25519", x: DEVICE_PUBLIC_KEY_B64, d: DEVICE_PRIVATE_KEY_B64 }, format: "jwk" });
}

const createdTasks: string[] = [];

/**
 * A REAL command attempt through the ONE canonical producer, so the nonce is one
 * the platform genuinely issued. A device proof is only meaningful against such
 * an attempt: a signature over an arbitrary nonce proves the device signed
 * something, not that it signed a result for a command.
 */
async function issueRecordedAttempt(devId: string, tenant: string, action: string): Promise<{ taskId: string; nonce: string }> {
  const { issueCommandEnvelope } = await import("../../lib/command-store.js");
  const task: any = await prisma.remediationTask.create({
    data: { tenantId: tenant, deviceId: devId, action, paramsJson: JSON.stringify({ pkg: "x" }), payloadHash: "pending", signature: "pending", status: "pending_approval" } as any,
  });
  createdTasks.push(String(task.id));
  const issued: any = await issueCommandEnvelope({
    persistence: "task-attempt",
    taskId: String(task.id),
    deviceId: devId,
    tenantId: tenant,
    action,
    dryRun: false,
    params: { pkg: "x" },
    artifacts: [],
  });
  return { taskId: String(task.id), nonce: issued.envelope.nonce };
}

async function readDiff(findingId: string, deviceId: string): Promise<any> {
  return JSON.parse(readFileSync(join(evidenceRoot, deviceId, findingId, "diff.json"), "utf8"));
}

let storeEvidence: (rec: any) => Promise<{ prePath: string; postPath: string; attestation: string }>;
let getEvidenceDiff: (deviceId: string, findingId: string) => Promise<any | null>;
let serverHashPairAttestation: (preHash: string, postHash: string) => string;
let deviceId = "";
let tenantId = "";
let registeredFingerprint = "";

beforeAll(async () => {
  evidenceRoot = mkdtempSync(join(tmpdir(), "vmr-evidence-proof-"));
  process.env.EVIDENCE_ROOT = evidenceRoot;
  const mod = await import("./evidence.js");
  storeEvidence = mod.storeEvidence as any;
  getEvidenceDiff = mod.getEvidenceDiff;
  serverHashPairAttestation = (mod as any).serverHashPairAttestation;
  expect(typeof serverHashPairAttestation, "evidence.ts must expose a clearly-named server attestation helper").toBe("function");
  expect((mod as any).signEvidencePair, "the old signEvidencePair name must be gone, so no caller can keep using it").toBeUndefined();

    await requireDb('evidence-device-proof');
  // A fresh checkout has no dev.db, so the throwaway test DB is schema-only
  // with no seeded tenant. Create it rather than letting the device INSERT fail
  // on the tenant FK.
  //
  // The id MUST be the canonical 't_default': every route here falls back to
  // that literal when a tenant cannot be resolved, and the suite's JWTs carry
  // tenantId 't_default'. A generated cuid would put the device under one tenant
  // while its queries are scoped to another.
  const existing: any = await prisma.tenant.findFirst({ where: { name: "default" } });
  const tenant: any = existing || await prisma.tenant.create({ data: { id: "t_default", name: "default" } as any });
  tenantId = String(tenant.id);
  deviceId = `dev_evproof_${uid()}`;
  await prisma.device.create({ data: { id: deviceId, tenantId, hostname: "evproof", os: "Linux", osVersion: "22.04", arch: "x64" } as any });
  // The REAL enrollment path, so the result key the verifier trusts is one the
  // platform actually vouched for.
  const challenge = issueResultKeyChallenge({ deviceId, tenantId, secret: getEnrollSecret() });
  const registered = await registerDeviceResultKey({
    deviceId,
    tenantId,
    challenge,
    resultKeyId: "evproof-device-key",
    resultPublicKeyB64: DEVICE_PUBLIC_KEY_B64,
    resultKeyProof: sign(null, Buffer.from(`enroll-result-key-v1|${challenge}|${deviceId}|${tenantId}`, "utf8"), deviceKeyObject()).toString("base64url"),
  });
  registeredFingerprint = String(registered.fingerprint);
  expect(registeredFingerprint).toBeTruthy();
});

afterAll(async () => {
  if (deviceId && (await isDbAvailable())) {
    for (const taskId of createdTasks) {
      await prisma.commandResultReceipt.deleteMany({ where: { taskId } }).catch(() => {});
      await prisma.commandNonce.deleteMany({ where: { taskId } }).catch(() => {});
      await prisma.remediationTask.deleteMany({ where: { id: taskId } }).catch(() => {});
    }
    await prisma.deviceResultKey.deleteMany({ where: { deviceId } }).catch(() => {});
    await prisma.device.deleteMany({ where: { id: deviceId } }).catch(() => {});
    // The `default` tenant is deliberately NOT deleted, even when this file
    // created it. It is SHARED SEED DATA: tests/provision-isolated-db.mjs
    // creates it by name on every run (reserved id cmt_testseed_tenant_1),
    // because every tenant resolver in the app looks the default tenant up BY
    // NAME. A suite that removes it leaves later suites in the same run
    // resolving to a hardcoded 't_default' that does not exist, failing their
    // device INSERT on the tenant FK. Creating it is a no-op; removing it is
    // destructive. See AGENTS.md "Test isolation".
  }
  try { rmSync(evidenceRoot, { recursive: true, force: true }); } catch {}
});

function validProof(taskId: string, nonce: string, action = "pkg_update") {
  return signResultProof(
    {
      taskId,
      deviceId,
      tenantId,
      action,
      nonce,
      resultKind: "execution",
      simulated: false,
      kernelState: null,
      exitCode: 0,
      rawExitCode: 0,
      rebootRequired: false,
      completedAt: new Date().toISOString().replace(/(\.\d{3})\d*$/, "$1"),
    },
    nonce,
    DEVICE_PRIVATE_KEY_B64,
  );
}

function baseRecord(findingId: string, extra: Record<string, unknown> = {}) {
  return {
    deviceId,
    findingId,
    taskId: `task-evproof-${uid()}`,
    // The action the evidence claims. A device proof is only accepted when the
    // record names one, because that is what the proof's action is compared
    // AGAINST - reading the action from the proof would make the check
    // tautological.
    action: "pkg_update",
    preJson: { installed: "1.0.0" },
    postJson: { installed: "2.0.0" },
    preHash: "sha256:pre",
    postHash: "sha256:post",
    createdAt: new Date().toISOString(),
    ...extra,
  };
}

describe("I3: the server's own attestation can never satisfy a verified predicate", () => {
  it("is not an Ed25519 signature and carries a server-specific prefix", () => {
    const sig = serverHashPairAttestation("sha256:pre", "sha256:post");
    // The old helper returned `ed25519:...`, which is indistinguishable from a
    // device signature and is what let a server-signed row pass as verified.
    expect(sig).not.toMatch(/^ed25519:/);
    expect(sig.startsWith("server-attestation:v1:")).toBe(true);
    // It is deterministic for the same hash pair and changes with it, so it
    // remains useful as a tamper-evident marker.
    expect(serverHashPairAttestation("sha256:pre", "sha256:post")).toBe(sig);
    expect(serverHashPairAttestation("sha256:pre", "sha256:other")).not.toBe(sig);
  });

  it("never lets it mark a row verified, even when the caller asks", async () => {
        await requireDb('evidence-device-proof');
    const findingId = `f_evproof_${uid()}`;
    const rec: any = baseRecord(findingId, { verified: true });
    const result = await storeEvidence(rec);
    // The recorded value IS the server's own marker - nothing was invented on
    // the caller's behalf, and it is not a device signature.
    expect(result.attestation).toMatch(/^server-attestation:v1:/);
    const diff = await readDiff(findingId, deviceId);
    expect(diff.verified).toBe(false);
    expect(diff.attestationSig).toBe(result.attestation);
    // An honest, explicit statement of WHY it is unverified.
    expect(diff.verifiedReason).toMatch(/device/i);
  });
});

describe("I3: a caller-supplied garbage signature never produces a verified row", () => {
  it.each([
    ["any non-empty string", "totally-not-a-signature"],
    ["the old ed25519 shape with junk", "ed25519:attacker"],
    ["a plausible-looking base64 blob", `ed25519:${"A".repeat(86)}`],
    ["the historical stub placeholder", "stub_sig_abcd"],
    ["the failure marker", "unsigned"],
    ["a sha256 short hash", "sha256:deadbeef"],
    ["an empty-ish whitespace string", " "],
  ])("records %s as unverified", async (_label, callerSig) => {
    // BE-036: this case returned early when the probe missed, so a caller-supplied
    // signature that DID produce a verified row passed for all seven shapes.
    await requireDb("modules/report/evidence-device-proof.test.ts");
    const findingId = `f_evproof_${uid()}`;
    const result = await storeEvidence(baseRecord(findingId, { verified: true, attestationSig: callerSig }) as any);
    const diff = await readDiff(findingId, deviceId);
    expect(diff.verified).toBe(false);
    // The unverified marker is what gets stored, so nothing that looks like a
    // proof is persisted from a caller string.
    expect(diff.attestationSig).toBe(result.attestation);
    expect(result.attestation).not.toBe(callerSig);
  });

  it("ignores a signature in the historical agent: form as well", async () => {
        await requireDb('evidence-device-proof');
    const findingId = `f_evproof_${uid()}`;
    await storeEvidence(baseRecord(findingId, { verified: true, attestationSig: `agent:${"A".repeat(86)}` }) as any);
    expect((await readDiff(findingId, deviceId)).verified).toBe(false);
  });
});

describe("I3: only a real device-signed proof marks evidence verified", () => {
  it("accepts a genuine result proof bound to the device, task and action", async () => {
        await requireDb('evidence-device-proof');
    const findingId = `f_evproof_${uid()}`;
    // The nonce must be one the platform actually issued, so this proof rides a
    // real recorded attempt (see the "nonce the store never issued" block).
    const issued: any = await issueRecordedAttempt(deviceId, tenantId, "pkg_update");
    const rec: any = baseRecord(findingId, { verified: true, taskId: issued.taskId });
    const result = await storeEvidence({ ...rec, resultProof: validProof(issued.taskId, issued.nonce) });
    const diff = await readDiff(findingId, deviceId);
    expect(diff.verified, `expected verified, got: ${diff.verifiedReason}`).toBe(true);
    expect(diff.verifiedReason).toMatch(/device/i);
    // The recorded signature is the DEVICE's, verbatim - never a server one.
    expect(diff.attestationSig).toMatch(/^ed25519:[A-Za-z0-9_-]{86}$/);
    expect(diff.resultKeyFingerprint).toBe(registeredFingerprint);
    expect(result.attestation).toBe(diff.attestationSig);
  });

  it("refuses a proof signed by a key the platform never enrolled", async () => {
        await requireDb('evidence-device-proof');
    const findingId = `f_evproof_${uid()}`;
    const issued = await issueRecordedAttempt(deviceId, tenantId, "pkg_update");
    const rec: any = baseRecord(findingId, { verified: true, taskId: issued.taskId });
    const nonce = issued.nonce;
    const body = {
      taskId: rec.taskId, deviceId, tenantId, action: "pkg_update", nonce,
      resultKind: "execution", simulated: false, kernelState: null,
      exitCode: 0, rawExitCode: 0, rebootRequired: false,
      completedAt: new Date().toISOString().replace(/(\.\d{3})\d*$/, "$1"),
    };
    const forged = signResultProof(body as any, nonce, FOREIGN_PRIVATE_KEY_B64);
    const result = await storeEvidence({ ...rec, resultProof: forged });
    expect((await readDiff(findingId, deviceId)).verified).toBe(false);
    expect(result.attestation).toMatch(/^server-attestation:v1:/);
  });

  it("refuses a proof bound to a different device, task, action or nonce", async () => {
        await requireDb('evidence-device-proof');
    const issued = await issueRecordedAttempt(deviceId, tenantId, "pkg_update");
    const rec: any = baseRecord(`f_evproof_${uid()}`, { verified: true, taskId: issued.taskId });
    const nonce = issued.nonce;
    const cases: Array<[string, any]> = [
      ["another task", validProof(`task-other-${uid()}`, nonce)],
      ["another action", validProof(rec.taskId, nonce, "software_remove")],
      ["another nonce", validProof(rec.taskId, `nonce-other-${uid()}`)],
    ];
    for (const [label, resultProof] of cases) {
      const result = await storeEvidence({ ...rec, resultProof });
      const diff = await readDiff(rec.findingId, deviceId);
      expect(diff.verified, `${label} must not verify`).toBe(false);
      expect(result.attestation).toMatch(/^server-attestation:v1:/);
    }
  });

  it("refuses a proof whose device differs from the evidence row's device", async () => {
        await requireDb('evidence-device-proof');
    const issued = await issueRecordedAttempt(deviceId, tenantId, "pkg_update");
    const rec: any = baseRecord(`f_evproof_${uid()}`, { verified: true, taskId: issued.taskId });
    const nonce = issued.nonce;
    const body = {
      taskId: rec.taskId, deviceId: "dev-somebody-else", tenantId, action: "pkg_update", nonce,
      resultKind: "execution", simulated: false, kernelState: null,
      exitCode: 0, rawExitCode: 0, rebootRequired: false,
      completedAt: new Date().toISOString().replace(/(\.\d{3})\d*$/, "$1"),
    };
    await storeEvidence({ ...rec, resultProof: signResultProof(body as any, nonce, DEVICE_PRIVATE_KEY_B64) });
    const diff = await readDiff(rec.findingId, deviceId);
    expect(diff.verified).toBe(false);
    expect(diff.verifiedReason).toMatch(/different device/i);
  });

  it("refuses a proof when the evidence row names no action at all", async () => {
        await requireDb('evidence-device-proof');
    const issued = await issueRecordedAttempt(deviceId, tenantId, "pkg_update");
    const rec: any = baseRecord(`f_evproof_${uid()}`, { verified: true, taskId: issued.taskId });
    const actionless: any = { ...rec };
    delete actionless.action;
    const nonce = issued.nonce;
    // Otherwise a row with no action would have to take the action from the
    // proof, which makes the binding check compare the proof to itself.
    await storeEvidence({ ...actionless, resultProof: validProof(rec.taskId, nonce) });
    const diff = await readDiff(rec.findingId, deviceId);
    expect(diff.verified).toBe(false);
    expect(diff.verifiedReason).toMatch(/names none/i);
  });

  it("refuses a tampered proof signature", async () => {
        await requireDb('evidence-device-proof');
    const findingId = `f_evproof_${uid()}`;
    const issued = await issueRecordedAttempt(deviceId, tenantId, "pkg_update");
    const rec: any = baseRecord(findingId, { verified: true, taskId: issued.taskId });
    const proof: any = validProof(issued.taskId, issued.nonce);
    proof.signature = `ed25519:${"A".repeat(86)}`;
    await storeEvidence({ ...rec, resultProof: proof });
    expect((await readDiff(findingId, deviceId)).verified).toBe(false);
  });

  it("records the row as unverified when the caller does not even ask", async () => {
        await requireDb('evidence-device-proof');
    const findingId = `f_evproof_${uid()}`;
    const issued = await issueRecordedAttempt(deviceId, tenantId, "pkg_update");
    const rec: any = baseRecord(findingId, { taskId: issued.taskId });
    await storeEvidence({ ...rec, resultProof: validProof(issued.taskId, issued.nonce) });
    const diff = await readDiff(findingId, deviceId);
    // A real proof cannot promote a row the caller never claimed was verified.
    expect(diff.verified).toBe(false);
  });
});

describe("I3: a proof over a nonce the store never issued is refused", () => {
  it("requires a recorded command attempt for the task/device/action", async () => {
        await requireDb('evidence-device-proof');
    const rec: any = baseRecord(`f_evproof_${uid()}`, { verified: true });
    // A perfectly valid signature by the DEVICE's key, over a nonce the store
    // has no record of. Without the attempt lookup this would verify: the
    // signature is genuine, so comparing the proof to itself proves nothing
    // about whether the command ever existed.
    const orphanNonce = `nonce-never-issued-${uid()}`;
    const result = await storeEvidence({ ...rec, resultProof: validProof(rec.taskId, orphanNonce) });
    const diff = await readDiff(rec.findingId, deviceId);
    expect(diff.verified).toBe(false);
    expect(diff.verifiedReason).toMatch(/never issued/i);
    expect(result.attestation).toMatch(/^server-attestation:v1:/);
  });

  it("accepts the same proof once the attempt row exists", async () => {
        await requireDb('evidence-device-proof');
    const { issueCommandEnvelope } = await import("../../lib/command-store.js");
    const issued = await issueRecordedAttempt(deviceId, tenantId, "pkg_update");
    const rec: any = baseRecord(`f_evproof_${uid()}`, { verified: true, taskId: issued.taskId });
    const result = await storeEvidence({ ...rec, resultProof: validProof(issued.taskId, issued.nonce) });
    const diff = await readDiff(rec.findingId, deviceId);
    expect(diff.verified, `expected verified, got: ${diff.verifiedReason}`).toBe(true);
    expect(result.attestation).toMatch(/^ed25519:/);
    expect(diff.resultKeyFingerprint).toBe(registeredFingerprint);
  });
});

describe("I3: an unsigned row is still readable and still says it is unverified", () => {
  it("stores the pre/post artifacts and reports verified:false through the reader", async () => {
        await requireDb('evidence-device-proof');
    const findingId = `f_evproof_${uid()}`;
    await storeEvidence(baseRecord(findingId, { verified: true }));
    expect(existsSync(join(evidenceRoot, deviceId, findingId, "pre.json"))).toBe(true);
    expect(existsSync(join(evidenceRoot, deviceId, findingId, "post.json"))).toBe(true);
    const viaReader = await getEvidenceDiff(deviceId, findingId);
    expect(viaReader.verified).toBe(false);
    expect(viaReader.changed).toBe(true);
    expect(viaReader.verifiedReason).toMatch(/device/i);
  });
});
