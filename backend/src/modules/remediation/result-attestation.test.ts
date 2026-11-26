import { afterEach, describe, expect, it } from "vitest";
import crypto from "node:crypto";
import jwt from "jsonwebtoken";
import request from "supertest";
import { app } from "../../main.js";
import { prisma, isDbAvailable } from "../../lib/prisma.js";
import { isSqliteUrl } from "../../lib/db.js";
import { getEnrollSecret } from "../../lib/vault.js";
import { waitForCommands } from "../../lib/realtime.js";
import { registerDeviceResultKey } from "../../lib/command-store.js";
import { signResultProof, issueResultKeyChallenge } from "../../lib/result-proof.js";
import type { CommandEnvelopeV1 } from "../../lib/command-envelope.js";
import { requireDb } from '../../../tests/require-db.js';

/**
 * AG-003 - the result-attestation contract at the HTTP boundary.
 *
 * A device result is a CLAIM until the device signs it, and the server never
 * signs one itself. Every case below drives a REAL dispatch through the command
 * store, captures the signed envelope the device would have received (through
 * the same realtime bus the agent long-polls), and posts a result against it.
 *
 * The invariant each refusal case asserts is the strong one: not merely "the
 * status did not change", but that the task row, the linked finding, the result
 * evidence, the result receipt table and the device row are all untouched, and
 * that a diagnostic audit event exists instead of a "succeeded" one.
 */

const JWT_SECRET = process.env.JWT_SECRET || "dev_only_change_me_32_chars_min";
const uid = () => Math.random().toString(36).slice(2, 10);
const op = () => `Bearer ${jwt.sign({ sub: "p0-result-op", email: "result@test.local", role: "Operator", tenantId: "t_default" , ver: 1 }, JWT_SECRET, { expiresIn: "1h" })}`;
const isSqlite = () => isSqliteUrl();

interface DeviceFixture {
  dev: any;
  tenant: any;
  resultPrivate: string;
  resultPublic: string;
  fingerprint: string;
}

async function createDeviceWithResultKey(hostname: string, withKey = true): Promise<DeviceFixture> {
  let tenant = await prisma.tenant.findFirst({ where: { name: "default" } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: "default" } as any });
  const dev: any = await prisma.device.create({
    data: {
      id: "dev_p0res_" + uid(), tenantId: tenant.id, hostname, os: "Linux", osVersion: "22.04",
      arch: "x64", criticality: 2, group: "servers", certFingerprint: crypto.createHash("sha256").update(uid()).digest("hex"),
    } as any,
  });
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519");
  const jwk = privateKey.export({ format: "jwk" }) as any;
  const resultPrivate = jwk.d as string;
  const resultPublic = (publicKey.export({ format: "jwk" }) as any).x as string;
  let fingerprint = "";
  if (withKey) {
    // The REAL registration path (challenge -> proof -> store), not a hand-inserted
    // row: the test must not depend on a shortcut the platform does not take.
    const challenge = issueResultKeyChallenge({ deviceId: dev.id, tenantId: String(tenant.id), secret: getEnrollSecret() });
    const proof = crypto.sign(null, Buffer.from(`enroll-result-key-v1|${challenge}|${dev.id}|${tenant.id}`, "utf8"),
      crypto.createPrivateKey({ key: { kty: "OKP", crv: "Ed25519", x: resultPublic, d: resultPrivate }, format: "jwk" })).toString("base64url");
    const registered = await registerDeviceResultKey({
      deviceId: dev.id, tenantId: String(tenant.id), challenge,
      resultKeyId: "rk-" + crypto.createHash("sha256").update(resultPublic).digest("hex").slice(0, 16),
      resultPublicKeyB64: resultPublic, resultKeyProof: proof,
    });
    fingerprint = registered.fingerprint;
  }
  return { dev, tenant, resultPrivate, resultPublic, fingerprint };
}

const fixtures: DeviceFixture[] = [];
afterEach(async () => {
  for (const f of fixtures.splice(0)) {
    const deviceId = f.dev.id;
    try { await prisma.deviceResultKey.deleteMany({ where: { deviceId } }); } catch {}
    try { await prisma.commandResultReceipt.deleteMany({ where: { deviceId } }); } catch {}
    try { await prisma.commandNonce.deleteMany({ where: { deviceId } }); } catch {}
    try { await prisma.postureRemediation.deleteMany({ where: { deviceId } }); } catch {}
    try { await prisma.postureAuditRequest.deleteMany({ where: { deviceId } }); } catch {}
    try { await prisma.software.deleteMany({ where: { deviceId } }); } catch {}
    try { await prisma.agent.deleteMany({ where: { deviceId } }); } catch {}
    try { await prisma.finding.deleteMany({ where: { deviceId } }); } catch {}
    try { await prisma.remediationTask.deleteMany({ where: { deviceId } }); } catch {}
    try { await prisma.scan.deleteMany({ where: { deviceId } }); } catch {}
    try { await prisma.device.deleteMany({ where: { id: deviceId } }); } catch {}
  }
});

async function createFinding(deviceId: string, tenantId: string) {
  const cve = `CVE-2099-P0R${uid().toUpperCase()}`;
  const vuln: any = await prisma.vulnerability.create({ data: { cveId: cve, cvss: 9.8, description: "p0 result fixture", fixedVersion: "3.0.14", aliases: "openssl" } as any });
  const ev = { software: { name: "openssl", version: "3.0.2" } };
  const finding: any = await prisma.finding.create({
    data: {
      tenantId, deviceId, vulnerabilityId: vuln.id, status: "open", riskScore: 90,
      evidenceJson: (isSqlite() ? JSON.stringify(ev) : ev) as any,
      slaDue: new Date(Date.now() + 86400000),
    } as any,
  });
  return { vuln, finding, cve };
}

/** Disk facts so the dispatch precheck is not the "unverified default" path. */
async function seedAgent(deviceId: string) {
  // SQLite stores JSON columns as text (AGENTS.md DB duality).
  const diskJson = (isSqlite() ? JSON.stringify({ freeMb: 5000, at: new Date().toISOString() }) : { freeMb: 5000, at: new Date().toISOString() }) as any;
  await prisma.agent.upsert({
    where: { deviceId },
    update: { diskJson } as any,
    create: { deviceId, version: "test", status: "online", lastHeartbeat: new Date(), diskJson } as any,
  });
}

interface Dispatched {
  taskId: string;
  findingId: string;
  envelope: CommandEnvelopeV1;
  fixture: DeviceFixture;
}

/**
 * Create -> approve -> schedule, capturing the envelope the device receives.
 * The waiter is registered BEFORE the dispatch so the realtime push is not
 * missed, which is exactly the race the real agent relies on.
 */
async function dispatchTask(opts: { action?: string; params?: any; dryRun?: boolean; withKey?: boolean } = {}): Promise<Dispatched> {
  const fixture = await createDeviceWithResultKey("p0-res-" + uid(), opts.withKey !== false);
  fixtures.push(fixture);
  const { vuln, finding } = await createFinding(fixture.dev.id, String(fixture.tenant.id));
  await seedAgent(fixture.dev.id);
  const params = opts.params || { pkg: "openssl", targetVersion: "3.0.14" };
  const action = opts.action || "pkg_update";
  const { signCommand } = await import("../../lib/pki.js");
  const payloadHash = "sha256:" + crypto.createHash("sha256").update(JSON.stringify(params)).digest("hex").slice(0, 16);
  const task: any = await prisma.remediationTask.create({
    data: {
      tenantId: String(fixture.tenant.id), deviceId: fixture.dev.id, findingId: finding.id, action,
      paramsJson: (isSqlite() ? JSON.stringify(params) : params) as any,
      payloadHash, signature: signCommand(payloadHash), status: "scheduled", dryRun: opts.dryRun === true,
      rollbackJson: (isSqlite() ? JSON.stringify({ preState: { pkg: "openssl", targetVersion: "3.0.2" } }) : { preState: { pkg: "openssl", targetVersion: "3.0.2" } }) as any,
    } as any,
  });
  const waiter = waitForCommands(fixture.dev.id, 8000);
  const sched = await request(app).post(`/api/v1/remediations/${task.id}/schedule`).set("Authorization", op()).send({ windowId: "immediate", force: true });
  expect([200, 201], `schedule refused: ${JSON.stringify(sched.body)}`).toContain(sched.status);
  expect(sched.body.dispatched).toBe(true);
  const commands = (await waiter) || [];
  const envelope = commands.find((c: any) => c?.taskId === task.id) as CommandEnvelopeV1 | undefined;
  expect(envelope, "the dispatch must put a signed envelope on the wire").toBeTruthy();
  expect(String(envelope!.signature || "")).toMatch(/^ed25519:/);
  return { taskId: task.id, findingId: finding.id, envelope: envelope!, fixture };
}

function signedBody(fixture: DeviceFixture, envelope: CommandEnvelopeV1, overrides: Record<string, any> = {}, opts: { key?: string; sign?: boolean } = {}) {
  const proof = signResultProof({
    taskId: envelope.taskId,
    deviceId: envelope.deviceId,
    tenantId: envelope.tenantId,
    action: envelope.action,
    nonce: envelope.nonce,
    resultKind: "execution",
    simulated: false,
    kernelState: null,
    exitCode: 0,
    rawExitCode: 0,
    rebootRequired: false,
    completedAt: new Date().toISOString().replace(/(\.\d{3})\d*$/, "$1"),
    ...overrides,
  }, String(overrides.nonce ?? envelope.nonce), opts.key ?? fixture.resultPrivate);
  const body: any = {
    exitCode: 0,
    stdout: "upgraded openssl to 3.0.14",
    preHash: "sha256:pre",
    postHash: "sha256:post",
    resultKind: "execution",
    simulated: false,
    nonce: envelope.nonce,
  };
  if (opts.sign !== false) body.resultProof = proof;
  return { body, proof };
}

function post(device: any, taskId: string, body: any) {
  return request(app).post(`/api/v1/remediations/${taskId}/result`)
    .set("X-VMR-Cert-Fingerprint", String(device.certFingerprint || "").toLowerCase())
    .send(body);
}

/** Everything a refusal must leave untouched. */
async function snapshot(taskId: string, deviceId: string, findingId: string) {
  const task: any = await prisma.remediationTask.findUnique({ where: { id: taskId } });
  const finding: any = await prisma.finding.findUnique({ where: { id: findingId } });
  const device: any = await prisma.device.findUnique({ where: { id: deviceId } });
  return {
    taskStatus: String(task?.status),
    resultJson: JSON.stringify(task?.resultJson ?? null),
    findingStatus: String(finding?.status),
    deviceLastSeen: String(device?.lastSeen),
    receipts: await prisma.commandResultReceipt.count({ where: { taskId } }),
    noncesConsumed: await prisma.commandNonce.count({ where: { taskId, consumedAt: { not: null } } }),
    succeeded: await prisma.auditEvent.count({ where: { action: "remediation.succeeded", targetId: taskId } }),
  };
}

describe("AG-003 device-signed result receipts", () => {
  it("accepts a fresh, command-bound device proof and records exactly one receipt", async () => {
        await requireDb('result-attestation');
    const d = await dispatchTask();
    const before = await snapshot(d.taskId, d.fixture.dev.id, d.findingId);
    const { body } = signedBody(d.fixture, d.envelope);
    const r = await post(d.fixture.dev, d.taskId, body);
    expect(r.status).toBe(200);
    expect(r.body.task.status).toBe("success");
    expect(r.body.task.resultJson.attestation).toBe("device");
    expect(String(r.body.task.resultJson.attestationSig || "")).toMatch(/^ed25519:/);
    expect(r.body.task.resultJson.resultReceiptId).toBeTruthy();

    const receipt: any = await prisma.commandResultReceipt.findFirst({ where: { taskId: d.taskId } });
    expect(receipt).toBeTruthy();
    expect(receipt.resultKind).toBe("execution");
    expect(receipt.exitCode).toBe(0);
    expect(receipt.verifiedAt).not.toBeNull();
    expect(receipt.signature).toMatch(/^ed25519:/);
    expect(receipt.resultKeyId).toBe("rk-" + crypto.createHash("sha256").update(d.fixture.resultPublic).digest("hex").slice(0, 16));
    expect(receipt.resultPublicKeyB64).toBe(d.fixture.resultPublic);
    // The receipt is bound to the ONE delivery it answers, and the wire nonce
    // itself is still never persisted.
    expect(receipt.nonceHash).toMatch(/^[0-9a-f]{64}$/);
    expect(JSON.stringify(receipt)).not.toContain(d.envelope.nonce);
    const nonceRow: any = await prisma.commandNonce.findFirst({ where: { nonceHash: receipt.nonceHash } });
    expect(nonceRow.consumedAt).not.toBeNull();
    expect(before.receipts).toBe(0);
  }, 60000);

  it("refuses an unsigned device success and changes nothing at all", async () => {
        await requireDb('result-attestation');
    const d = await dispatchTask();
    const before = await snapshot(d.taskId, d.fixture.dev.id, d.findingId);
    const { body } = signedBody(d.fixture, d.envelope, {}, { sign: false });
    const r = await post(d.fixture.dev, d.taskId, body);
    expect(r.status).toBe(401);
    expect(r.body.code).toBe("RESULT_PROOF_REQUIRED");
    expect(await snapshot(d.taskId, d.fixture.dev.id, d.findingId)).toEqual(before);
    // The rejection is preserved as a diagnostic, never as a success.
    const rejected = await prisma.auditEvent.count({ where: { action: "remediation.result_proof_rejected", targetId: d.taskId } });
    expect(rejected).toBe(1);
  }, 60000);

  it("accepts the current agent's blank top-level kernel state for a non-kernel result", async () => {
    await requireDb("result-attestation/blank-kernel-state");
    const d = await dispatchTask();
    const { body } = signedBody(d.fixture, d.envelope);
    body.kernelState = "";
    const result = await post(d.fixture.dev, d.taskId, body);
    expect(result.status, JSON.stringify(result.body)).toBe(200);
    const receipt: any = await prisma.commandResultReceipt.findFirst({ where: { taskId: d.taskId } });
    expect(receipt?.kernelState).toBeNull();
  }, 60000);

  it("accepts a signed blank kernel state when the HTTP body omits kernelState", async () => {
    await requireDb("result-attestation/omitted-kernel-state");
    const d = await dispatchTask();
    const { body } = signedBody(d.fixture, d.envelope);
    // Go carries its blank kernel state as "", while the TS signer normalizes the
    // same canonical field bytes to null. Put the wire representation back on the
    // signed proof; its signature remains valid because both serialize identically.
    body.resultProof.kernelState = "";
    expect(body.resultProof.kernelState).toBe("");
    expect(body).not.toHaveProperty("kernelState");
    const result = await post(d.fixture.dev, d.taskId, body);
    expect(result.status, JSON.stringify(result.body)).toBe(200);
    const receipt: any = await prisma.commandResultReceipt.findFirst({ where: { taskId: d.taskId } });
    expect(receipt?.kernelState).toBeNull();
  }, 60000);

  it("refuses every forged or mis-bound proof, leaving task, finding, receipt and device state untouched", async () => {
        await requireDb('result-attestation');
    const d = await dispatchTask();
    const before = await snapshot(d.taskId, d.fixture.dev.id, d.findingId);
    // A second, unrelated device keypair: a proof that is perfectly valid for a
    // different device must not be accepted for this one.
    const other = crypto.generateKeyPairSync("ed25519");
    const otherPrivate = (other.privateKey.export({ format: "jwk" }) as any).d as string;
    const cases: Array<[string, any, string?]> = [
      ["forged-signature", { ...signedBody(d.fixture, d.envelope).body, resultProof: { ...signedBody(d.fixture, d.envelope).proof, signature: `ed25519:${"A".repeat(86)}` } }],
      ["wrong-device-key", signedBody(d.fixture, d.envelope, {}, { key: otherPrivate }).body],
      ["wrong-task", signedBody(d.fixture, { ...d.envelope, taskId: "task-somebody-else" } as any).body],
      ["wrong-action", signedBody(d.fixture, { ...d.envelope, action: "software_remove" } as any).body],
      ["wrong-nonce", signedBody(d.fixture, d.envelope, { nonce: "nonce-somebody-else" }).body],
      ["unknown-nonce", { ...signedBody(d.fixture, d.envelope).body, nonce: "nonce-never-issued", resultProof: { ...signedBody(d.fixture, d.envelope).proof, nonce: "nonce-never-issued" } }],
      ["dry-run-laundered-as-execution", signedBody(d.fixture, d.envelope, { resultKind: "dry_run", simulated: true }).body],
      ["signed-exit-mismatch", { ...signedBody(d.fixture, d.envelope, { exitCode: 1 }).body, exitCode: 0 }],
      ["signed-result-kind-mismatch", { ...signedBody(d.fixture, d.envelope).body, resultKind: "dry_run" }],
      ["signed-simulated-mismatch", { ...signedBody(d.fixture, d.envelope).body, simulated: true }],
      ["signed-kernel-state-mismatch", { ...signedBody(d.fixture, d.envelope).body, kernelState: "running" }],
      ["signed-raw-exit-mismatch", { ...signedBody(d.fixture, d.envelope).body, rawExitCode: 1 }],
      ["signed-reboot-mismatch", { ...signedBody(d.fixture, d.envelope).body, rebootRequired: true }],
      ["signed-reboot-exit-mismatch", {
        ...signedBody(d.fixture, d.envelope, { exitCode: 3010, rawExitCode: 3010, rebootRequired: false }).body,
        exitCode: 3010,
        rawExitCode: 3010,
        rebootRequired: false,
      }, "COMMAND_RESULT_INVALID"],
    ];
    for (const [name, body, expectedCode] of cases) {
      const r = await post(d.fixture.dev, d.taskId, body);
      expect([400, 401, 409], `${name} must be refused (got ${r.status})`).toContain(r.status);
      if (expectedCode) expect(r.body.code, `${name} must fail its own contract, not a generic signed-field mismatch`).toBe(expectedCode);
      expect(await snapshot(d.taskId, d.fixture.dev.id, d.findingId), `${name} must not change state`).toEqual(before);
    }
    // The real proof still works afterwards: the refusals consumed nothing.
    const { body } = signedBody(d.fixture, d.envelope);
    const ok = await post(d.fixture.dev, d.taskId, body);
    expect(ok.status).toBe(200);
    expect(await prisma.commandResultReceipt.count({ where: { taskId: d.taskId } })).toBe(1);
  }, 120000);

  it("accepts a signed 3010 result that requires a reboot", async () => {
    await requireDb("result-attestation/valid-reboot-result");
    const d = await dispatchTask();
    const { body } = signedBody(d.fixture, d.envelope, { exitCode: 3010, rawExitCode: 3010, rebootRequired: true });
    body.exitCode = 3010;
    body.rawExitCode = 3010;
    body.rebootRequired = true;
    expect(body.resultProof.exitCode).toBe(3010);
    expect(body.resultProof.rebootRequired).toBe(true);

    const result = await post(d.fixture.dev, d.taskId, body);
    expect(result.status, JSON.stringify(result.body)).toBe(200);
    expect(result.body.task.status).toBe("success");
    expect(result.body.task.resultJson.rebootRequired).toBe(true);
    const receipt: any = await prisma.commandResultReceipt.findFirst({ where: { taskId: d.taskId } });
    expect(receipt?.exitCode).toBe(3010);
    expect(receipt?.rebootRequired).toBe(true);
    const nonce: any = await prisma.commandNonce.findFirst({ where: { taskId: d.taskId } });
    expect(nonce?.consumedAt).not.toBeNull();
  }, 60000);

  it("refuses a fresh receipt after the timeout sweep has already failed the task", async () => {
    await requireDb("result-attestation/timeout-wins");
    const d = await dispatchTask();
    // Make the host demonstrably out of contact so AG-022's unresolved-attempt
    // grace cannot defer the very timeout this test needs to commit.
    await prisma.agent.update({ where: { deviceId: d.fixture.dev.id }, data: { lastHeartbeat: new Date(Date.now() - 24 * 60 * 60 * 1000) } });
    await prisma.remediationTask.update({ where: { id: d.taskId }, data: { updatedAt: new Date(Date.now() - 2 * 60 * 60 * 1000) } });
    const { sweepTimedOutTasks } = await import("../../worker/task-timeouts.js");
    const swept = await sweepTimedOutTasks();
    expect(swept.timedOut).toBeGreaterThanOrEqual(1);
    expect((await prisma.remediationTask.findUnique({ where: { id: d.taskId } }))?.status).toBe("failed");
    expect(await prisma.commandResultReceipt.count({ where: { taskId: d.taskId } })).toBe(0);

    const { body } = signedBody(d.fixture, d.envelope);
    const late = await post(d.fixture.dev, d.taskId, body);

    expect(late.status).toBe(409);
    expect(late.body.code, "the timeout-first result must hit the task-status revalidation, not a generic conflict").toBe("COMMAND_TASK_CONFLICT");
    expect((await prisma.remediationTask.findUnique({ where: { id: d.taskId } }))?.status).toBe("failed");
    expect(await prisma.commandResultReceipt.count({ where: { taskId: d.taskId } }), "a timeout-first result must not leave an orphan authenticated receipt").toBe(0);
    const nonce = await prisma.commandNonce.findFirst({ where: { taskId: d.taskId, state: "ready" } });
    expect(nonce?.consumedAt).toBeNull();
  }, 60000);

  it("keeps a signed late result on a cancelled task as forensic evidence without flipping it", async () => {
    await requireDb("result-attestation/cancelled-late");
    const d = await dispatchTask();
    await prisma.remediationTask.update({ where: { id: d.taskId }, data: { status: "cancelled" } });
    const { body } = signedBody(d.fixture, d.envelope);
    body.stdout = "late signed output after cancel";

    const late = await post(d.fixture.dev, d.taskId, body);

    expect(late.status).toBe(409);
    expect(late.body.code, "a verified device result must reach the forensic branch, not a generic task veto").toBe("CANCELLED");
    const row: any = await prisma.remediationTask.findUnique({ where: { id: d.taskId } });
    expect(String(row?.status)).toBe("cancelled");
    const stored: any = typeof row?.resultJson === "string" ? JSON.parse(row.resultJson) : row?.resultJson;
    expect(String(stored?.lateResult?.stdout || "")).toContain("late signed output after cancel");
    expect(stored?.lateResult?.attested).toBe(true);
    expect(await prisma.auditEvent.count({ where: { action: "remediation.result_after_cancel", targetId: d.taskId } })).toBe(1);
    expect(await prisma.commandResultReceipt.count({ where: { taskId: d.taskId } }), "the device proof must still be recorded").toBe(1);
  }, 60000);

  it("returns the original receipt for a replayed nonce and performs no second transition", async () => {
        await requireDb('result-attestation');
    const d = await dispatchTask();
    const { body } = signedBody(d.fixture, d.envelope);
    const first = await post(d.fixture.dev, d.taskId, body);
    expect(first.status).toBe(200);
    const receiptId = first.body.task.resultJson.resultReceiptId;
    const afterFirst = await snapshot(d.taskId, d.fixture.dev.id, d.findingId);

    const replay = await post(d.fixture.dev, d.taskId, body);
    expect(replay.status).toBe(409);
    expect(replay.body.code).toBe("RESULT_REPLAY");
    expect(replay.body.receiptId).toBe(receiptId);
    // One nonce, one receipt, one state transition - the replay changed nothing.
    expect(await snapshot(d.taskId, d.fixture.dev.id, d.findingId)).toEqual(afterFirst);
    expect(await prisma.commandResultReceipt.count({ where: { taskId: d.taskId } })).toBe(1);
    expect(await prisma.auditEvent.count({ where: { action: "remediation.result_replay", targetId: d.taskId } })).toBe(1);
  }, 60000);

  it("does not strand a result whose delivery was superseded by a re-delivery", async () => {
        await requireDb('result-attestation');
    // A heartbeat re-delivery mints a FRESH nonce for the same task (the stored
    // projection is non-dispatchable). A result answering EITHER delivery must be
    // accepted exactly once, on its own nonce.
    const d = await dispatchTask();
    const { issueCommandEnvelope } = await import("../../lib/command-store.js");
    const redelivered = await issueCommandEnvelope({
      persistence: "delivery",
      taskId: d.taskId,
      deviceId: d.fixture.dev.id,
      tenantId: String(d.fixture.tenant.id),
      action: d.envelope.action,
      dryRun: false,
      params: d.envelope.params,
      artifacts: [],
    });
    expect(redelivered.envelope.nonce).not.toBe(d.envelope.nonce);
    // The superseded (first) delivery still answers legitimately.
    const { body } = signedBody(d.fixture, d.envelope);
    const r = await post(d.fixture.dev, d.taskId, body);
    expect(r.status).toBe(200);
    expect(r.body.task.status).toBe("success");
    // And the second delivery is separately consumable - by nothing now, since
    // the task is terminal, which is the correct forensics-only answer.
    const second = signedBody(d.fixture, redelivered.envelope).body;
    const again = await post(d.fixture.dev, d.taskId, second);
    expect(again.status).toBe(409);
  }, 60000);

  it("accepts an unsigned device FAILURE (it fixes nothing) and never invents evidence", async () => {
        await requireDb('result-attestation');
    const d = await dispatchTask();
    const r = await post(d.fixture.dev, d.taskId, { exitCode: 1, stdout: "E: Version not found", preHash: "sha256:pre", postHash: "sha256:post" });
    expect(r.status).toBe(200);
    expect(r.body.task.status).toBe("failed");
    expect(r.body.task.resultJson.attestation).toBe("none");
    // No proof, no receipt, and above all no server signature: the platform never
    // signs a caller's claim.
    expect(String(r.body.task.resultJson.attestationSig || "")).toBe("");
    expect(await prisma.commandResultReceipt.count({ where: { taskId: d.taskId } })).toBe(0);
  }, 60000);

  it("refuses a signed failure whose proof does not verify (a forged failure is a forgery too)", async () => {
        await requireDb('result-attestation');
    const d = await dispatchTask();
    const before = await snapshot(d.taskId, d.fixture.dev.id, d.findingId);
    const { body } = signedBody(d.fixture, d.envelope, { exitCode: 1 }, { sign: true });
    body.exitCode = 1;
    body.resultProof = { ...body.resultProof, signature: `ed25519:${"A".repeat(86)}` };
    const r = await post(d.fixture.dev, d.taskId, body);
    expect([401, 409]).toContain(r.status);
    expect(await snapshot(d.taskId, d.fixture.dev.id, d.findingId)).toEqual(before);
  }, 60000);

  it("records an operator-posted success as operator-claimed and never server-signed", async () => {
        await requireDb('result-attestation');
    const d = await dispatchTask();
    const r = await request(app).post(`/api/v1/remediations/${d.taskId}/result`).set("Authorization", op()).send({ exitCode: 0, stdout: "operator applied it" });
    expect(r.status).toBe(200);
    expect(r.body.task.status).toBe("success");
    expect(r.body.task.resultJson.attestation).toBe("operator-claimed");
    // The removed server-signed fallback: the server used to sign the hash pair
    // over a caller's own success. It must not appear in any form.
    expect(String(r.body.task.resultJson.attestationSig || "")).toBe("");
    expect(JSON.stringify(r.body.task.resultJson)).not.toMatch(/"attestation":"server"/);
    expect(await prisma.commandResultReceipt.count({ where: { taskId: d.taskId } })).toBe(0);
  }, 60000);

  it("refuses a device success when the device has no enrolled result key", async () => {
        await requireDb('result-attestation');
    const d = await dispatchTask({ withKey: false });
    const before = await snapshot(d.taskId, d.fixture.dev.id, d.findingId);
    // Sign with the key the device DID generate, but never registered: proof of a
    // key the platform never vouched for is not proof.
    const { body } = signedBody(d.fixture, d.envelope);
    const r = await post(d.fixture.dev, d.taskId, body);
    expect([401, 409]).toContain(r.status);
    expect(r.body.code).toMatch(/RESULT_KEY|PROOF/);
    expect(await snapshot(d.taskId, d.fixture.dev.id, d.findingId)).toEqual(before);
  }, 60000);

  it("refuses a kernel-purge success that does not report the running kernel state", async () => {
        await requireDb('result-attestation');
    const d = await dispatchTask({ action: "software_remove", params: { name: "linux-headers-5.15.0-46-generic", purge: true } });
    const before = await snapshot(d.taskId, d.fixture.dev.id, d.findingId);
    // (a) No kernelState at all: the device asserted nothing about the kernel it
    // claimed to have purged.
    const missing = signedBody(d.fixture, d.envelope, { kernelState: null }).body;
    const r = await post(d.fixture.dev, d.taskId, missing);
    expect(r.status).toBe(409);
    expect(r.body.code).toBe("KERNEL_STATE_UNVERIFIED");
    expect(await snapshot(d.taskId, d.fixture.dev.id, d.findingId)).toEqual(before);

    // (b) AG-030: "unknown" is its OWN refusal, with the stable 422 contract.
    // "I purged the kernel family" with an unproven running kernel is not a fact,
    // and the exact body is part of the hostile-probe contract.
    const unknown = signedBody(d.fixture, d.envelope, { kernelState: "unknown" }).body;
    const u = await post(d.fixture.dev, d.taskId, unknown);
    expect(u.status).toBe(422);
    expect(u.body).toEqual({ error: "kernel state is unknown; purge refused", code: "KERNEL_STATE_UNKNOWN" });
    expect(await snapshot(d.taskId, d.fixture.dev.id, d.findingId)).toEqual(before);

    // (c) "running" CONTRADICTS a purge success: it says the purged family is
    // the running one. Only "not-running" is a proof, so "running" is refused
    // exactly like a missing statement.
    const running = signedBody(d.fixture, d.envelope, { kernelState: "running" }).body;
    const rr = await post(d.fixture.dev, d.taskId, running);
    expect(rr.status).toBe(409);
    expect(rr.body.code).toBe("KERNEL_STATE_UNVERIFIED");
    expect(await snapshot(d.taskId, d.fixture.dev.id, d.findingId)).toEqual(before);

    // (d) An UNSIGNED top-level kernelState decides nothing. The only statement
    // that counts is the one inside the device signature, so a forged unsigned
    // field cannot upgrade an unknown or a missing claim.
    const laundered = signedBody(d.fixture, d.envelope, { kernelState: "unknown" }).body;
    laundered.kernelState = "not-running";
    const l = await post(d.fixture.dev, d.taskId, laundered);
    expect(l.status).toBe(422);
    expect(l.body.code).toBe("KERNEL_STATE_UNKNOWN");
    const launderedMissing = signedBody(d.fixture, d.envelope, { kernelState: null }).body;
    launderedMissing.kernelState = "not-running";
    const lm = await post(d.fixture.dev, d.taskId, launderedMissing);
    expect(lm.status).toBe(409);
    expect(lm.body.code).toBe("KERNEL_STATE_UNVERIFIED");
    expect(await snapshot(d.taskId, d.fixture.dev.id, d.findingId)).toEqual(before);

    // A signed purge that states the kernel is not the purged family is accepted,
    // and the signed state is what the receipt records.
    const proven = signedBody(d.fixture, d.envelope, { kernelState: "not-running" }).body;
    const ok = await post(d.fixture.dev, d.taskId, proven);
    expect(ok.status).toBe(200);
    expect(ok.body.task.status).toBe("success");
    const receipt: any = await prisma.commandResultReceipt.findFirst({ where: { taskId: d.taskId } });
    expect(receipt?.kernelState).toBe("not-running");
  }, 120000);

  it("does not delete a device on an unverified uninstall result", async () => {
        await requireDb('result-attestation');
    const d = await dispatchTask({ action: "uninstall_agent", params: {} });
    const r = await request(app).post(`/api/v1/remediations/${d.taskId}/result`).set("Authorization", op()).send({ exitCode: 0, stdout: "removed" });
    expect(r.status).toBe(200);
    expect(r.body.uninstallVerified).toBe(false);
    // The device row survives an unverified "I uninstalled myself".
    expect(await prisma.device.count({ where: { id: d.fixture.dev.id } })).toBe(1);
    expect(await prisma.auditEvent.count({ where: { action: "remediation.uninstall_not_verified", targetId: d.taskId } })).toBe(1);
  }, 60000);

  it("deletes the device only on a verified, signed uninstall result", async () => {
        await requireDb('result-attestation');
    const d = await dispatchTask({ action: "uninstall_agent", params: {} });
    const { body } = signedBody(d.fixture, d.envelope);
    const r = await post(d.fixture.dev, d.taskId, body);
    expect(r.status).toBe(200);
    expect(r.body.task.resultJson.attestation).toBe("device");
    expect(await prisma.device.count({ where: { id: d.fixture.dev.id } })).toBe(0);
  }, 60000);

  it("keeps a dry-run result a dry run: a signed simulation is not recorded as a fix", async () => {
        await requireDb('result-attestation');
    const d = await dispatchTask({ dryRun: true });
    const { body } = signedBody(d.fixture, d.envelope, { resultKind: "dry_run", simulated: true });
    body.resultKind = "dry_run";
    body.simulated = true;
    body.dryRun = true;
    const r = await post(d.fixture.dev, d.taskId, body);
    expect(r.status).toBe(200);
    const receipt: any = await prisma.commandResultReceipt.findFirst({ where: { taskId: d.taskId } });
    expect(receipt.resultKind).toBe("dry_run");
    expect(receipt.simulated).toBe(true);
    // The dispatch of a signed dry run never claimed the finding, and a
    // simulation must not become one now.
    const finding: any = await prisma.finding.findUnique({ where: { id: d.findingId } });
    expect(["open", "triaged"]).toContain(String(finding.status));
  }, 60000);

  it("applies the same receipt contract to posture commands", async () => {
        await requireDb('result-attestation');
    const fixture = await createDeviceWithResultKey("p0-posture-" + uid());
    fixtures.push(fixture);
    const rem: any = await prisma.postureRemediation.create({
      data: {
        deviceId: fixture.dev.id,
        checkId: "p0-" + uid(),
        title: "posture remediation fixture",
        action: "script_run_sandboxed",
        paramsJson: JSON.stringify({ script: "echo posture" }),
        status: "approved",
        approvedBy: "p0-result-op",
      } as any,
    });
    // Deliver it through the real producer seam: the posture module issues the
    // canonical envelope and hands it back, so the test holds the exact wire
    // bytes a device would have received.
    const { collectPostureRemediationCommands } = await import("../posture/routes.js");
    const { commands } = await collectPostureRemediationCommands(fixture.dev.id);
    const envelope = commands.find((c: any) => c?.taskId === rem.id) as CommandEnvelopeV1 | undefined;
    expect(envelope, "posture delivery must issue a signed envelope").toBeTruthy();

    // An unsigned device success is refused and the posture row is untouched.
    const before: any = await prisma.postureRemediation.findUnique({ where: { id: rem.id } });
    const unsigned = await post(fixture.dev, rem.id, { exitCode: 0, stdout: "applied" });
    expect(unsigned.status).toBe(401);
    expect(unsigned.body.code).toBe("RESULT_PROOF_REQUIRED");
    expect(String((await prisma.postureRemediation.findUnique({ where: { id: rem.id } }))?.status)).toBe(String(before.status));
    expect(await prisma.commandResultReceipt.count({ where: { taskId: rem.id } })).toBe(0);

    // The signed result lands, and its receipt is one-shot like any other. Go
    // carries the absent kernel state as "", so this also proves the shared
    // command store normalizes blank proof input for non-remediation callers.
    const { body } = signedBody(fixture, envelope!);
    body.resultProof.kernelState = "";
    expect(body.resultProof.kernelState).toBe("");
    expect(body).not.toHaveProperty("kernelState");
    const ok = await post(fixture.dev, rem.id, body);
    expect(ok.status, JSON.stringify(ok.body)).toBe(200);
    expect(ok.body.kind).toBe("posture");
    expect(String((await prisma.postureRemediation.findUnique({ where: { id: rem.id } }))?.status)).toBe("verify_pending");
    expect(await prisma.commandResultReceipt.count({ where: { taskId: rem.id } })).toBe(1);
    const receipt: any = await prisma.commandResultReceipt.findFirst({ where: { taskId: rem.id } });
    expect(receipt?.kernelState).toBeNull();
    const replay = await post(fixture.dev, rem.id, body);
    expect(replay.status).toBe(409);
    expect(replay.body.code).toBe("RESULT_REPLAY");
  }, 60000);
});
