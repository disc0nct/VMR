import { afterEach, beforeEach, describe, expect, it } from "vitest";
import jwt from "jsonwebtoken";
import request from "supertest";
import { app } from "../../main.js";
import { prisma } from "../../lib/prisma.js";
import { canonicalEnvelopeBytes, verifyCommandEnvelope } from "../../lib/command-envelope.js";
import { serverPublicKeyB64 } from "../../lib/pki.js";
import { waitForCommands } from "../../lib/realtime.js";

// AG-001: run_scan is a mutating command like any other. There is NO unsigned
// scan exception: the scan trigger route and the heartbeat delivery path both
// put ONE canonical signed CommandEnvelopeV1 on the wire, and the agent can
// verify it against the pinned server key.

const secret = process.env.JWT_SECRET || "dev_only_change_me_32_chars_min";
const ids = { tenant: "p0-scan-tenant", device: "p0-scan-device", fingerprint: "b".repeat(64), user: "p0-scan-user" };
let scanIds: string[] = [];

// P1 Task 3: a `ver`-bearing token is bound to the user's current session
// version, so the fixture principal must exist with a matching version.
function auth() {
  return `Bearer ${jwt.sign({ sub: ids.user, email: "p0-scan@test.local", role: "Operator", tenantId: ids.tenant, ver: 1 }, secret, { expiresIn: "1h" })}`;
}

function expectCanonicalSignedEnvelope(command: any): void {
  expect(command).toMatchObject({ version: 1, action: "run_scan" });
  expect(command.payloadHash).toMatch(/^[0-9a-f]{64}$/);
  expect(String(command.signature)).toMatch(/^ed25519:[A-Za-z0-9_-]+$/);
  expect(command.deviceId).toBe(ids.device);
  expect(Array.isArray(command.artifacts)).toBe(true);
  expect(command.dryRun).toBe(false);
  // Exactly the canonical bytes were signed: any independent mutation breaks it.
  expect(verifyCommandEnvelope(command, serverPublicKeyB64())).toBe(true);
  const mutated = structuredClone(command);
  mutated.params = { ...mutated.params, full: !mutated.params.full };
  expect(verifyCommandEnvelope(mutated, serverPublicKeyB64())).toBe(false);
  const reMutated = structuredClone(command);
  reMutated.deviceId = "p0-scan-device-other";
  expect(verifyCommandEnvelope(reMutated, serverPublicKeyB64())).toBe(false);
  // The envelope carries the canonical wire form, not a short mutable hash.
  expect(canonicalEnvelopeBytes(command).toString("utf8")).toContain('"version":1');
  expect(String(command.payloadHash)).not.toMatch(/^sha256:/);
}

beforeEach(async () => {
  scanIds = [];
  await prisma.tenant.upsert({ where: { id: ids.tenant }, update: {}, create: { id: ids.tenant, name: ids.tenant } });
  await prisma.user.upsert({ where: { id: ids.user }, update: { role: "Operator", enabled: true, sessionVersion: 1 }, create: { id: ids.user, email: "p0-scan@test.local", passwordHash: "fixture", role: "Operator", tenantId: ids.tenant, enabled: true, sessionVersion: 1 } });
  await prisma.device.upsert({
    where: { id: ids.device },
    update: {},
    create: { id: ids.device, tenantId: ids.tenant, hostname: "p0-scan-host", os: "Linux", osVersion: "1", arch: "amd64", group: "servers", certFingerprint: ids.fingerprint } as any,
  });
  await prisma.agent.upsert({ where: { deviceId: ids.device }, update: {}, create: { deviceId: ids.device, version: "0.1.0", status: "active" } as any });
});

afterEach(async () => {
  for (const id of scanIds) await prisma.scan.deleteMany({ where: { id } }).catch(() => {});
  await prisma.agent.deleteMany({ where: { deviceId: ids.device } }).catch(() => {});
  await prisma.device.deleteMany({ where: { id: ids.device } }).catch(() => {});
  await prisma.user.deleteMany({ where: { id: ids.user } }).catch(() => {});
  await prisma.tenant.deleteMany({ where: { id: ids.tenant } }).catch(() => {});
});

describe("scan command envelope", () => {
  it("signs the realtime run_scan pushed by POST /api/v1/scans/trigger", async () => {
    const waiter = waitForCommands(ids.device, 8000);
    const res = await request(app).post("/api/v1/scans/trigger").set("Authorization", auth()).send({ deviceId: ids.device });
    expect(res.status).toBe(201);
    const delivered = await waiter;
    expect(delivered).not.toBeNull();
    const runScan = (delivered || []).find((c: any) => c.action === "run_scan");
    expect(runScan).toBeTruthy();
    expectCanonicalSignedEnvelope(runScan);
    for (const scan of res.body.scans || []) scanIds.push(String(scan.id));
  });

  it("signs the run_scan delivered by the heartbeat long-poll path", async () => {
    const scan = await prisma.scan.create({ data: { deviceId: ids.device, status: "requested", startedAt: new Date() } as any });
    scanIds.push(scan.id);
    const res = await request(app)
      .post(`/api/v1/agents/${ids.device}/heartbeat`)
      .set("X-VMR-Cert-Fingerprint", ids.fingerprint)
      .send({ agentVersion: "0.1.0" });
    expect(res.status).toBe(200);
    const runScan = (res.body.commands || []).find((c: any) => c.action === "run_scan");
    expect(runScan).toBeTruthy();
    expectCanonicalSignedEnvelope(runScan);
  });
});
