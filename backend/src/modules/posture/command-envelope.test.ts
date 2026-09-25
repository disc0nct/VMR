import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { prisma } from "../../lib/prisma.js";
import { collectPostureCommands, collectPostureRemediationCommands } from "./routes.js";
import { verifyCommandEnvelope } from "../../lib/command-envelope.js";
import { serverPublicKeyB64 } from "../../lib/pki.js";

// AG-001: posture has its own command lifecycle (PostureAuditRequest /
// PostureRemediation, deliberately NOT RemediationTask). Both producers still
// emit ONE canonical signed CommandEnvelopeV1 - the agent refuses anything it
// cannot verify against the pinned server key.

const ids = { tenant: "p0-posture-tenant", device: "p0-posture-device", group: "p0-posture-group" };
let auditRequestIds: string[] = [];
let remediationIds: string[] = [];
let priorWindowSetting: string | null = null;

function expectCanonicalSignedEnvelope(command: any, action: string, taskId: string): void {
  expect(command).toMatchObject({ version: 1, action, deviceId: ids.device, dryRun: false });
  expect(command.taskId ?? command.id).toBe(taskId);
  expect(command.payloadHash).toMatch(/^[0-9a-f]{64}$/);
  expect(String(command.signature)).toMatch(/^ed25519:[A-Za-z0-9_-]+$/);
  expect(typeof command.nonce).toBe("string");
  expect(Number.isFinite(Date.parse(command.issuedAt))).toBe(true);
  expect(Number.isFinite(Date.parse(command.expiresAt))).toBe(true);
  expect(Date.parse(command.expiresAt)).toBeGreaterThan(Date.parse(command.issuedAt));
  expect(Array.isArray(command.artifacts)).toBe(true);
  expect(verifyCommandEnvelope(command, serverPublicKeyB64())).toBe(true);

  for (const mutate of [
    (c: any) => { c.dryRun = true; },
    (c: any) => { c.deviceId = "p0-posture-device-other"; },
    (c: any) => { c.taskId = c.taskId; c.action = action === "posture_audit" ? "script_run_sandboxed" : "posture_audit"; },
    (c: any) => { c.nonce = "replayed-nonce"; },
  ]) {
    const changed = structuredClone(command);
    mutate(changed);
    expect(verifyCommandEnvelope(changed, serverPublicKeyB64())).toBe(false);
  }
}

beforeEach(async () => {
  auditRequestIds = [];
  remediationIds = [];
  await prisma.tenant.upsert({ where: { id: ids.tenant }, update: {}, create: { id: ids.tenant, name: ids.tenant } });
  await prisma.device.upsert({
    where: { id: ids.device },
    update: {},
    create: { id: ids.device, tenantId: ids.tenant, hostname: "p0-posture-host", os: "Linux", osVersion: "1", arch: "amd64", group: ids.group } as any,
  });
  // The remediation collector honours the maintenance-window gate exactly like
  // the remediation module. This fixture pins the switch off so the test
  // asserts the ENVELOPE, not the current wall-clock window.
  const existing = await prisma.platformSetting.findUnique({ where: { key: "maintenance_windows" } }).catch(() => null);
  priorWindowSetting = existing ? String(existing.value) : null;
  await prisma.platformSetting.upsert({
    where: { key: "maintenance_windows" },
    update: { value: "false" },
    create: { key: "maintenance_windows", value: "false" } as any,
  });
});

afterEach(async () => {
  for (const id of auditRequestIds) await prisma.postureAuditRequest.deleteMany({ where: { id } }).catch(() => {});
  for (const id of remediationIds) await prisma.postureRemediation.deleteMany({ where: { id } }).catch(() => {});
  if (priorWindowSetting === null) await prisma.platformSetting.deleteMany({ where: { key: "maintenance_windows" } }).catch(() => {});
  else await prisma.platformSetting.update({ where: { key: "maintenance_windows" }, data: { value: priorWindowSetting } }).catch(() => {});
  await prisma.device.deleteMany({ where: { id: ids.device } }).catch(() => {});
  await prisma.tenant.deleteMany({ where: { id: ids.tenant } }).catch(() => {});
});

describe("posture command envelope", () => {
  it("signs every requested posture audit it delivers", async () => {
    const request = await prisma.postureAuditRequest.create({ data: { deviceId: ids.device, requestedBy: "p0-posture-op", status: "requested" } as any });
    auditRequestIds.push(request.id);
    const { commands, marked } = await collectPostureCommands(ids.device);
    expect(marked).toBe(true);
    const delivered = commands.find((c: any) => (c.taskId ?? c.id) === request.id);
    expect(delivered).toBeTruthy();
    expectCanonicalSignedEnvelope(delivered, "posture_audit", request.id);
    expect((await prisma.postureAuditRequest.findUnique({ where: { id: request.id } }))?.status).toBe("running");
  });

  it("signs every approved posture remediation it delivers", async () => {
    const remediation = await prisma.postureRemediation.create({
      data: {
        deviceId: ids.device,
        checkId: "P0-CHECK-1",
        title: "P0 posture remediation",
        action: "config_hardening",
        paramsJson: JSON.stringify({ key: "p0-fixture" }),
        status: "approved",
      } as any,
    });
    remediationIds.push(remediation.id);
    const { commands, marked } = await collectPostureRemediationCommands(ids.device);
    expect(marked).toBe(true);
    const delivered = commands.find((c: any) => (c.taskId ?? c.id) === remediation.id);
    expect(delivered).toBeTruthy();
    expectCanonicalSignedEnvelope(delivered, "config_hardening", remediation.id);
    expect(delivered.params).toMatchObject({ key: "p0-fixture" });
    expect((await prisma.postureRemediation.findUnique({ where: { id: remediation.id } }))?.status).toBe("dispatched");
  });
});
