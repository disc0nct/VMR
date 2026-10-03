/**
 * C2 regression: DELETE /devices/:id must dispatch a REAL signed CommandEnvelopeV1.
 *
 * The route used to build the REMOVED legacy command shape
 * `{ id, action: 'uninstall_agent', params, payloadHash, signature }` with a
 * 16-hex short hash signed by pki.signCommand. AG-001 replaced that shape with a
 * canonical envelope whose identity field is `taskId`, and the Go agent's
 * decodeCommandEnvelope REJECTS the old shape (unsupported field "id"). So the
 * uninstall command was silently dropped, the route still answered 202
 * uninstall_pending, and the device was never removed: the feature was dead
 * while every response said it was pending.
 *
 * This is a BEHAVIOURAL test. It calls the real Express route and observes the
 * real realtime delivery through the long-poll waiter registry, which is
 * literally what an agent is: a registered waiter that receives the exact array
 * the route handed to pushCommands. It asserts nothing about source text - a
 * source-text test for this exact defect shipped and passed vacuously because
 * its regex was pinned to a variable name the production code does not use.
 */
import { describe, it, expect } from "vitest";
import request from "supertest";
import jwt from "jsonwebtoken";
import { app } from "../../main.js";
import { prisma, isDbAvailable } from "../../lib/prisma.js";
import { waitForCommands, hasWaiter } from "../../lib/realtime.js";
import { verifyCommandEnvelope } from "../../lib/command-envelope.js";
import { serverPublicKeyB64 } from "../../lib/pki.js";
import { hashCommandNonce } from "../../lib/command-store.js";
import { requireDb } from '../../../tests/require-db.js';

const JWT_SECRET = process.env.JWT_SECRET || "dev_only_change_me_32_chars_min";
const bearer = (role: string) =>
  `Bearer ${jwt.sign({ sub: "test-" + role.toLowerCase(), email: `${role.toLowerCase()}@test.local`, role, tenantId: "t_default", ver: 1 }, JWT_SECRET, { expiresIn: "1h" })}`;
const op = () => bearer("Operator");
const uid = () => Math.random().toString(36).slice(2, 10);

async function createOnlineDevice(hostname: string) {
  let tenant = await prisma.tenant.findFirst({ where: { name: "default" } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: "default" } as any });
  const dev: any = await prisma.device.create({
    data: { id: "dev_uninst_" + uid(), tenantId: tenant.id, hostname, os: "Linux", osVersion: "22.04", arch: "x64" } as any,
  });
  await prisma.agent.create({
    data: { deviceId: dev.id, version: "0.1.0", status: "active", lastHeartbeat: new Date() } as any,
  });
  return dev;
}

async function dropDevice(dev: { id: string }, taskIds: string[]) {
  for (const taskId of taskIds) {
    await prisma.commandResultReceipt.deleteMany({ where: { taskId } }).catch(() => {});
    await prisma.commandNonce.deleteMany({ where: { taskId } }).catch(() => {});
    await prisma.remediationTask.deleteMany({ where: { id: taskId } }).catch(() => {});
  }
  await prisma.agent.deleteMany({ where: { deviceId: dev.id } }).catch(() => {});
  await prisma.device.deleteMany({ where: { id: dev.id } }).catch(() => {});
}

/** The one shape the Go agent's decoder accepts; anything else is dropped. */
const ENVELOPE_FIELDS = [
  "version", "taskId", "deviceId", "tenantId", "action", "params", "dryRun",
  "nonce", "issuedAt", "expiresAt", "artifacts", "payloadHash", "signature",
];

describe("DELETE /devices/:id dispatch shape (C2)", () => {
  it("pushes a real signed envelope, never the removed legacy command shape", async () => {
        await requireDb('uninstall-envelope');
    const dev = await createOnlineDevice("uninst-envelope-" + uid());

    // A registered long-poll waiter IS an agent: it receives the exact array the
    // route handed to pushCommands.
    const waiter = waitForCommands(dev.id, 5_000);
    expect(hasWaiter(dev.id)).toBe(true);

    const r = await request(app).delete(`/api/v1/devices/${dev.id}`).set("Authorization", op());
    const delivered = (await waiter) as any[] | null;

    expect(r.status).toBe(202);
    expect(r.body.status).toBe("uninstall_pending");

    // The command really reached the device channel (a 202 that dispatched
    // nothing is exactly the defect this test exists to catch).
    expect(Array.isArray(delivered)).toBe(true);
    expect((delivered || []).length).toBeGreaterThan(0);

    for (const cmd of delivered || []) {
      // No legacy identity field, on ANY pushed command.
      expect(Object.prototype.hasOwnProperty.call(cmd, "id")).toBe(false);
      // Full canonical envelope, field for field.
      for (const field of ENVELOPE_FIELDS) {
        expect(Object.prototype.hasOwnProperty.call(cmd, field), `missing ${field}`).toBe(true);
      }
      expect(cmd.version).toBe(1);
      expect(cmd.action).toBe("uninstall_agent");
      expect(cmd.deviceId).toBe(dev.id);
      expect(typeof cmd.taskId).toBe("string");
      expect(cmd.taskId.length).toBeGreaterThan(0);
      expect(Number.isFinite(Date.parse(cmd.issuedAt))).toBe(true);
      expect(Number.isFinite(Date.parse(cmd.expiresAt))).toBe(true);
      expect(Array.isArray(cmd.artifacts)).toBe(true);
      expect(String(cmd.signature)).toMatch(/^ed25519:[A-Za-z0-9_-]{86}$/);
      expect(String(cmd.payloadHash)).toMatch(/^[0-9a-f]{64}$/);
      // A REAL signature over the canonical bytes, not a short mutable hash.
      expect(String(cmd.payloadHash)).not.toMatch(/^sha256:/);
      expect(verifyCommandEnvelope(cmd, serverPublicKeyB64())).toBe(true);
      // And the task id the command names is the one the route persisted.
      expect(cmd.taskId).toBe(r.body.taskId);
    }

    // The persisted row carries the real envelope signature, not signCommand's
    // 16-hex short hash over JSON.stringify(params).
    const task: any = await prisma.remediationTask.findUnique({ where: { id: r.body.taskId } });
    expect(task).toBeTruthy();
    expect(String(task.signature)).toMatch(/^ed25519:[A-Za-z0-9_-]{86}$/);
    expect(String(task.payloadHash)).toMatch(/^[0-9a-f]{64}$/);
    expect(task.status).toBe("dispatched");

    // The result path can actually be reached: a recorded, ready nonce attempt
    // exists for this delivery, so a device-signed result is acceptable.
    const attempts = await prisma.commandNonce.findMany({ where: { taskId: r.body.taskId } });
    expect(attempts.length).toBe(1);
    expect(attempts[0].state).toBe("ready");
    expect(attempts[0].nonceHash).toBe(hashCommandNonce(String(delivered![0].nonce)));
    expect(String(attempts[0].envelopeJson)).not.toContain(String(delivered![0].nonce));

    await dropDevice(dev, [r.body.taskId]);
  });

  it("holds the uninstall command while its attempt is open, and re-delivers it as a fresh signed envelope once it resolves", async () => {
        await requireDb('uninstall-envelope');
    const dev = await createOnlineDevice("uninst-redeliver-" + uid());
    const r = await request(app).delete(`/api/v1/devices/${dev.id}`).set("Authorization", op());
    expect(r.status).toBe(202);
    const taskId = r.body.taskId;

    // The DELETE already signed an envelope and pushed it to the device channel
    // (asserted in the first case), so a durable attempt for it exists and is
    // OPEN. AG-022: the next heartbeat must NOT re-sign it. Before that, every
    // `dispatched` row went back on the wire every ~30s and the only thing that
    // stopped a rebooted agent from deleting itself twice was its own
    // process-local dedup set - which is the defect, not a safety property.
    const hb = await request(app).post(`/api/v1/agents/${dev.id}/heartbeat`).set("Authorization", op()).send({ status: "online" });
    expect(hb.status).toBe(200);
    const cmd = (hb.body.commands || []).find((c: any) => c.taskId === taskId);
    expect(cmd, "an open attempt must suppress the re-delivery").toBeFalsy();
    // POSITIVE CONTROL: the heartbeat itself worked, and it says why it withheld.
    // Without this, "no command" would be satisfied by a route that delivered
    // nothing at all.
    const held = (hb.body.suppressed || []).find((s: any) => String(s.taskId) === String(taskId));
    expect(held, "the withheld command must be named on the wire").toBeTruthy();
    expect(Number(held.attempt)).toBe(1);
    expect(await prisma.commandNonce.count({ where: { taskId } })).toBe(1);

    // Once the attempt is resolved (what accepting a device-signed result does),
    // the task drains again - as a FRESH canonical envelope, never the removed
    // legacy shape, and as a new attempt rather than a replayed nonce.
    await prisma.commandNonce.updateMany({ where: { taskId }, data: { consumedAt: new Date() } });
    const hb2 = await request(app).post(`/api/v1/agents/${dev.id}/heartbeat`).set("Authorization", op()).send({ status: "online" });
    expect(hb2.status).toBe(200);
    const again = (hb2.body.commands || []).find((c: any) => c.taskId === taskId);
    expect(again, "a resolved attempt must release the uninstall command").toBeTruthy();
    expect(Object.prototype.hasOwnProperty.call(again, "id")).toBe(false);
    expect(verifyCommandEnvelope(again, serverPublicKeyB64())).toBe(true);
    expect(Number(again.nonce)).not.toBe(0);
    expect(await prisma.commandNonce.count({ where: { taskId } })).toBe(2);

    await dropDevice(dev, [taskId]);
  });
});
