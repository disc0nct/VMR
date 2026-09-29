import { describe, it, expect } from "vitest";
import request from "supertest";
import jwt from "jsonwebtoken";
import { app } from "../../main.js";
import { prisma, isDbAvailable } from "../../lib/prisma.js";
import { requireDb } from '../../../tests/require-db.js';

/**
 * Terminal-state guard on schedule + timeout-evidence preservation (live
 * incident 2026-09-10): a failed task was re-scheduled by a stray call,
 * resurrecting it to dispatched; the timeout sweeper then overwrote the
 * agent's real exit-127 result with a bare timeout marker. Two rules now:
 *  1. schedule refuses terminal states (409 CONFLICT) — retries create a
 *     NEW task row (auto_retry), never reuse the old one.
 *  2. The timeout sweeper overlays its marker onto any agent-supplied
 *     resultJson instead of replacing it (exitCode/stdout survive).
 */
const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const op = () => `Bearer ${jwt.sign({ sub: 'test-operator', email: 'op@test.local', role: 'Operator', tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
const uid = () => Math.random().toString(36).slice(2, 8);

async function setup() {
  let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
  const dev: any = await prisma.device.create({
    data: { id: 'dev_term_' + uid(), tenantId: tenant.id, hostname: 'term-' + uid(), os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'servers' } as any,
  });
  return { tenant, dev };
}

async function cleanup(deviceId: string) {
  try { await prisma.remediationTask.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.agent.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.scan.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.device.delete({ where: { id: deviceId } }); } catch {}
}

async function makeScheduledTask(deviceId: string) {
  const c = await request(app).post("/api/v1/remediations").set("Authorization", op()).send({
    deviceId, action: "pkg_update", params: { pkg: "term-probe-pkg", targetVersion: "1.0" },
  });
  expect(c.status).toBe(201);
  const id = c.body.task.id;
  await request(app).post(`/api/v1/remediations/${id}/approve`).set("Authorization", op()).send({});
  return id;
}

describe("schedule terminal-state guard", () => {
  it("refuses to schedule a failed task (409 CONFLICT)", async () => {
        await requireDb('schedule-terminal-guard');
    const { dev } = await setup();
    try {
      const id = await makeScheduledTask(dev.id);
      // Drive it to failed via a tool-missing result (exercises the real path).
      const res = await request(app).post(`/api/v1/remediations/${id}/result`).set("Authorization", op()).send({
        exitCode: 0, stdout: "winget : command not found", preHash: "sha256:x", postHash: "sha256:y",
      });
      expect(res.status).toBe(200);
      expect(res.body.task.status).toBe("failed");
      // Stray re-schedule must be refused, not resurrect the task.
      const sched = await request(app).post(`/api/v1/remediations/${id}/schedule`).set("Authorization", op()).send({ windowId: "immediate", force: true });
      expect(sched.status).toBe(409);
      expect(sched.body.code).toBe("CONFLICT");
      const after = await request(app).get(`/api/v1/remediations/${id}`).set("Authorization", op());
      expect(after.body.task.status).toBe("failed");
    } finally {
      await cleanup(dev.id);
    }
  });

  it("still schedules a scheduled task (idempotent re-dispatch path intact)", async () => {
        await requireDb('schedule-terminal-guard');
    const { dev } = await setup();
    try {
      const id = await makeScheduledTask(dev.id);
      const s1 = await request(app).post(`/api/v1/remediations/${id}/schedule`).set("Authorization", op()).send({ windowId: "immediate", force: true });
      expect([200, 201]).toContain(s1.status);
      const s2 = await request(app).post(`/api/v1/remediations/${id}/schedule`).set("Authorization", op()).send({ windowId: "immediate", force: true });
      expect([200, 201]).toContain(s2.status);
    } finally {
      await cleanup(dev.id);
    }
  });
});
