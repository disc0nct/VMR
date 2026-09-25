/**
 * S3 lock: the agent-path JWT fallback is tenant-bound. A write-role JWT for
 * tenant X must not drive tenant Y's devices — the gate answers 404 (never
 * disclose cross-tenant existence). SuperAdmin bypasses (platform view).
 * req.user is populated so downstream tenant guards resolve correctly.
 */
import { describe, it, expect } from "vitest";
import request from "supertest";
import jwt from "jsonwebtoken";
import { app } from "../src/main.js";
import { prisma, isDbAvailable } from "../src/lib/prisma.js";

const JWT_SECRET = process.env.JWT_SECRET || "dev_only_change_me_32_chars_min";
const uid = () => Math.random().toString(36).slice(2, 8);
const TAG = uid();
const T_B = `t_s3_b_${TAG}`;

// P1 Task 3: one seeded principal PER ROLE (the session check compares the
// token's role claim against the current row), so the subject follows `role`.
const tok = (role: string, tenantId: string) =>
  `Bearer ${jwt.sign({ sub: `test-${role.toLowerCase()}`, email: `s3-${uid()}@test.local`, role, tenantId, ver: 1 }, JWT_SECRET, { expiresIn: "1h" })}`;

async function mkDeviceIn(tenantId: string) {
  const dev: any = await prisma.device.create({
    data: { id: `dev_s3_${TAG}_${tenantId.slice(-6)}`, tenantId, hostname: `s3-${TAG}`, os: "Linux", osVersion: "22.04", arch: "x64", criticality: 2, group: "default", certFingerprint: null } as any,
  });
  return dev;
}

describe("agent-path JWT tenant binding (S3)", () => {
  it("foreign-tenant Operator JWT cannot heartbeat another tenant's device (404); own-tenant can (200)", async () => {
    expect(await isDbAvailable(), "test.db required").toBe(true);
    let tenantB: any = null;
    try { tenantB = await prisma.tenant.create({ data: { id: T_B, name: T_B } as any }); } catch { tenantB = await prisma.tenant.findUnique({ where: { id: T_B } }); }
    const devB = await mkDeviceIn(tenantB.id);
    try {
      // Default-tenant operator (legacy 't_default' claim) on B's device -> 404.
      const foreign = await request(app).post(`/api/v1/agents/${devB.id}/heartbeat`)
        .set("Authorization", tok("Operator", "t_default")).send({ status: "online" });
      expect(foreign.status).toBe(404);
      // Garbage tenant claim -> 404 (no silent default fallback).
      const garbage = await request(app).post(`/api/v1/agents/${devB.id}/heartbeat`)
        .set("Authorization", tok("Operator", "no-such-tenant")).send({ status: "online" });
      expect(garbage.status).toBe(404);
      // Own-tenant operator -> through the gate (200 heartbeat).
      const own = await request(app).post(`/api/v1/agents/${devB.id}/heartbeat`)
        .set("Authorization", tok("Operator", tenantB.id)).send({ status: "online" });
      expect(own.status).toBe(200);
      // SuperAdmin with a foreign claim still passes (platform view).
      const sa = await request(app).post(`/api/v1/agents/${devB.id}/heartbeat`)
        .set("Authorization", tok("SuperAdmin", "t_default")).send({ status: "online" });
      expect(sa.status).toBe(200);
    } finally {
      try { await prisma.agent.deleteMany({ where: { deviceId: devB.id } }); } catch {}
      try { await prisma.device.delete({ where: { id: devB.id } }); } catch {}
      try { await prisma.tenant.delete({ where: { id: T_B } }); } catch {}
    }
  }, 30000);
});
