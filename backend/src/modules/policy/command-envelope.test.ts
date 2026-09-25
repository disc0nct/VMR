import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import jwt from "jsonwebtoken";
import request from "supertest";
import { app } from "../../main.js";
import { prisma } from "../../lib/prisma.js";

const secret = process.env.JWT_SECRET || "dev_only_change_me_32_chars_min";
const ids = { tenant: "p0-policy-tenant", policy: "p0-policy-trigger", user: "p0-policy-user" };
let captured: { url: string; body: Record<string, unknown> } | undefined;
// P1 Task 3: a `ver`-bearing token is bound to the user's current session
// version, so the fixture principal must exist with a matching version.
function auth() { return `Bearer ${jwt.sign({ sub: ids.user, email: "p0-policy@test.local", role: "Operator", tenantId: ids.tenant, ver: 1 }, secret, { expiresIn: "1h" })}`; }
beforeEach(async () => {
  await prisma.tenant.upsert({ where: { id: ids.tenant }, update: {}, create: { id: ids.tenant, name: ids.tenant } });
  await prisma.user.upsert({ where: { id: ids.user }, update: { role: "Operator", enabled: true, sessionVersion: 1 }, create: { id: ids.user, email: "p0-policy@test.local", passwordHash: "fixture", role: "Operator", tenantId: ids.tenant, enabled: true, sessionVersion: 1 } });
  await prisma.policy.upsert({ where: { id: ids.policy }, update: {}, create: { id: ids.policy, tenantId: ids.tenant, type: "auto_remediate", name: "P0 policy trigger", configJson: JSON.stringify({ orchestrator: "awx", templateId: 42, limit: "host-a", extraVars: { pkg: "fixture-package" } }), enabled: true } });
  process.env.AWX_URL = "https://awx.example"; process.env.AWX_TOKEN = "test-token";
  captured = undefined;
  vi.stubGlobal("fetch", vi.fn(async (input: string | URL, init?: RequestInit) => { captured = { url: String(input), body: JSON.parse(String(init?.body || "{}")) }; return new Response(JSON.stringify({ job: 88 }), { status: 201, headers: { "content-type": "application/json" } }); }));
});
afterEach(async () => { vi.unstubAllGlobals(); delete process.env.AWX_URL; delete process.env.AWX_TOKEN; await prisma.policy.deleteMany({ where: { id: ids.policy } }); await prisma.user.deleteMany({ where: { id: ids.user } }); await prisma.tenant.deleteMany({ where: { id: ids.tenant } }); });
describe("policy AWX route boundary", () => {
  it("binds the real POST /policies/:id/trigger route to policy-owned values", async () => {
    const res = await request(app).post(`/api/v1/policies/${ids.policy}/trigger`).set("Authorization", auth()).send({ templateId: 99, limit: "host-b", extraVars: { secret: "injected" } });
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ triggered: true, jobId: 88 });
    expect(captured?.url).toContain("/api/v2/job_templates/42/launch/");
    expect(captured?.body).toMatchObject({ limit: "host-a", extra_vars: { pkg: "fixture-package" } });
    expect(JSON.stringify(captured)).not.toContain("host-b");
    expect(JSON.stringify(captured)).not.toContain("injected");
  });
});
