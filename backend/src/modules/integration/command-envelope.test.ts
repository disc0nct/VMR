import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import jwt from "jsonwebtoken";
import request from "supertest";
import { app } from "../../main.js";
import { prisma } from "../../lib/prisma.js";

const secret = process.env.JWT_SECRET || "dev_only_change_me_32_chars_min";
const ids = { tenant: "p0-awx-tenant", device: "p0-awx-device", task: "p0-awx-task", policy: "p0-awx-policy", user: "p0-awx-user" };
let capturedUrl = "";
let capturedBody: Record<string, unknown> = {};
// P1 Task 3: a token carrying `ver` is bound to the user's current session
// version, so the fixture principal must exist with a matching version (a
// ver-bearing token for an unknown user is now a 401, by design).
function auth() { return `Bearer ${jwt.sign({ sub: ids.user, email: "p0-awx@test.local", role: "Operator", tenantId: ids.tenant, ver: 1 }, secret, { expiresIn: "1h" })}`; }
function mockAwx() {
  vi.stubGlobal("fetch", vi.fn(async (input: string | URL, init?: RequestInit) => {
    capturedUrl = String(input);
    capturedBody = JSON.parse(String(init?.body || "{}"));
    return new Response(JSON.stringify({ job: 77 }), { status: 201, headers: { "content-type": "application/json" } });
  }));
}
beforeEach(async () => {
  await prisma.tenant.upsert({ where: { id: ids.tenant }, update: {}, create: { id: ids.tenant, name: ids.tenant } });
  await prisma.user.upsert({
    where: { id: ids.user },
    update: { role: "Operator", enabled: true, sessionVersion: 1 },
    create: { id: ids.user, email: "p0-awx@test.local", passwordHash: "fixture", role: "Operator", tenantId: ids.tenant, enabled: true, sessionVersion: 1 },
  });
  await prisma.device.upsert({ where: { id: ids.device }, update: {}, create: { id: ids.device, tenantId: ids.tenant, hostname: "host-a", os: "Linux", osVersion: "1", arch: "amd64" } });
  await prisma.remediationTask.upsert({ where: { id: ids.task }, update: {}, create: { id: ids.task, tenantId: ids.tenant, deviceId: ids.device, action: "pkg_update", paramsJson: JSON.stringify({ pkg: "fixture-package" }), payloadHash: "p".repeat(64), status: "scheduled" } });
  await prisma.policy.upsert({ where: { id: ids.policy }, update: {}, create: { id: ids.policy, tenantId: ids.tenant, type: "auto_remediate", name: "P0 AWX", configJson: JSON.stringify({ orchestrator: "awx", templateId: 42, extraVars: { pkg: "fixture-package" } }), enabled: true } });
  process.env.AWX_URL = "https://awx.example";
  process.env.AWX_TOKEN = "test-token";
  capturedUrl = ""; capturedBody = {}; mockAwx();
});
afterEach(async () => {
  vi.unstubAllGlobals();
  await prisma.remediationTask.deleteMany({ where: { id: ids.task } });
  await prisma.policy.deleteMany({ where: { id: ids.policy } });
  await prisma.device.deleteMany({ where: { id: ids.device } });
  await prisma.user.deleteMany({ where: { id: ids.user } });
  await prisma.tenant.deleteMany({ where: { id: ids.tenant } });
  delete process.env.AWX_URL; delete process.env.AWX_TOKEN;
});
describe("integration AWX route boundary", () => {
  it("uses the production route and ignores caller-selected template, target, and variables", async () => {
    const res = await request(app).post("/api/v1/integrations/awx/dispatch").set("Authorization", auth()).send({ taskId: ids.task, templateId: 99, limit: "host-b", extraVars: { secret: "injected" } });
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ dispatched: true, jobId: 77 });
    expect(capturedUrl).toContain("/api/v2/job_templates/42/launch/");
    expect(capturedBody).toMatchObject({ limit: "host-a", extra_vars: { pkg: "fixture-package" } });
    expect(JSON.stringify(capturedBody)).not.toContain("host-b");
    expect(JSON.stringify(capturedBody)).not.toContain("injected");
  });
});
