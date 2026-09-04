import { describe, it, expect } from "vitest";
import request from "supertest";
import jwt from "jsonwebtoken";
import { app } from "../../main.js";

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
function bearer(role: string) {
  const token = jwt.sign({ sub: 'test-' + role.toLowerCase(), email: `${role.toLowerCase()}@test.local`, role, tenantId: 't_default' }, JWT_SECRET, { expiresIn: '1h' });
  return `Bearer ${token}`;
}
const uid = () => Math.random().toString(36).slice(2, 8);

function policyBody() {
  return { type: 'scan_freq', name: 'rbac-' + uid(), configJson: { group: 'servers', cron: '0 2 * * *' } };
}

describe("RBAC matrix: enroll-token + policy writes", () => {
  it("Viewer -> 403 on enroll-token mint", async () => {
    const r = await request(app).post("/api/v1/auth/enroll-token").set("Authorization", bearer('Viewer')).send({ tenantId: 't_default' });
    expect(r.status).toBe(403);
  });

  it("Viewer -> 403 on policy create", async () => {
    const r = await request(app).post("/api/v1/policies").set("Authorization", bearer('Viewer')).send(policyBody());
    expect(r.status).toBe(403);
  });

  it("TenantAdmin -> success on tenant writes (enroll-token 200, policy create 201 + patch 200)", async () => {
    const t = await request(app).post("/api/v1/auth/enroll-token").set("Authorization", bearer('TenantAdmin')).send({ tenantId: 't_default' });
    expect(t.status).toBe(200);
    expect(typeof t.body.enrollToken).toBe('string');

    const c = await request(app).post("/api/v1/policies").set("Authorization", bearer('TenantAdmin')).send(policyBody());
    expect(c.status).toBe(201);
    const id = c.body.policy?.id;
    expect(typeof id).toBe('string');
    try {
      const p = await request(app).patch(`/api/v1/policies/${id}`).set("Authorization", bearer('TenantAdmin')).send({ name: 'rbac-updated-' + uid() });
      expect(p.status).toBe(200);
    } finally {
      await request(app).delete(`/api/v1/policies/${id}`).set("Authorization", bearer('TenantAdmin'));
    }
  });

  it("anonymous -> 401 on enroll-token mint + policy create", async () => {
    const e = await request(app).post("/api/v1/auth/enroll-token").send({ tenantId: 't_default' });
    expect(e.status).toBe(401);
    const p = await request(app).post("/api/v1/policies").send(policyBody());
    expect(p.status).toBe(401);
  });
});
