/**
 * Task 1 (H5/H6) — agent distribution surface + enroll-token hygiene.
 * TDD RED first.
 *
 * H5: install scripts + binary downloads stay anonymous (bootstrap needs
 * them), but discovery manifests (server-urls, msu-catalog, trivy/posture /
 * managers / packages manifests) require device identity or a user JWT.
 * H6: install scripts must not carry the enroll token on process command
 * lines — agents enroll via `-tokenEnv VMR_ENROLL_TOKEN`.
 */
import { describe, it, expect } from "vitest";
import request from "supertest";
import jwt from "jsonwebtoken";
import { app } from "../src/main.js";

const JWT_SECRET = process.env.JWT_SECRET || "dev_only_change_me_32_chars_min";
function bearer(role = "Operator") {
  return `Bearer ${jwt.sign({ sub: "surf-op", email: "surf-op@test.local", role, tenantId: "t_default" , ver: 1 }, JWT_SECRET, { expiresIn: "1h" })}`;
}

describe("agent distribution surface (H5/H6)", () => {
  it("install scripts stay anonymous (bootstrap)", async () => {
    const ps1 = await request(app).get("/api/v1/agent/install.ps1");
    expect(ps1.status).toBe(200);
    const sh = await request(app).get("/api/v1/agent/install.sh");
    expect(sh.status).toBe(200);
  }, 30000);

  it("server-urls (LAN topology) requires device-or-JWT, not anonymous", async () => {
    const anon = await request(app).get("/api/v1/agent/server-urls");
    expect(anon.status).toBe(401);
    const authed = await request(app).get("/api/v1/agent/server-urls").set("Authorization", bearer());
    expect(authed.status).toBe(200);
  }, 30000);

  it("mirror manifests require device-or-JWT, not anonymous", async () => {
    for (const p of [
      "/api/v1/agent/msu-catalog",
      "/api/v1/agent/trivy/manifest?os=windows&arch=amd64",
      "/api/v1/agent/posture/manifest",
      "/api/v1/agent/managers/manifest",
      "/api/v1/agent/packages/manifest",
    ]) {
      const anon = await request(app).get(p);
      expect(anon.status, p).toBe(401);
      const authed = await request(app).get(p).set("Authorization", bearer());
      expect(authed.status, p).toBe(200);
    }
  }, 60000);

  it("windows installer enrolls via -tokenEnv, never -token on the command line", async () => {
    const r = await request(app).get("/api/v1/agent/install.ps1?token=SECRET123");
    expect(r.status).toBe(200);
    expect(r.text).toContain("$env:VMR_ENROLL_TOKEN");
    expect(r.text).toContain("-tokenEnv VMR_ENROLL_TOKEN");
    expect(r.text).not.toContain("-token $Token");
    expect(r.text).not.toContain("SECRET123");
  }, 30000);

  it("win7 installer enrolls via -tokenEnv, never -token on the command line", async () => {
    const r = await request(app).get("/api/v1/agent/install-win7.ps1?token=SECRET123");
    expect(r.status).toBe(200);
    expect(r.text).toContain("$env:VMR_ENROLL_TOKEN");
    expect(r.text).toContain("-tokenEnv VMR_ENROLL_TOKEN");
    expect(r.text).not.toContain("-token $Token");
    expect(r.text).not.toContain("SECRET123");
  }, 30000);

  it("linux installer reads the token from the environment, never bakes it in", async () => {
    const r = await request(app).get("/api/v1/agent/install.sh?token=SECRET123");
    expect(r.status).toBe(200);
    expect(r.text).toContain("VMR_ENROLL_TOKEN");
    expect(r.text).not.toContain('TOKEN="SECRET123"');
    expect(r.text).not.toContain("SECRET123");
  }, 30000);
});
