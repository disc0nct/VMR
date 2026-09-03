import { describe, it, expect } from "vitest";
import request from "supertest";
import { app } from "../../main.js";

describe("agent install + heartbeat failover contract", () => {
  it("GET /agent/server-urls lists LAN urls with a primary", async () => {
    const r = await request(app).get("/api/v1/agent/server-urls");
    expect(r.status).toBe(200);
    expect(Array.isArray(r.body.urls)).toBe(true);
    expect(typeof r.body.primary).toBe("string");
    expect(r.body.primary.startsWith("http")).toBe(true);
  });

  it("install.sh bakes serverUrls failover list into config (no localhost default)", async () => {
    const r = await request(app).get("/api/v1/agent/install.sh?token=TESTTOKEN");
    expect(r.status).toBe(200);
    expect(r.text).toContain("TESTTOKEN");
    expect(r.text).toContain('"serverUrls":');
    // requested via localhost: must NOT bake localhost (unreachable from other machines)
    expect(r.text).not.toContain('"serverUrl":"http://localhost:');
  });

  it("install.sh honors explicit ?serverUrl= and keeps it first in the list", async () => {
    const r = await request(app).get("/api/v1/agent/install.sh?token=T&serverUrl=http://10.9.9.9:3001");
    expect(r.status).toBe(200);
    // SERVER_URL is baked at the top; config.json references it at install time
    expect(r.text).toContain('SERVER_URL="http://10.9.9.9:3001"');
    expect(r.text).toContain("FAILOVER_JSON='[\"http://10.9.9.9:3001\"");
  });

  it("install.ps1 bakes serverUrls failover list", async () => {
    const r = await request(app).get("/api/v1/agent/install.ps1?token=TESTTOKEN");
    expect(r.status).toBe(200);
    expect(r.text).toContain("serverUrls");
  });
});
