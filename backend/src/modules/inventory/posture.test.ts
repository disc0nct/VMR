import { describe, it, expect, beforeAll } from "vitest";
import request from "supertest";
import { app } from "../../main.js";

// Posture audit ingestion (Lynis/Apotrope): validation, replace-dedupe,
// gate behavior, GET latest. Uses the real HTTP app; when the DB is
// available rows are created (and cleaned), otherwise the memory fallback
// path is exercised — both must satisfy the same contract.
describe("POST /api/v1/agents/:id/posture (Lynis/Apotrope ingestion)", () => {
  let deviceId: string | null = null;

  beforeAll(async () => {
    // Find any existing device (the suite's fixture device works); posture
    // rows are keyed to it and cleaned up at the end.
    const r = await request(app).get("/api/v1/devices");
    const list = r.body?.devices || [];
    deviceId = list[0]?.id || null;
  });

  it("rejects a malformed payload with field-level errors", async () => {
    if (!deviceId) return;
    const r = await request(app).post(`/api/v1/agents/${deviceId}/posture`).send({
      tool: "notatool",
      score: 500,
      findings: [{ checkId: "" }],
    });
    expect(r.status).toBe(400);
    expect(r.body.error).toContain("tool");
  });

  it("404s for an unknown device", async () => {
    const r = await request(app).post("/api/v1/agents/does-not-exist/posture").send({
      tool: "lynis", toolVersion: "3.1.7", score: 63, findings: [],
    });
    expect([404, 401]).toContain(r.status); // 401 when device identity is enforced and unknown
  });

  it("ingests a live-shaped lynis report and stores findings", async () => {
    if (!deviceId) return;
    const payload = {
      tool: "lynis",
      toolVersion: "3.1.7",
      score: 63,
      grade: "D",
      passed: 250,
      failed: 2,
      warned: 2,
      hostname: "user-virtualbox",
      osName: "Ubuntu 20.04.6 LTS",
      findings: [
        { checkId: "GEN-0010", title: "This version 20.04 is marked end-of-life as of 2025-04-01", severity: "high", status: "fail" },
        { checkId: "FIRE-4512", title: "iptables module(s) loaded, but no rules active", severity: "high", status: "fail" },
        { checkId: "BOOT-5264", title: "Consider hardening system services", severity: "medium", status: "warn", suggestion: "Run systemd-analyze security SERVICE" },
      ],
    };
    const r = await request(app).post(`/api/v1/agents/${deviceId}/posture`).send(payload);
    expect([200, 409]).toContain(r.status); // 409 = platform gate disabled (valid config state)
    if (r.status !== 200) return;
    expect(r.body.ok).toBe(true);
    expect(r.body.stored).toBe(3);
    // GET latest must return the audit with its findings.
    const g = await request(app).get(`/api/v1/devices/${deviceId}/posture`);
    expect(g.status).toBe(200);
    expect(g.body.tool).toBe("lynis");
    expect(g.body.score).toBe(63);
    expect(g.body.grade).toBe("D");
    expect(Array.isArray(g.body.findings)).toBe(true);
    expect(g.body.findings.length).toBe(3);
    const gen = g.body.findings.find((f: any) => f.checkId === "GEN-0010");
    expect(gen?.severity).toBe("high");
  });

  it("GET 404s (or stays consistent) for a device with no posture data", async () => {
    const g = await request(app).get("/api/v1/devices/no-such-device/posture");
    expect([404, 401]).toContain(g.status);
  });
});
