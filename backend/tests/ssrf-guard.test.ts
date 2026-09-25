/**
 * Task 1 (H3) — SSRF private-range guard on outbound integration fetches.
 * TDD RED first: isPrivateTarget() does not exist yet; POST /n8n/test and
 * webhook registration fetch attacker-influenced URLs with no DNS+range
 * check (loopback / RFC-1918 / link-local / 0.0.0.0 / non-http(s)).
 */
import { describe, it, expect } from "vitest";
import fs from "node:fs";
import path from "node:path";

async function guard(): Promise<(raw: string) => Promise<boolean>> {
  const mod: any = await import("../src/modules/integration/routes.js");
  return mod.isPrivateTarget;
}

describe("isPrivateTarget DNS+range guard (H3)", () => {
  it("is exported from the integration routes module", async () => {
    expect(typeof await guard()).toBe("function");
  });

  it("rejects loopback, RFC-1918, link-local, unspecified and non-http(s) targets", async () => {
    const isPrivateTarget = await guard();
    expect(await isPrivateTarget("http://127.0.0.1/hook")).toBe(true);
    expect(await isPrivateTarget("http://10.0.0.5/hook")).toBe(true);
    expect(await isPrivateTarget("http://172.16.5.4/hook")).toBe(true);
    expect(await isPrivateTarget("http://172.31.255.1/hook")).toBe(true);
    expect(await isPrivateTarget("http://192.168.1.1/hook")).toBe(true);
    expect(await isPrivateTarget("http://169.254.169.254/latest/meta-data")).toBe(true);
    expect(await isPrivateTarget("http://0.0.0.0/hook")).toBe(true);
    expect(await isPrivateTarget("http://[::1]/hook")).toBe(true);
    expect(await isPrivateTarget("ftp://example.com/hook")).toBe(true);
    expect(await isPrivateTarget("file:///etc/passwd")).toBe(true);
    expect(await isPrivateTarget("not-a-url")).toBe(true);
  });

  it("allows genuine public targets", async () => {
    const isPrivateTarget = await guard();
    expect(await isPrivateTarget("https://8.8.8.8/hook")).toBe(false);
    expect(await isPrivateTarget("http://172.32.0.1/hook")).toBe(false); // just outside 172.16/12
    expect(await isPrivateTarget("http://192.167.0.1/hook")).toBe(false); // just outside 192.168/16
  });

  it("POST /n8n/test refuses link-local targets live (400 PRIVATE_TARGET, no fetch)", async () => {
    // Behavioral negative (P2): the old source-presence assertion passed on
    // bypasses added elsewhere — this proves the live route refuses.
    const request = (await import("supertest")).default;
    const { app } = await import("../src/main.js");
    const jwt = (await import("jsonwebtoken")).default;
    const { testJwtSecret } = await import("./jwt-test-helper.js");
    const token = `Bearer ${jwt.sign({ sub: "ssrf-op", email: "ssrf@test.local", role: "Operator", tenantId: "t_default" , ver: 1 }, testJwtSecret(), { expiresIn: "1h" })}`;
    const r = await request(app).post("/api/v1/integrations/n8n/test").set("Authorization", token).send({ url: "http://169.254.169.254/latest/meta-data" });
    expect(r.status).toBe(400);
    expect(r.body.code).toBe("PRIVATE_TARGET");
  });

  it("webhook registration enforces the guard", async () => {
    const src = fs.readFileSync(path.resolve(__dirname, "../src/modules/integration/routes.ts"), "utf8");
    const whIdx = src.indexOf("'/webhooks'");
    expect(whIdx).toBeGreaterThan(-1);
    const uses = (src.match(/isPrivateTarget/g) || []).length;
    // definition + webhook registration + n8n test (min).
    expect(uses).toBeGreaterThanOrEqual(3);
  });

  it("v6 link-local is fe80::/10 only (fe00::/8 was over-broad)", async () => {
    const isPrivateTarget = await guard();
    expect(await isPrivateTarget("http://[fe80::1]/hook")).toBe(true);
    expect(await isPrivateTarget("http://[febf::1]/hook")).toBe(true);
    // Reserved/unassigned inside the old fe00::/8 blanket — not link-local.
    expect(await isPrivateTarget("http://[fec0::1]/hook")).toBe(false);
    expect(await isPrivateTarget("http://[fe00::1]/hook")).toBe(false);
  });

  it("stored-webhook dispatch re-resolves + refuses private targets before fetch", async () => {
    const routesMod: any = await import("../src/modules/integration/routes.js");
    const dispMod: any = await import("../src/modules/integration/dispatcher.js");
    const uid = Math.random().toString(36).slice(2, 8);
    const event = `ssrf.dispatch.probe.${uid}`;
    const wh = { id: `wh_ssrf_${uid}`, url: "http://127.0.0.1:9/vmr-ssrf-probe", event, enabled: true };
    routesMod.webhooks.push(wh);
    try {
      const result: any = await dispMod.dispatch(event, { probe: true });
      // The seeded '*' demo webhook may stub-deliver the same event — assert
      // on OUR webhook's own entry: refused before fetch, never delivered.
      const mine = (result.results || []).find((r: any) => r.webhookId === wh.id);
      expect(mine?.ok).toBe(false);
      // Refusal (not a connection error): the body must say private-target.
      expect(String(mine?.body || "")).toMatch(/private/i);
    } finally {
      const i = routesMod.webhooks.findIndex((w: any) => w.id === wh.id);
      if (i >= 0) routesMod.webhooks.splice(i, 1);
    }
  });
});
