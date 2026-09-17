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

  it("POST /n8n/test enforces the guard before fetch", async () => {
    const src = fs.readFileSync(path.resolve(__dirname, "../src/modules/integration/routes.ts"), "utf8");
    const n8nIdx = src.indexOf("'/n8n/test'");
    expect(n8nIdx).toBeGreaterThan(-1);
    const n8nBody = src.slice(n8nIdx, n8nIdx + 8000);
    expect(n8nBody).toMatch(/isPrivateTarget/);
    expect(n8nBody).toMatch(/private target|private-target|PRIVATE/i);
  });

  it("webhook registration enforces the guard", async () => {
    const src = fs.readFileSync(path.resolve(__dirname, "../src/modules/integration/routes.ts"), "utf8");
    const whIdx = src.indexOf("'/webhooks'");
    expect(whIdx).toBeGreaterThan(-1);
    const uses = (src.match(/isPrivateTarget/g) || []).length;
    // definition + webhook registration + n8n test (min).
    expect(uses).toBeGreaterThanOrEqual(3);
  });
});
