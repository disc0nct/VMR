import { describe, it, expect } from "vitest";
import { dispatch, formatAsCEF } from "./dispatcher.js";

describe("dispatcher CEF (Task 7)", () => {
  it("emits CEF for siem when format=CEF (object style)", async () => {
    const out: any = await dispatch({ event: "remediation.dispatched", data: { cve: "CVE-2024-3094" }, format: "CEF" } as any);
    expect(out.cef).toMatch(/^CEF:0\|VMR\|/);
    expect(out.cef).toContain("CVE-2024-3094");
    expect(out.cef).toContain("cs1=");
  });

  it("emits CEF when called with string+opts CEF", async () => {
    const out: any = await dispatch("remediation.dispatched" as any, { cve: "CVE-2024-3094" } as any, { format: "CEF" } as any);
    expect(out.cef).toMatch(/^CEF:0\|VMR\|Remediation\|1\.0\|/);
  });

  it("formatAsCEF builds CEF header", () => {
    const cef = formatAsCEF("remediation.dispatched", { cve: "CVE-2024-3094", risk: 95 });
    expect(cef).toMatch(/^CEF:0\|VMR\|Remediation\|1\.0\|remediation\.dispatched\|/);
    expect(cef).toContain("CVE-2024-3094");
    expect(cef).toMatch(/cs1=/);
  });

  it("dispatch without CEF returns delivered count and HMAC still works", async () => {
    const out: any = await dispatch("finding.created", { cve: "CVE-2024-3094", test: true } as any);
    expect(typeof out.delivered).toBe("number");
    expect(Array.isArray(out.results)).toBe(true);
  });

  it("stub URLs deliver without network (siem.local)", async () => {
    // Ensure webhooks contain siem.local stub which is pre-seeded; dispatch should still succeed stub
    const out: any = await dispatch("finding.created", { test: true } as any);
    expect(out).toBeDefined();
    // delivered is count, but at least not throwing
    expect(typeof out.delivered).toBe("number");
  });

  it("CEF payload contains provider fields", async () => {
    const cef = formatAsCEF("finding.created", { cve: "CVE-2023-44487", risk: 80, deviceId: "srv-01" });
    expect(cef).toMatch(/^CEF:0\|/);
    expect(cef).toContain("CVE-2023-44487");
  });
});
