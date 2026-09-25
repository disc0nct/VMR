import { describe, it, expect, vi, afterEach } from "vitest";
import { signPlaybook, verifyPlaybookSignature, triggerAwxJob } from "./awx.js";

describe("awx", () => {
  it("sign+verify roundtrip", async () => {
    const content = "---\n- hosts: all\n";
    const { sig } = await signPlaybook(content);
    expect(await verifyPlaybookSignature(content, sig)).toBe(true);
  });
  it("AWX dispatch stubs without env", async () => {
    const r = await triggerAwxJob({ playbook: "windows_patch.yml", limit: "WKS-012", extraVars: { kb: "KB5034441" } });
    expect(r.stub).toBe(true);
  });
  afterEach(() => {
    vi.unstubAllGlobals();
    delete process.env.AWX_URL;
    delete process.env.AWX_TOKEN;
  });
  // AG-001: the AWX adapter is the ONE launch path for both the remediation
  // and the integration/policy routes, so it must return an explicit receipt
  // that binds the server-resolved template/target WITHOUT echoing the
  // extra_vars it was handed (they routinely carry pkg names and secrets).
  it("returns a server-bound launch receipt that never echoes extra_vars", async () => {
    process.env.AWX_URL = "https://awx.example";
    process.env.AWX_TOKEN = "test-token";
    let capturedUrl = "";
    let capturedBody: any = {};
    vi.stubGlobal("fetch", vi.fn(async (input: string | URL, init?: RequestInit) => {
      capturedUrl = String(input);
      capturedBody = JSON.parse(String(init?.body || "{}"));
      return new Response(JSON.stringify({ job: 77 }), { status: 201, headers: { "content-type": "application/json" } });
    }));
    const r = await triggerAwxJob({ playbook: "linux_patch.yml", limit: "host-a", extraVars: { pkg: "fixture-package", api_key: "p0-secret" }, templateId: 42 });
    expect(r.stub).toBe(false);
    expect(r.jobId).toBe("77");
    expect(r.jobIdNumber).toBe(77);
    expect(capturedUrl).toBe("https://awx.example/api/v2/job_templates/42/launch/");
    expect(capturedBody).toMatchObject({ limit: "host-a", extra_vars: { pkg: "fixture-package", vmr_playbook: "linux_patch.yml" } });
    expect(r.receipt).toMatchObject({ version: 1, templateId: "42", playbook: "linux_patch.yml", limit: "host-a", jobId: "77", stub: false, ok: true, status: 201 });
    // The receipt is an audit record, not a variable dump.
    expect(JSON.stringify(r.receipt)).not.toContain("p0-secret");
    expect(JSON.stringify(r.receipt)).not.toContain("fixture-package");
    expect(r.receipt.extraVarsHash).toMatch(/^[0-9a-f]{64}$/);
  });
  it("refuses a non-numeric template id and falls back to the configured one", async () => {
    process.env.AWX_URL = "https://awx.example";
    process.env.AWX_TEMPLATE_ID = "5";
    let capturedUrl = "";
    vi.stubGlobal("fetch", vi.fn(async (input: string | URL) => {
      capturedUrl = String(input);
      return new Response(JSON.stringify({ job: 5 }), { status: 201, headers: { "content-type": "application/json" } });
    }));
    await triggerAwxJob({ playbook: "linux_patch.yml", limit: "host-a", extraVars: {}, templateId: "../../api/v2/settings" as any });
    expect(capturedUrl).toBe("https://awx.example/api/v2/job_templates/5/launch/");
  });
});
