import { describe, it, expect } from "vitest";
import { signPlaybook, verifyPlaybookSignature } from "./awx.js";

describe("awx", () => {
  it("sign+verify roundtrip", async () => {
    const content = "---\n- hosts: all\n";
    const { sig } = await signPlaybook(content);
    expect(await verifyPlaybookSignature(content, sig)).toBe(true);
  });
  it("AWX dispatch stubs without env", async () => {
    const { triggerAwxJob } = await import("./awx.js");
    const r = await triggerAwxJob({ playbook: "windows_patch.yml", limit: "WKS-012", extraVars: { kb: "KB5034441" } });
    expect(r.stub).toBe(true);
  });
});
