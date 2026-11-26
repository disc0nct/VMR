import { describe, expect, it } from "vitest";
import { patchPolicyConfig } from "./policy-config.js";

describe("patchPolicyConfig", () => {
  it("merges one field and preserves the rest", () => {
    const next = JSON.parse(patchPolicyConfig('{\n  "group": "servers",\n  "cron": "0 2 * * *"\n}', { criticality: 4 }));
    expect(next).toEqual({ group: "servers", cron: "0 2 * * *", criticality: 4 });
  });

  it("deletes an optional field instead of storing an empty string", () => {
    const next = JSON.parse(patchPolicyConfig('{"group":"servers","criticality":3}', { criticality: undefined }));
    expect(next).toEqual({ group: "servers" });
    const emptied = JSON.parse(patchPolicyConfig('{"group":"servers"}', { group: "" }));
    expect(emptied).toEqual({});
  });

  it("repairs an invalid draft rather than refusing the typed edit", () => {
    const next = JSON.parse(patchPolicyConfig("{ not json", { kev: "24h" }));
    expect(next).toEqual({ kev: "24h" });
  });

  it("keeps arrays and nested objects untouched", () => {
    const next = JSON.parse(patchPolicyConfig('{"allowActions":["pkg_update"],"requireApproval":true}', { riskThreshold: 60 }));
    expect(next.allowActions).toEqual(["pkg_update"]);
    expect(next.requireApproval).toBe(true);
    expect(next.riskThreshold).toBe(60);
  });
});
