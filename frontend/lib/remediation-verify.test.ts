import { describe, expect, it } from "vitest";
import { canVerifyTask } from "./remediation-verify";

describe("canVerifyTask", () => {
  it("refuses a finding-less precheck/run_scan success", () => {
    // POST /:id/verify used to answer verified:false for these, flipping a
    // command that exited 0 to `failed`.
    expect(canVerifyTask({ action: "precheck", findingId: null })).toBe(false);
    expect(canVerifyTask({ action: "run_scan", findingId: null })).toBe(false);
  });

  it("allows a linked finding and the two device-truth actions", () => {
    expect(canVerifyTask({ action: "pkg_update", findingId: "f1" })).toBe(true);
    expect(canVerifyTask({ action: "self_update", findingId: null })).toBe(true);
    expect(canVerifyTask({ action: "offline_pkg_install", findingId: null })).toBe(true);
  });
});
