import { describe, it, expect } from "vitest";
import { evaluateProvisionStreak, parseProvisionBlock, PROVISION_FAIL_ALERT_AFTER } from "./provision-health.js";

// Pure streak rule for agent manager-provision reports (heartbeat `provision`
// block). Server fires manager.provision_failed when a per-device+kind
// streak reaches PROVISION_FAIL_ALERT_AFTER, once per streak; a later
// success fires manager.provision_recovered and resets.
describe("evaluateProvisionStreak", () => {
  it("starts a streak at 1 on first failure, fires nothing", () => {
    const r = evaluateProvisionStreak({ count: 0, kind: null }, { kind: "choco-legacy", ok: false });
    expect(r.count).toBe(1);
    expect(r.kind).toBe("choco-legacy");
    expect(r.fireFailed).toBe(false);
    expect(r.fireRecovered).toBe(false);
  });

  it(`fires exactly on the ${PROVISION_FAIL_ALERT_AFTER}rd consecutive failure`, () => {
    const r = evaluateProvisionStreak(
      { count: PROVISION_FAIL_ALERT_AFTER - 1, kind: "choco-legacy" },
      { kind: "choco-legacy", ok: false },
    );
    expect(r.count).toBe(PROVISION_FAIL_ALERT_AFTER);
    expect(r.fireFailed).toBe(true);
    expect(r.fireRecovered).toBe(false);
  });

  it("does not re-fire past the threshold (fire-once per streak)", () => {
    const r = evaluateProvisionStreak(
      { count: PROVISION_FAIL_ALERT_AFTER, kind: "choco" },
      { kind: "choco", ok: false },
    );
    expect(r.count).toBe(PROVISION_FAIL_ALERT_AFTER + 1);
    expect(r.fireFailed).toBe(false);
  });

  it("a different kind restarts the streak at 1", () => {
    const r = evaluateProvisionStreak(
      { count: PROVISION_FAIL_ALERT_AFTER, kind: "choco-legacy" },
      { kind: "winget", ok: false },
    );
    expect(r.count).toBe(1);
    expect(r.kind).toBe("winget");
    expect(r.fireFailed).toBe(false);
  });

  it("success after failures recovers and resets (no double fire)", () => {
    const r = evaluateProvisionStreak(
      { count: PROVISION_FAIL_ALERT_AFTER, kind: "choco" },
      { kind: "choco", ok: true },
    );
    expect(r.count).toBe(0);
    expect(r.fireFailed).toBe(false);
    expect(r.fireRecovered).toBe(true);
  });

  it("success with no streak is silent", () => {
    const r = evaluateProvisionStreak({ count: 0, kind: null }, { kind: "choco", ok: true });
    expect(r.count).toBe(0);
    expect(r.fireFailed).toBe(false);
    expect(r.fireRecovered).toBe(false);
  });
});

describe("parseProvisionBlock", () => {
  it("accepts a well-formed block, trims and bounds fields", () => {
    const p = parseProvisionBlock({ kind: "choco-legacy", ok: false, error: "boom", at: "2026-09-12T13:00:00Z" });
    expect(p).toEqual({ kind: "choco-legacy", ok: false, error: "boom" });
  });

  it("accepts success blocks without error", () => {
    expect(parseProvisionBlock({ kind: "choco", ok: true })).toEqual({ kind: "choco", ok: true, error: null });
  });

  it("rejects garbage (null, wrong types, missing kind) with null", () => {
    for (const bad of [null, undefined, 42, "x", [], {}, { kind: "", ok: false }, { kind: 7, ok: false }, { ok: false }, { kind: "choco" }, { kind: "choco", ok: "yes" }]) {
      expect(parseProvisionBlock(bad)).toBeNull();
    }
  });
});
