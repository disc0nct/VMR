import { describe, it, expect } from "vitest";
import { checkKbInstallable } from "./routes.js";

/**
 * KB-gate refusal guidance (E2E-2 recommendation): refusals must tell the
 * operator HOW to fix the situation — which MSU to cache, where — instead of
 * only naming the problem. checkKbInstallable is hermetic: MSRC/NVD lookups
 * fail-soft to intelUnreachable, and the catalog comes from
 * agent/dist/msu-catalog.json (shipped with real hashes: 4577586, 5066587).
 */
describe("KB gate refusal guidance", () => {
  it("catalog-miss refusal carries the concrete fix + kb-lookup path", async () => {
    // A KB number guaranteed absent from the shipped catalog.
    const task = { id: "t1", action: "patch_install", findingId: null, deviceId: "dev_x", paramsJson: JSON.stringify({ kb: "1111111" }) };
    const gate = await checkKbInstallable(task);
    expect(gate.ok).toBe(false);
    expect(gate.reason).toBe("catalog-miss");
    expect(gate.message).toContain("msu-catalog.json");
    // Guidance contract (the E2E ask): tell the operator what to cache, where.
    expect(gate.fixPath).toContain("KB1111111");
    expect(gate.fixPath).toContain("agent/dist/msu/");
    expect(gate.fixPath).toContain("sha256");
    expect(gate.fixPath).toContain("kb-fetch/1111111"); // auto-fetch pointer (no manual drop needed)
    expect(gate.kbLookup).toBeNull(); // no findingId -> no CVE -> no lookup link
  });

  it("no-finding catalogued dispatch stays allowed (the real-install path)", async () => {
    // Live E2E regression guard: with no findingId the catalog alone judges,
    // so a catalogued KB must schedule (KB4577586 is shipped catalogued).
    const task = { id: "t2", action: "patch_install", findingId: null, deviceId: "dev_x", paramsJson: JSON.stringify({ kb: "4577586" }) };
    const gate = await checkKbInstallable(task);
    expect(gate.ok).toBe(true);
    expect(gate.bestKb).toBe("4577586");
    // Guidance rides along even on the happy path (UI renders it pre-dispatch).
    expect(gate.fixPath).toContain("KB4577586");
    expect(gate.kbLookup).toBeNull();
  });

  it("fixPath lists already-cached alternatives so the operator can pivot", async () => {
    const task = { id: "t3", action: "patch_install", findingId: null, deviceId: "dev_x", paramsJson: JSON.stringify({ kb: "2222222" }) };
    const gate = await checkKbInstallable(task);
    expect(gate.fixPath).toContain("Already cached: KB4577586, KB5066587");
  });
});
