import { describe, expect, it } from "vitest";
import { canonicalEnvelopeBytes, signCommandEnvelope, verifyCommandEnvelope, simulateEnvelope } from "../../lib/command-envelope.js";

const privateKeyB64 = "auxpTW1kpnWTDgBAw0HWjMj3vxef8iHuWmjfrlB4RUY";
const publicKeyB64 = "FIrj6K8kYE_GRsZYe-WeDJVOCe2uOUVwz4sQdyFZB0M";
function fixture() {
  return { version: 1 as const, taskId: "task-1", deviceId: "device-1", tenantId: "tenant-1", action: "patch_install", params: { kb: "5066587", msuUrl: "https://vmr.example/msu", msuSha256: "a".repeat(64) }, dryRun: false, nonce: "nonce-1", issuedAt: "2026-09-25T00:00:00.000Z", expiresAt: "2026-09-25T00:05:00.000Z", artifacts: [{ kind: "msu", url: "https://vmr.example/msu", sizeBytes: 4, sha256: "a".repeat(64), keyId: "k1" }] };
}
it("signs every enriched field and rejects independent mutations", () => {
  const signed = signCommandEnvelope(fixture(), privateKeyB64);
  expect(signed.payloadHash).toMatch(/^[0-9a-f]{64}$/);
  expect(canonicalEnvelopeBytes(signed)).toEqual(canonicalEnvelopeBytes(signed));
  expect(verifyCommandEnvelope(signed, publicKeyB64)).toBe(true);
  for (const mutate of [(e: any) => { e.action = "software_remove"; }, (e: any) => { e.deviceId = "device-2"; }, (e: any) => { e.taskId = "task-2"; }, (e: any) => { e.dryRun = true; }, (e: any) => { e.artifacts[0].sha256 = "b".repeat(64); }]) {
    const changed = structuredClone(signed); mutate(changed); expect(verifyCommandEnvelope(changed, publicKeyB64)).toBe(false);
  }
});

// AG-002: the dry-run decision is made from the OUTER SIGNED field, on a signed
// envelope, before anything mutates. `simulateEnvelope` is that branch: it
// returns a bounded simulation plan and never calls the mutating callback.
const families = ["patch_install", "pkg_update", "software_remove", "service_disable", "registry_set", "firewall_rule", "config_hardening", "script_run_sandboxed", "wua_update", "system_reboot", "snapshot_create", "uninstall_agent", "self_update"];
describe("signed dry run", () => {
  it.each(families)("does not execute %s", (action) => {
    const calls: string[] = [];
    const result = simulateEnvelope({ version: 1, action, dryRun: true, params: { name: "fixture" }, artifacts: [] } as any, (name: string) => calls.push(name));
    expect(result).toMatchObject({ resultKind: "dry_run", simulated: true, exitCode: 0 });
    expect(calls).toEqual([]);
  });
  it("cannot be overridden by params.dryRun", () => {
    const result = simulateEnvelope({ version: 1, action: "pkg_update", dryRun: true, params: { dryRun: false }, artifacts: [] } as any, () => { throw new Error("executor called"); });
    expect(result.simulated).toBe(true);
  });
  // The published dry-run vector: the same bytes/sign the Go mirror verifies, so
  // the two languages cannot disagree about what "dry run" means.
  it("simulates the published cross-language dry-run vector", () => {
    const vector = signCommandEnvelope(
      { version: 1, taskId: "task-dry-1", deviceId: "device-dry-1", tenantId: "tenant-dry-1", action: "pkg_update", params: { pkg: "fixture-package", targetVersion: "1.0.0" }, dryRun: true, nonce: "nonce-dry-1", issuedAt: "2026-09-25T00:00:00.000Z", expiresAt: "2026-09-25T00:05:00.000Z", artifacts: [] },
      privateKeyB64,
    );
    expect(vector.payloadHash).toBe("6b0924ff122b7a406b268478dfff6d7d6662f60d8763dd83fd588a37951af44c");
    expect(vector.signature).toBe("ed25519:Kb3VGa3EUCuomlK0n1jjUtoMg8cZWUuOr9rV5If_2MwbVNXFZ3VQ-By1f6wUGgFeLHHI3vA26M7q7KWtgKQMAQ");
    expect(verifyCommandEnvelope(vector, publicKeyB64, { now: new Date("2026-09-25T00:01:00.000Z") })).toBe(true);
    const result = simulateEnvelope(vector, () => { throw new Error("executor called"); });
    expect(result).toMatchObject({ resultKind: "dry_run", simulated: true, exitCode: 0, taskId: "task-dry-1", deviceId: "device-dry-1", action: "pkg_update" });
  });
});
