import { describe, expect, it } from "vitest";
import { canonicalEnvelopeBytes, signCommandEnvelope, verifyCommandEnvelope } from "../../lib/command-envelope.js";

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
