import { describe, expect, it } from "vitest";
import { buildSelfUpdateCommand, agentBinaryFile } from "./routes.js";
import { canonicalEnvelopeBytes, verifyCommandEnvelope } from "../../lib/command-envelope.js";
import { serverPublicKeyB64 } from "../../lib/pki.js";

// AG-001: the self_update command is the one producer that hands the agent a
// URL to download and execute. The URL, its size, and its digest must be inside
// the signed artifact array - a bare params.binaryUrl would be exactly the
// unsigned download path this task closes.

const artifact = {
  deviceId: "p0-selfupdate-device",
  binaryFile: "vmr-agent-linux-amd64",
  url: "https://vmr.example/api/v1/agent/download/vmr-agent-linux-amd64",
  sizeBytes: 4_321,
  sha256: "c".repeat(64),
  keyId: "p0-command-key",
};

describe("self-update command envelope", () => {
  it("binds the download URL, size, and digest to the signed artifact record", () => {
    const envelope = buildSelfUpdateCommand(artifact);
    expect(envelope).toMatchObject({
      version: 1,
      deviceId: artifact.deviceId,
      action: "self_update",
      dryRun: false,
    });
    expect(envelope.taskId).toMatch(new RegExp(`^selfupdate-${artifact.deviceId}-\\d+$`));
    expect(envelope.tenantId).toBeNull();
    // params and the signed artifact array describe the SAME bytes.
    expect(envelope.params).toMatchObject({ binaryUrl: artifact.url, binarySha256: artifact.sha256 });
    expect(envelope.artifacts).toHaveLength(1);
    expect(envelope.artifacts[0]).toMatchObject({
      kind: "agent-binary",
      url: artifact.url,
      sizeBytes: artifact.sizeBytes,
      sha256: artifact.sha256,
      keyId: artifact.keyId,
    });
    expect(verifyCommandEnvelope(envelope, serverPublicKeyB64())).toBe(true);
    expect(canonicalEnvelopeBytes(envelope).toString("utf8")).toContain('"artifacts":[{');

    for (const mutate of [
      (e: any) => { e.params.binaryUrl = "https://attacker.example/evil"; },
      (e: any) => { e.params.binarySha256 = "d".repeat(64); },
      (e: any) => { e.artifacts[0].sizeBytes = 1; },
      (e: any) => { e.artifacts[0].keyId = "other-key"; },
    ]) {
      const changed = structuredClone(envelope);
      mutate(changed);
      expect(verifyCommandEnvelope(changed, serverPublicKeyB64())).toBe(false);
    }
  });

  it("never emits a download command without a complete artifact record", () => {
    for (const bad of [
      { ...artifact, url: "" },
      { ...artifact, sha256: "not-a-digest" },
      { ...artifact, sizeBytes: -1 },
      { ...artifact, keyId: "" },
    ]) {
      expect(() => buildSelfUpdateCommand(bad as any)).toThrow();
    }
  });

  it("keeps the build-family flavor router honest for the artifact it names", () => {
    expect(agentBinaryFile({ os: "Windows", osVersion: "Windows 10", osBuild: "19045.1" })).toBe("vmr-agent-windows-amd64.exe");
    expect(agentBinaryFile({ os: "Windows 7", osVersion: "Windows 7", osBuild: "7601.24560" })).toBe("vmr-agent-windows-amd64-win7.exe");
    expect(agentBinaryFile({ os: "Linux", arch: "amd64" })).toBe("vmr-agent-linux-amd64");
  });
});
