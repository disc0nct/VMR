import { afterEach, describe, expect, it } from "vitest";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createServer, type Server } from "node:http";
import request from "supertest";
import { app } from "../../main.js";
import { resolveBootstrapOrigin } from "../../lib/net.js";
import { signArtifactManifest, verifyArtifactManifest } from "../../lib/artifact-manifest.js";
import { __setCommandKeyForTests, __clearTrustMaterialForTests } from "../../lib/pki.js";

const nodeEnv = process.env.NODE_ENV;
const publicUrl = process.env.VMR_PUBLIC_URL;

const privateKeyB64 = "auxpTW1kpnWTDgBAw0HWjMj3vxef8iHuWmjfrlB4RUY";
const publicKeyB64 = "FIrj6K8kYE_GRsZYe-WeDJVOCe2uOUVwz4sQdyFZB0M";

// Dev `resolveServerUrl` deliberately ignores a LOOPBACK VMR_PUBLIC_URL (a
// remote agent must never bake `localhost`), so the same-origin fixture has to
// listen on a real local address for the installer to accept its manifest.
function fixtureHost(): string {
  for (const addresses of Object.values(os.networkInterfaces())) {
    const ipv4 = (addresses || []).find((a) => a && a.family === "IPv4" && !a.internal);
    if (ipv4) return ipv4.address;
  }
  throw new Error("no non-loopback local address available for the manifest fixture");
}

afterEach(() => {
  if (nodeEnv === undefined) delete process.env.NODE_ENV;
  else process.env.NODE_ENV = nodeEnv;
  if (publicUrl === undefined) delete process.env.VMR_PUBLIC_URL;
  else process.env.VMR_PUBLIC_URL = publicUrl;
});

describe("bootstrap trust", () => {
  it.each(["/api/v1/agent/install.ps1", "/api/v1/agent/install-win7.ps1", "/api/v1/agent/install.sh"])("pins configured origin for %s", async (route) => {
    process.env.NODE_ENV = "production";
    process.env.VMR_PUBLIC_URL = "https://vmr.example";
    expect(resolveBootstrapOrigin({ query: { serverUrl: "https://attacker.example/evil" }, protocol: "https", get: () => "attacker.example" } as any)).toEqual({ origin: "https://vmr.example", source: "configured" });
    const res = await request(app).get(route).query({ serverUrl: "https://attacker.example/evil" });
    expect(res.status).toBe(400);
    expect(res.text).toContain("BOOTSTRAP_ORIGIN_CONFLICT");
    expect(res.text).not.toContain("attacker.example");
  });

  it("never widens the configured origin from Host or forwarded headers", () => {
    process.env.VMR_PUBLIC_URL = "https://vmr.example/ignored-path/";
    const result = resolveBootstrapOrigin({
      query: { serverUrl: "https://attacker.example/evil" },
      protocol: "http",
      get: (name: string) => name === "host" ? "attacker.example" : "forwarded.example",
    } as any);
    expect(result).toEqual({ origin: "https://vmr.example", source: "configured" });
  });

  it("rejects a changed artifact using the real matching server key", () => {
    const bytes = Buffer.from("test");
    const digest = createHash("sha256").update(bytes).digest("hex");
    const manifest = signArtifactManifest({ origin: "https://vmr.example", file: "agent", sizeBytes: bytes.length, sha256: digest, keyId: "k1" }, privateKeyB64);
    expect(verifyArtifactManifest(manifest, Buffer.from("changed"), publicKeyB64)).toMatchObject({ ok: false, code: "ARTIFACT_SIGNATURE_INVALID" });
    expect(verifyArtifactManifest(manifest, bytes, publicKeyB64)).toMatchObject({ ok: true });
  });

  it("rejects independent manifest mutations before publication", () => {
    const bytes = Buffer.from("p0-agent-bytes");
    const digest = createHash("sha256").update(bytes).digest("hex");
    const manifest = signArtifactManifest({ origin: "https://vmr.example", file: "vmr-agent-linux-amd64", sizeBytes: bytes.length, sha256: digest, keyId: "k1" }, privateKeyB64) as any;
    for (const mutate of [
      (m: any) => { m.origin = "https://attacker.example"; },
      (m: any) => { m.sizeBytes += 1; },
      (m: any) => { m.sha256 = "b".repeat(64); },
      (m: any) => { m.keyId = "k2"; },
      (m: any) => { m.signature = "ed25519:" + Buffer.alloc(64).toString("base64url"); },
    ]) {
      const changed = { ...manifest };
      mutate(changed);
      expect(verifyArtifactManifest(changed, bytes, publicKeyB64)).toMatchObject({ ok: false, code: "ARTIFACT_SIGNATURE_INVALID" });
    }
    expect(verifyArtifactManifest(manifest, bytes, publicKeyB64)).toMatchObject({ ok: true });
  });

  // Reinstall preservation (R2-02): every template rewrites config.json;
  // serverPubKey was preserved, deviceId was dropped — destroying the
  // declared-re-enroll source and minting a duplicate host row on the very
  // reinstall cycle the declaration exists for. All three templates must
  // carry BOTH fields from the previous install into the new config.
  it.each([
    ["/api/v1/agent/install.ps1", "$OldDeviceId", '"deviceId": "'],
    ["/api/v1/agent/install-win7.ps1", "$OldDeviceId", '"deviceId": "'],
    ["/api/v1/agent/install.sh", "OLD_DEVICE_ID", '"deviceId":"$OLD_DEVICE_ID"'],
  ])("preserves deviceId (and serverPubKey) across reinstall in %s", async (route, deviceVar, configFragment) => {
    process.env.NODE_ENV = "production";
    process.env.VMR_PUBLIC_URL = "https://vmr.example";
    const res = await request(app).get(route);
    expect(res.status).toBe(200);
    expect(res.text).toContain(deviceVar);
    expect(res.text).toContain(configFragment);
    expect(res.text).toContain("serverPubKey");
  });
});

describe("signed installer manifest boundary", () => {
  it("serves an allow-listed manifest and embeds its fingerprint in every installer", async () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "vmr-p0-artifact-"));
    const bytes = Buffer.from("p0-agent-bytes");
    fs.writeFileSync(path.join(root, "vmr-agent-linux-amd64"), bytes);
    let fixture: Server | undefined;
    let fixtureUrl = "";
    let mode: "valid" | "tampered" = "valid";
    const oldRoot = process.env.VMR_P0_PROBE_ROOT;
    const oldPublic = process.env.VMR_PUBLIC_URL;
    try {
      __setCommandKeyForTests(publicKeyB64, privateKeyB64, "p0-test-key");
      fixture = createServer((req, res) => {
        if (req.url === "/manifest") {
          const manifest = signArtifactManifest({ origin: fixtureUrl, file: "vmr-agent-linux-amd64", sizeBytes: bytes.length, sha256: createHash("sha256").update(bytes).digest("hex"), keyId: "p0-test-key" }, privateKeyB64) as any;
          if (mode === "tampered") manifest.sha256 = "b".repeat(64);
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify(manifest));
          return;
        }
        res.writeHead(404);
        res.end();
      });
      const host = fixtureHost();
      await new Promise<void>((resolve, reject) => { fixture!.once("error", reject); fixture!.listen(0, host, resolve); });
      const address = fixture.address();
      if (!address || typeof address === "string") throw new Error("fixture did not bind");
      fixtureUrl = `http://${host}:${address.port}`;
      process.env.VMR_P0_PROBE_ROOT = root;
      process.env.VMR_PUBLIC_URL = fixtureUrl;
      const manifestResponse = await request(app).get("/api/v1/agent/install-manifest").query({ artifact: "vmr-agent-linux-amd64" });
      expect(manifestResponse.status).toBe(200);
      expect(manifestResponse.body).toMatchObject({ origin: fixtureUrl, file: "vmr-agent-linux-amd64", keyId: "p0-test-key" });
      const fingerprint = String(manifestResponse.body.keyFingerprint);
      for (const route of ["/api/v1/agent/install.ps1", "/api/v1/agent/install-win7.ps1", "/api/v1/agent/install.sh"]) {
        const response = await request(app).get(route).query({ manifestUrl: `${fixtureUrl}/manifest` });
        expect(response.status).toBe(200);
        expect(response.text).toContain(`${fixtureUrl}/manifest`);
        expect(response.text).toContain(fingerprint);
      }
      mode = "tampered";
      const tampered = await request(app).get("/api/v1/agent/install.sh").query({ manifestUrl: `${fixtureUrl}/manifest` });
      expect(tampered.status).toBe(422);
      expect(tampered.body).toEqual({ error: "artifact verification failed", code: "ARTIFACT_SIGNATURE_INVALID" });
    } finally {
      __clearTrustMaterialForTests();
      if (oldRoot === undefined) delete process.env.VMR_P0_PROBE_ROOT; else process.env.VMR_P0_PROBE_ROOT = oldRoot;
      if (oldPublic === undefined) delete process.env.VMR_PUBLIC_URL; else process.env.VMR_PUBLIC_URL = oldPublic;
      if (fixture) await new Promise<void>((resolve) => fixture!.close(() => resolve()));
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it("rejects a manifest URL from another origin with the stable error", async () => {
    const oldPublic = process.env.VMR_PUBLIC_URL;
    process.env.VMR_PUBLIC_URL = "https://vmr.example";
    try {
      const response = await request(app).get("/api/v1/agent/install.sh").query({ manifestUrl: "https://attacker.example/manifest" });
      expect(response.status).toBe(422);
      expect(response.body).toEqual({ error: "artifact verification failed", code: "ARTIFACT_SIGNATURE_INVALID" });
    } finally {
      if (oldPublic === undefined) delete process.env.VMR_PUBLIC_URL; else process.env.VMR_PUBLIC_URL = oldPublic;
    }
  });
});
