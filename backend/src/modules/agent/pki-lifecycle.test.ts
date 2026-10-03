import { afterEach, describe, expect, it } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import forge from "node-forge";
import { loadTrustMaterial, getOrCreateCa, commandKeyRecordOnDisk, __setCommandKeyForTests } from "../../lib/pki.js";

const savedNodeEnv = process.env.NODE_ENV;
const savedCaDir = process.env.VMR_CA_DIR;
const roots: string[] = [];

function disposableRoot(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vmr-p0-trust-"));
  roots.push(dir);
  return dir;
}

function caFixture(): { certPem: string; keyPem: string } {
  const keys = forge.pki.rsa.generateKeyPair(2048);
  const cert = forge.pki.createCertificate();
  cert.publicKey = keys.publicKey;
  cert.serialNumber = "01";
  cert.validity.notBefore = new Date(Date.now() - 60_000);
  cert.validity.notAfter = new Date(Date.now() + 86_400_000);
  cert.setSubject([{ name: "commonName", value: "VMR Test CA" }]);
  cert.setIssuer([{ name: "commonName", value: "VMR Test CA" }]);
  cert.setExtensions([
    { name: "basicConstraints", cA: true, critical: true },
    { name: "keyUsage", keyCertSign: true, cRLSign: true, critical: true },
  ]);
  cert.sign(keys.privateKey, forge.sha256.create());
  return { certPem: forge.pki.certificateToPem(cert), keyPem: forge.pki.privateKeyToPem(keys.privateKey) };
}

function commandFixture() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const pub = publicKey.export({ format: "jwk" }) as any;
  const priv = privateKey.export({ format: "jwk" }) as any;
  return { version: 1, keyId: "k1", publicKeyB64: pub.x, privateKeyB64: priv.d };
}

function writeTrust(dir: string, ca = caFixture(), command = commandFixture()) {
  fs.writeFileSync(path.join(dir, "ca.crt"), ca.certPem, { mode: 0o644 });
  fs.writeFileSync(path.join(dir, "ca.key"), ca.keyPem, { mode: 0o600 });
  fs.writeFileSync(path.join(dir, "commands.ed25519.json"), JSON.stringify(command), { mode: 0o600 });
  return command;
}

afterEach(() => {
  if (savedNodeEnv === undefined) delete process.env.NODE_ENV;
  else process.env.NODE_ENV = savedNodeEnv;
  if (savedCaDir === undefined) delete process.env.VMR_CA_DIR;
  else process.env.VMR_CA_DIR = savedCaDir;
  for (const dir of roots.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

describe("durable trust material", () => {
  it("loads a versioned CA and command-key record without rewriting it", () => {
    const dir = disposableRoot();
    const command = writeTrust(dir);
    const before = fs.readFileSync(path.join(dir, "commands.ed25519.json"), "utf8");
    const material = loadTrustMaterial(dir);
    expect(material.commandKey).toMatchObject({ version: 1, keyId: command.keyId, publicKeyB64: command.publicKeyB64 });
    expect(material.publicKeyB64).toBe(command.publicKeyB64);
    expect(material.caCertPem).toContain("BEGIN CERTIFICATE");
    expect(fs.readFileSync(path.join(dir, "commands.ed25519.json"), "utf8")).toBe(before);
    expect(fs.readdirSync(dir).filter((name) => name.includes("tmp"))).toEqual([]);
  });

  it("fails closed on missing production trust material", () => {
    const dir = disposableRoot();
    process.env.NODE_ENV = "production";
    expect(() => loadTrustMaterial(dir)).toThrow(/TRUST_MATERIAL_MISSING|trust material/i);
  });

  it("fails closed on malformed production trust material and never regenerates it", () => {
    const dir = disposableRoot();
    const command = writeTrust(dir);
    const corrupted = { ...command, privateKeyB64: "not-a-key" };
    fs.writeFileSync(path.join(dir, "commands.ed25519.json"), JSON.stringify(corrupted), { mode: 0o600 });
    process.env.NODE_ENV = "production";
    expect(() => loadTrustMaterial(dir)).toThrow(/TRUST_MATERIAL_MALFORMED|trust material/i);
    expect(fs.readFileSync(path.join(dir, "commands.ed25519.json"), "utf8")).toBe(JSON.stringify(corrupted));
  });

  it("rejects a versioned record whose public and private halves do not match", () => {
    const dir = disposableRoot();
    const command = writeTrust(dir);
    const other = commandFixture();
    fs.writeFileSync(path.join(dir, "commands.ed25519.json"), JSON.stringify({ ...command, publicKeyB64: other.publicKeyB64 }), { mode: 0o600 });
    process.env.NODE_ENV = "production";
    expect(() => loadTrustMaterial(dir)).toThrow(/TRUST_MATERIAL_MALFORMED|trust material/i);
  });

  it("refuses test trust injection in a production runtime", () => {
    const key = commandFixture();
    process.env.NODE_ENV = "production";
    expect(() => __setCommandKeyForTests(key.publicKeyB64, key.privateKeyB64)).toThrow(/test-only/i);
  });

  it("keeps the server command private key out of public projections", () => {
    const dir = disposableRoot();
    const command = writeTrust(dir);
    const material = loadTrustMaterial(dir);
    const publicProjection = { publicKeyB64: material.publicKeyB64, keyId: material.keyId, keyFingerprint: material.keyFingerprint };
    expect(publicProjection.publicKeyB64).toBe(command.publicKeyB64);
    expect(JSON.stringify(publicProjection)).not.toContain(command.privateKeyB64);
  });

  it("never auto-creates the missing half of a partially present trust directory", () => {
    // A cert without its key (or vice versa) is a restore/backup accident, not a
    // first boot. Even development must refuse rather than mint a replacement
    // half and desynchronise the pair.
    for (const name of ["ca.crt", "ca.key"]) {
      const dir = disposableRoot();
      const ca = caFixture();
      fs.writeFileSync(path.join(dir, name), name === "ca.crt" ? ca.certPem : ca.keyPem, { mode: 0o600 });
      fs.writeFileSync(path.join(dir, "commands.ed25519.json"), JSON.stringify(commandFixture()), { mode: 0o600 });
      process.env.VMR_CA_DIR = dir;
      process.env.NODE_ENV = "development";
      expect(() => getOrCreateCa()).toThrow(/must exist together/);
      // Nothing was regenerated: the directory still holds exactly the two
      // files it was given, and the surviving half is untouched.
      expect(fs.readdirSync(dir).sort()).toEqual([name, "commands.ed25519.json"].sort());
    }
  });
});

describe("legacy command-key record upgrade", () => {
  function writeLegacy(dir: string, record: unknown): void {
    const ca = caFixture();
    fs.writeFileSync(path.join(dir, "ca.crt"), ca.certPem, { mode: 0o644 });
    fs.writeFileSync(path.join(dir, "ca.key"), ca.keyPem, { mode: 0o600 });
    fs.writeFileSync(path.join(dir, "commands.ed25519.json"), JSON.stringify(record), { mode: 0o600 });
  }

  it("upgrades a pre-version production record in place, preserving the key material", () => {
    // This is the upgrade path for a deployment that already runs with the old
    // {publicKeyB64, privateKeyB64} file. Boot must not crash-loop, and the
    // installed key must be preserved byte-for-byte so already-enrolled agents
    // keep verifying.
    const dir = disposableRoot();
    const command = commandFixture();
    writeLegacy(dir, { publicKeyB64: command.publicKeyB64, privateKeyB64: command.privateKeyB64 });
    process.env.NODE_ENV = "production";

    const material = loadTrustMaterial(dir);

    expect(material.publicKeyB64).toBe(command.publicKeyB64);
    expect(material.privateKeyB64).toBe(command.privateKeyB64);
    expect(material.keyFingerprint).toBe(crypto.createHash("sha256").update(Buffer.from(command.publicKeyB64, "base64url")).digest("hex"));

    const onDisk = commandKeyRecordOnDisk(dir)!;
    expect(onDisk.version).toBe(1);
    expect(onDisk.publicKeyB64).toBe(command.publicKeyB64);
    expect(onDisk.privateKeyB64).toBe(command.privateKeyB64);
    expect(onDisk.keyId).toBeTruthy();
    expect(onDisk.keyFingerprint).toBe(material.keyFingerprint);
    // No temporary file is left behind by the atomic rewrite.
    expect(fs.readdirSync(dir).filter((n) => n.includes("tmp"))).toEqual([]);
  });

  it("upgrades the same way in development, so the file converges once", () => {
    const dir = disposableRoot();
    const command = commandFixture();
    writeLegacy(dir, { publicKeyB64: command.publicKeyB64, privateKeyB64: command.privateKeyB64 });
    process.env.NODE_ENV = "development";
    loadTrustMaterial(dir);
    expect(commandKeyRecordOnDisk(dir)!.version).toBe(1);
  });

  it("fails closed on a legacy record whose halves do not match, and never rewrites it", () => {
    const dir = disposableRoot();
    const a = commandFixture();
    const b = commandFixture();
    const legacy = { publicKeyB64: a.publicKeyB64, privateKeyB64: b.privateKeyB64 };
    writeLegacy(dir, legacy);
    const before = fs.readFileSync(path.join(dir, "commands.ed25519.json"), "utf8");
    process.env.NODE_ENV = "production";

    expect(() => loadTrustMaterial(dir)).toThrow(/TRUST_MATERIAL_MALFORMED/);
    expect(fs.readFileSync(path.join(dir, "commands.ed25519.json"), "utf8")).toBe(before);
  });

  it("fails closed on a malformed legacy record, and never regenerates a key", () => {
    for (const legacy of [
      { publicKeyB64: "not-base64url-$$$", privateKeyB64: "also-not-a-key" },
      { publicKeyB64: "AAAA" },
      {},
    ]) {
      const dir = disposableRoot();
      writeLegacy(dir, legacy);
      const before = fs.readFileSync(path.join(dir, "commands.ed25519.json"), "utf8");
      process.env.NODE_ENV = "production";
      expect(() => loadTrustMaterial(dir)).toThrow(/TRUST_MATERIAL_MALFORMED/);
      expect(fs.readFileSync(path.join(dir, "commands.ed25519.json"), "utf8")).toBe(before);
    }
  });

  it("rejects an unversioned record that carries a mismatched declared fingerprint", () => {
    const dir = disposableRoot();
    const command = commandFixture();
    writeLegacy(dir, { publicKeyB64: command.publicKeyB64, privateKeyB64: command.privateKeyB64, keyFingerprint: "f".repeat(64) });
    process.env.NODE_ENV = "production";
    expect(() => loadTrustMaterial(dir)).toThrow(/TRUST_MATERIAL_MALFORMED/);
    expect(commandKeyRecordOnDisk(dir)!.version).toBeUndefined();
  });
});
