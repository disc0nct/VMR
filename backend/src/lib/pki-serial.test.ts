import { afterEach, describe, expect, it } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import forge from "node-forge";
import { getOrCreateCa, issueDeviceCert, positiveSerialHex, __setTrustMaterialForTests } from "./pki.js";

const savedCaDir = process.env.VMR_CA_DIR;
const roots: string[] = [];

afterEach(() => {
  __setTrustMaterialForTests(null);
  if (savedCaDir === undefined) delete process.env.VMR_CA_DIR;
  else process.env.VMR_CA_DIR = savedCaDir;
  for (const dir of roots.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

function disposableRoot(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vmr-ca-serial-"));
  roots.push(dir);
  return dir;
}

/** The serialNumber INTEGER node of a certificate's DER structure. */
function serialInteger(certPem: string): any {
  const root: any = forge.asn1.fromDer(forge.asn1.toDer(forge.pki.certificateToAsn1(forge.pki.certificateFromPem(certPem))));
  const tbs = root.value[0];
  const node = (tbs.value as any[]).find(
    (n) => n.tagClass === forge.asn1.Class.UNIVERSAL && n.type === forge.asn1.Type.INTEGER,
  );
  if (!node) throw new Error("certificate has no serialNumber INTEGER");
  return node;
}

function expectPositiveSerial(node: any): void {
  expect(node.value.length).toBeGreaterThan(0);
  const first = String(node.value).charCodeAt(0);
  // DER INTEGER is two's-complement: bit 7 set means the serial is NEGATIVE.
  // Go's x509 rejects such a certificate outright, which is how this reached
  // production: "cannot derive CA pin (x509: negative serial number)".
  expect(first & 0x80).toBe(0);
  // Canonical positive INTEGER: a 0x00 byte would only be sign padding.
  expect(first).not.toBe(0);
}

describe("certificate serials are positive DER integers", () => {
  it("never sets the sign bit across random draws", () => {
    for (let i = 0; i < 500; i++) {
      expect(positiveSerialHex()).toMatch(/^[0-7][0-9a-f]{15}$/);
    }
  });

  it("clears the sign bit deterministically at both random extremes", () => {
    expect(positiveSerialHex(() => Buffer.alloc(8, 0xff))).toBe("7fffffffffffffff");
    // Also keeps the value non-zero: a zero serial is invalid for a CA.
    expect(positiveSerialHex(() => Buffer.alloc(8, 0x00))).toBe("0100000000000000");
  });

  it("creates a CA whose serial a strict parser reads as positive", () => {
    process.env.VMR_CA_DIR = disposableRoot();
    expectPositiveSerial(serialInteger(forge.pki.certificateToPem(getOrCreateCa().cert)));
  });

  it("issues device certificates whose serial is positive", () => {
    const caKeys = forge.pki.rsa.generateKeyPair(2048);
    const caCert = forge.pki.createCertificate();
    caCert.publicKey = caKeys.publicKey;
    caCert.serialNumber = "01";
    caCert.validity.notBefore = new Date(Date.now() - 60_000);
    caCert.validity.notAfter = new Date(Date.now() + 86_400_000);
    caCert.setSubject([{ name: "commonName", value: "VMR Serial Test CA" }]);
    caCert.setIssuer([{ name: "commonName", value: "VMR Serial Test CA" }]);
    caCert.setExtensions([
      { name: "basicConstraints", cA: true, critical: true },
      { name: "keyUsage", keyCertSign: true, cRLSign: true, critical: true },
    ]);
    caCert.sign(caKeys.privateKey, forge.sha256.create());
    __setTrustMaterialForTests({
      caCertPem: forge.pki.certificateToPem(caCert),
      caKeyPem: forge.pki.privateKeyToPem(caKeys.privateKey),
    });

    const devKeys = forge.pki.rsa.generateKeyPair(2048);
    const csr = forge.pki.createCertificationRequest();
    csr.publicKey = devKeys.publicKey;
    csr.setSubject([{ name: "commonName", value: "lab-debian" }]);
    csr.sign(devKeys.privateKey, forge.sha256.create());
    const csrPem = forge.pki.certificationRequestToPem(csr);

    // 32 draws: with the old randomBytes serial this fails with probability
    // 1 - 2^-32, so the regression cannot hide behind a lucky draw.
    for (let i = 0; i < 32; i++) {
      const issued = issueDeviceCert(csrPem, `dev-${i}`);
      expectPositiveSerial(serialInteger(issued.certPem));
    }
  });
});
