import crypto, { type KeyObject } from "node:crypto";

/**
 * Versioned, fixed-order manifest for bootstrap artifacts.
 *
 * The manifest is the only bootstrap trust contract shared by the installer
 * routes. It deliberately keeps the order explicit: JSON object insertion
 * order is part of the signed bytes, and adding a field must be a deliberate
 * version change rather than an accidental reinterpretation of an old file.
 */
export const ARTIFACT_MANIFEST_VERSION = 1 as const;

export interface ArtifactManifestInput {
  version?: typeof ARTIFACT_MANIFEST_VERSION;
  origin: string;
  file: string;
  sizeBytes: number;
  sha256: string;
  keyId: string;
  /** Optional caller's expected fingerprint; it must match the signing key. */
  keyFingerprint?: string;
}

export interface ArtifactManifestV1 {
  version: typeof ARTIFACT_MANIFEST_VERSION;
  origin: string;
  file: string;
  sizeBytes: number;
  sha256: string;
  keyId: string;
  keyFingerprint: string;
  signature: string;
}

export type ArtifactVerificationCode = "ARTIFACT_SIGNATURE_INVALID";

export type ArtifactVerificationResult =
  | { ok: true; manifest: ArtifactManifestV1 }
  | { ok: false; code: ArtifactVerificationCode; reason: string };

const SHA256_HEX = /^[0-9a-f]{64}$/;
const BARE_FILE = /^[A-Za-z0-9._-]{1,128}$/;
const MAX_URL = 2048;

function fail(reason: string): ArtifactVerificationResult {
  return { ok: false, code: "ARTIFACT_SIGNATURE_INVALID", reason };
}

function normalizeOrigin(value: unknown): string | null {
  if (typeof value !== "string" || !value.trim() || value.length > MAX_URL) return null;
  try {
    const parsed = new URL(value.trim());
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
    if (parsed.username || parsed.password || !parsed.hostname) return null;
    return parsed.origin;
  } catch {
    return null;
  }
}

function validateInput(input: ArtifactManifestInput): { origin: string; file: string; sizeBytes: number; sha256: string; keyId: string } | null {
  if (!input || typeof input !== "object") return null;
  if (input.version !== undefined && input.version !== ARTIFACT_MANIFEST_VERSION) return null;
  const origin = normalizeOrigin(input.origin);
  const file = typeof input.file === "string" ? input.file.trim() : "";
  const sizeBytes = input.sizeBytes;
  const sha256 = typeof input.sha256 === "string" ? input.sha256.toLowerCase() : "";
  const keyId = typeof input.keyId === "string" ? input.keyId.trim() : "";
  if (!origin || !BARE_FILE.test(file) || file.includes("..")) return null;
  if (!Number.isSafeInteger(sizeBytes) || (sizeBytes as number) < 0) return null;
  if (!SHA256_HEX.test(sha256) || !/^[A-Za-z0-9._-]{1,64}$/.test(keyId)) return null;
  return { origin, file, sizeBytes: sizeBytes as number, sha256, keyId };
}

function publicKeyFromB64(publicKeyB64: unknown): KeyObject | null {
  if (typeof publicKeyB64 !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(publicKeyB64)) return null;
  try {
    return crypto.createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: publicKeyB64 } as any, format: "jwk" });
  } catch {
    return null;
  }
}

function privateKeyFromB64(privateKeyB64: unknown, publicKeyB64?: string): KeyObject | null {
  if (typeof privateKeyB64 !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(privateKeyB64)) return null;
  try {
    const seed = Buffer.from(privateKeyB64, "base64url");
    if (seed.length !== 32) return null;
    if (typeof publicKeyB64 === "string") {
      const jwk: any = { kty: "OKP", crv: "Ed25519", x: publicKeyB64, d: privateKeyB64 };
      return crypto.createPrivateKey({ key: jwk, format: "jwk" });
    }
    // Node's Ed25519 JWK import requires x as well as d. The wire/CLI
    // contract intentionally carries the 32-byte seed only, so wrap that seed
    // in the standard PKCS#8 Ed25519 prefix and let Node derive x.
    const pkcs8Prefix = Buffer.from("302e020100300506032b657004220420", "hex");
    return crypto.createPrivateKey({ key: Buffer.concat([pkcs8Prefix, seed]), format: "der", type: "pkcs8" });
  } catch {
    return null;
  }
}

function publicKeyBytes(publicKeyB64: string): Buffer | null {
  const key = publicKeyFromB64(publicKeyB64);
  if (!key) return null;
  try {
    const raw = key.export({ format: "jwk" }) as any;
    if (typeof raw?.x !== "string") return null;
    return Buffer.from(raw.x, "base64url");
  } catch {
    return null;
  }
}

export function artifactKeyFingerprint(publicKeyB64: string): string | null {
  const raw = publicKeyBytes(publicKeyB64);
  return raw ? crypto.createHash("sha256").update(raw).digest("hex") : null;
}

function unsignedManifest(value: {
  version: number;
  origin: string;
  file: string;
  sizeBytes: number;
  sha256: string;
  keyId: string;
  keyFingerprint: string;
}): Record<string, unknown> {
  // Fixed order is intentional. Do not replace with an object spread or a
  // serializer whose key ordering can change between Node releases.
  return {
    version: value.version,
    origin: value.origin,
    file: value.file,
    sizeBytes: value.sizeBytes,
    sha256: value.sha256,
    keyId: value.keyId,
    keyFingerprint: value.keyFingerprint,
  };
}

export function canonicalArtifactManifestBytes(manifest: ArtifactManifestV1 | Record<string, any>): Buffer {
  const source = unsignedManifest({
    version: manifest?.version,
    origin: manifest?.origin,
    file: manifest?.file,
    sizeBytes: manifest?.sizeBytes,
    sha256: manifest?.sha256,
    keyId: manifest?.keyId,
    keyFingerprint: manifest?.keyFingerprint,
  });
  return Buffer.from(JSON.stringify(source), "utf8");
}

export function signArtifactManifest(input: ArtifactManifestInput, privateKeyB64: string): ArtifactManifestV1 {
  const normalized = validateInput(input);
  if (!normalized) throw new Error("invalid artifact manifest input");
  const privateKey = privateKeyFromB64(privateKeyB64);
  if (!privateKey) throw new Error("invalid artifact signing key");
  const privateJwk = privateKey.export({ format: "jwk" }) as any;
  const publicKeyB64 = privateJwk.x;
  const keyFingerprint = artifactKeyFingerprint(publicKeyB64);
  if (!keyFingerprint) throw new Error("artifact signing key has no public key");
  if (input.keyFingerprint && input.keyFingerprint.toLowerCase() !== keyFingerprint) {
    throw new Error("artifact signing key fingerprint mismatch");
  }
  const unsigned = unsignedManifest({
    version: ARTIFACT_MANIFEST_VERSION,
    ...normalized,
    keyFingerprint,
  });
  const signature = crypto.sign(null, Buffer.from(JSON.stringify(unsigned), "utf8"), privateKey).toString("base64url");
  return { ...unsigned, signature: `ed25519:${signature}` } as ArtifactManifestV1;
}

/** Verify the signed metadata alone, for a manifest fetched from a trusted origin. */
export function verifyArtifactManifestMetadata(manifest: unknown, publicKeyB64: string): ArtifactVerificationResult {
  if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) return fail("manifest is not an object");
  const m = manifest as Record<string, any>;
  const allowed = new Set(["version", "origin", "file", "sizeBytes", "sha256", "keyId", "keyFingerprint", "signature"]);
  if (Object.keys(m).some((key) => !allowed.has(key))) return fail("manifest contains unsupported fields");
  if (m.version !== ARTIFACT_MANIFEST_VERSION) return fail("manifest version is unsupported");
  const rawOrigin = typeof m.origin === "string" ? m.origin : "";
  let originUrl: URL | null = null;
  try { originUrl = new URL(rawOrigin); } catch { return fail("manifest origin is invalid"); }
  if (!originUrl || originUrl.origin !== rawOrigin || originUrl.pathname !== "/" || originUrl.search || originUrl.hash || originUrl.username || originUrl.password) {
    return fail("manifest origin is not canonical");
  }
  const normalized = validateInput({
    version: m.version,
    origin: m.origin,
    file: m.file,
    sizeBytes: m.sizeBytes,
    sha256: m.sha256,
    keyId: m.keyId,
    keyFingerprint: m.keyFingerprint,
  });
  if (!normalized) return fail("manifest fields are invalid");
  const key = publicKeyFromB64(publicKeyB64);
  const fingerprint = artifactKeyFingerprint(publicKeyB64);
  if (!key || !fingerprint || typeof m.keyFingerprint !== "string") return fail("manifest key fingerprint mismatch");
  const expectedFingerprint = Buffer.from(fingerprint, "utf8");
  const presentedFingerprint = Buffer.from(m.keyFingerprint, "utf8");
  if (expectedFingerprint.length !== presentedFingerprint.length || !crypto.timingSafeEqual(expectedFingerprint, presentedFingerprint)) return fail("manifest key fingerprint mismatch");
  if (typeof m.signature !== "string" || !m.signature.startsWith("ed25519:")) return fail("manifest signature is missing");
  let signature: Buffer;
  try {
    signature = Buffer.from(m.signature.slice(8), "base64url");
  } catch {
    return fail("manifest signature is malformed");
  }
  if (signature.length !== 64) return fail("manifest signature length is invalid");
  const unsigned = unsignedManifest({ version: ARTIFACT_MANIFEST_VERSION, ...normalized, keyFingerprint: fingerprint });
  let valid = false;
  try {
    valid = crypto.verify(null, Buffer.from(JSON.stringify(unsigned), "utf8"), key, signature);
  } catch {
    valid = false;
  }
  if (!valid) return fail("manifest signature is invalid");
  return { ok: true, manifest: { ...unsigned, signature: m.signature } as ArtifactManifestV1 };
}

/**
 * Verify a manifest against the exact bytes it describes. The order is fixed:
 * shape/origin, size, SHA-256, key fingerprint, then Ed25519 signature. No
 * mismatch is treated as a partial success.
 */
export function verifyArtifactManifest(manifest: unknown, bytes: Buffer | Uint8Array, publicKeyB64: string, expectedOrigin?: string): ArtifactVerificationResult {
  const body = Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes);
  const metadata = verifyArtifactManifestMetadata(manifest, publicKeyB64);
  if (!metadata.ok) return metadata;
  const m = metadata.manifest;
  if (expectedOrigin !== undefined) {
    const expected = normalizeOrigin(expectedOrigin);
    if (!expected || expected !== m.origin) return fail("artifact origin mismatch");
  }
  if (m.sizeBytes !== body.length) return fail("artifact size mismatch");
  const digest = crypto.createHash("sha256").update(body).digest("hex");
  if (digest !== m.sha256) return fail("artifact digest mismatch");
  return metadata;
}
