import crypto, { randomUUID } from "node:crypto";
import jwt from "jsonwebtoken";
import { ed25519PublicKeyBytes, keyFingerprintHex } from "./pki.js";

/**
 * AG-003 - the ONE canonical result proof.
 *
 * A device result is a CLAIM until the device signs it. The server used to
 * accept a bare `attestationSig` string (shape-checked, never verifiable) and,
 * when the agent supplied none, sign the hash pair ITSELF - so a caller who
 * could post a result could also manufacture the "evidence" for it. This
 * module is the replacement: the device generates an Ed25519 result keypair
 * BEFORE enrollment, proves possession of it over the enrollment challenge,
 * and signs every result with it. The server verifies that signature against
 * the stored public half BEFORE any state transition, and the command store
 * consumes the command nonce exactly once.
 *
 * The canonical bytes are a domain-separated, LF-terminated ASCII field list -
 * deliberately NOT JSON. Every field value is either a bare token or a small
 * enum, so there is no escaping to get wrong, and the TypeScript and Go
 * implementations cannot disagree about a `\u003c` or a trailing newline. The
 * published cross-language vector in result-proof.test.ts and
 * result_attestation_test.go is the independent check on that agreement.
 *
 * Mirror of `shared/result-proof.ts` (readable contract) and
 * `agent/supervisor/result_proof.go` (Go). Changing one without the others
 * breaks every result receipt in the fleet.
 */

/** Domain separator. A signature over these bytes is a result proof and nothing else. */
export const RESULT_PROOF_DOMAIN = "vmr-result-proof-v1";
export const RESULT_PROOF_VERSION = 1 as const;
export const RESULT_PROOF_V2_DOMAIN = "vmr-result-proof-v2";
export const RESULT_PROOF_V2_VERSION = 2 as const;

/** The signed field set, in the exact order the canonical bytes emit them. */
export const RESULT_PROOF_V1_FIELDS = [
  "taskId",
  "deviceId",
  "tenantId",
  "action",
  "nonce",
  "resultKind",
  "simulated",
  "kernelState",
  "exitCode",
  "rawExitCode",
  "rebootRequired",
  "completedAt",
] as const;

/** Carried alongside the signed body, never part of what is signed. */
export const RESULT_PROOF_V1_METADATA_FIELDS = ["version", "signature"] as const;

/** The two terminal result kinds. A closed vocabulary: no third kind exists. */
export const RESULT_PROOF_RESULT_KINDS: ReadonlySet<string> = new Set(["execution", "dry_run"]);

/**
 * What the device knew about the RUNNING kernel when it purged. `unknown` is a
 * real, reportable state - it is exactly why an unknown-kernel purge success is
 * refused: "I removed the running kernel family" is a claim, not a fact.
 */
export const RESULT_PROOF_KERNEL_STATES: ReadonlySet<string> = new Set(["not-running", "running", "unknown", "refused"]);

export const RESULT_PROOF_ENROLLMENT_PREFIX = "enroll-result-key-v1";

const BARE_TOKEN = /^[A-Za-z0-9._:-]{1,256}$/;
/**
 * The enrollment CHALLENGE is a signed short-lived token, which is longer than
 * an identity field (a compact JWT with its claims runs ~300 chars). It is still
 * base64url + dots, so the cap exists to keep the signed message free of any
 * character that could be re-interpreted - not to keep it short.
 */
const CHALLENGE_TOKEN = /^[A-Za-z0-9._:-]{1,512}$/;
const ED25519_SIGNATURE = /^ed25519:[A-Za-z0-9_-]{86}$/;
const INSTANT_UTC = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const KEY_ID = /^[A-Za-z0-9._-]{1,64}$/;

export type ResultProofErrorCode =
  | "RESULT_PROOF_INVALID"
  | "RESULT_PROOF_FIELD"
  | "RESULT_PROOF_VERSION"
  | "RESULT_PROOF_KIND"
  | "RESULT_PROOF_SIGNATURE"
  | "RESULT_PROOF_KEY"
  | "RESULT_PROOF_TIME"
  | "RESULT_ENROLLMENT_PROOF_INVALID"
  | "RESULT_ENROLLMENT_PROOF_KEY";

export class ResultProofError extends Error {
  readonly code: ResultProofErrorCode;

  constructor(code: ResultProofErrorCode, message: string) {
    super(message);
    this.name = "ResultProofError";
    this.code = code;
  }
}

function invalid(code: ResultProofErrorCode, message: string): never {
  throw new ResultProofError(code, message);
}

export interface ResultProofV1 {
  version: 1;
  taskId: string;
  deviceId: string;
  tenantId: string | null;
  action: string;
  nonce: string;
  resultKind: string;
  simulated: boolean;
  kernelState: string | null;
  exitCode: number;
  rawExitCode: number | null;
  rebootRequired: boolean;
  completedAt: string;
  signature: string;
}

/** The unsigned body: everything the signature covers, plus nothing else. */
export type ResultProofBodyV1 = Omit<ResultProofV1, "signature" | "version">;

export const RESULT_PROOF_V2_FIELDS = [
  ...RESULT_PROOF_V1_FIELDS,
  "pkgPreflightHash",
] as const;

export interface ResultProofV2 extends Omit<ResultProofV1, "version"> {
  version: 2;
  /** Lowercase SHA-256 over canonical UTF-8 JSON of pkgPreflight; empty when absent. */
  pkgPreflightHash: string;
}

export type ResultProofBodyV2 = Omit<ResultProofV2, "signature" | "version">;

/** Canonical JSON shared with the Go agent: sorted keys, no whitespace, UTF-8. */
function canonicalJson(value: unknown, seen: Set<object> = new Set()): string {
  if (value === null) return "null";
  if (typeof value === "string") return JSON.stringify(value);
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) invalid("RESULT_PROOF_FIELD", "pkgPreflight numbers must be safe integers");
    return String(value);
  }
  if (Array.isArray(value)) {
    if (seen.has(value)) invalid("RESULT_PROOF_INVALID", "pkgPreflight contains a cycle");
    seen.add(value);
    try { return `[${value.map((entry) => canonicalJson(entry, seen)).join(",")}]`; }
    finally { seen.delete(value); }
  }
  if (typeof value === "object") {
    if (seen.has(value)) invalid("RESULT_PROOF_INVALID", "pkgPreflight contains a cycle");
    seen.add(value);
    try {
      const record = value as Record<string, unknown>;
      const keys = Object.keys(record).sort((a, b) => Buffer.compare(Buffer.from(a, "utf8"), Buffer.from(b, "utf8")));
      return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalJson(record[key], seen)}`).join(",")}}`;
    } finally { seen.delete(value); }
  }
  return invalid("RESULT_PROOF_INVALID", "pkgPreflight contains an unsupported value");
}

/** Empty when absent; otherwise lowercase SHA-256 over canonical JSON bytes. */
export function computePkgPreflightHash(value: unknown): string {
  if (value === undefined || value === null) return "";
  return crypto.createHash("sha256").update(canonicalJson(value), "utf8").digest("hex");
}

/** The authoritative command identity a proof is checked against. */
export interface ResultProofCommandBinding {
  taskId: string;
  deviceId: string;
  tenantId: string | null;
  action: string;
  nonce: string;
}

function requireToken(value: unknown, name: string): string {
  if (typeof value !== "string" || !BARE_TOKEN.test(value)) {
    invalid("RESULT_PROOF_FIELD", `${name} must be a non-empty bare token`);
  }
  return value;
}

function optionalToken(value: unknown, name: string): string | null {
  if (value === undefined || value === null || value === "") return null;
  return requireToken(value, name);
}

function requireEnum(value: unknown, name: string, allowed: ReadonlySet<string>): string {
  if (typeof value !== "string" || !allowed.has(value)) {
    invalid("RESULT_PROOF_KIND", `${name} is not an allowed value`);
  }
  return value;
}

function requireInteger(value: unknown, name: string): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value)) {
    invalid("RESULT_PROOF_FIELD", `${name} must be a safe integer`);
  }
  return value;
}

function optionalInteger(value: unknown, name: string): number | null {
  if (value === undefined || value === null || value === "") return null;
  return requireInteger(value, name);
}

function requireBoolean(value: unknown, name: string): boolean {
  if (typeof value !== "boolean") invalid("RESULT_PROOF_FIELD", `${name} must be a boolean`);
  return value;
}

function requireInstant(value: unknown, name: string): string {
  if (typeof value !== "string" || !INSTANT_UTC.test(value) || !Number.isFinite(Date.parse(value))) {
    invalid("RESULT_PROOF_TIME", `${name} must be a UTC ISO-8601 instant with millisecond precision`);
  }
  return value;
}

/**
 * Structural validation of an unsigned result body. Both the signer and the
 * verifier run it, so a malformed proof is refused at the boundary rather than
 * after a signature check that could not have passed anyway.
 */
export function normalizeResultProofBody(
  body: unknown,
  authoritativeNonce?: string,
): ResultProofBodyV1 {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    invalid("RESULT_PROOF_INVALID", "result proof must be an object");
  }
  const record = body as Record<string, any>;
  const allowed = new Set<string>([...RESULT_PROOF_V1_FIELDS, ...RESULT_PROOF_V1_METADATA_FIELDS]);
  const unknown = Object.keys(record).filter((key) => !allowed.has(key));
  if (unknown.length > 1 || (unknown.length === 1 && unknown[0] !== "signature")) {
    invalid("RESULT_PROOF_INVALID", `result proof contains unsupported fields: ${unknown.sort().join(",")}`);
  }
  return {
    taskId: requireToken(record.taskId, "resultProof.taskId"),
    deviceId: requireToken(record.deviceId, "resultProof.deviceId"),
    tenantId: optionalToken(record.tenantId, "resultProof.tenantId"),
    action: requireToken(record.action, "resultProof.action"),
    nonce: authoritativeNonce === undefined
      ? requireToken(record.nonce, "resultProof.nonce")
      : requireToken(authoritativeNonce, "resultProof.nonce"),
    resultKind: requireEnum(record.resultKind, "resultProof.resultKind", RESULT_PROOF_RESULT_KINDS),
    simulated: requireBoolean(record.simulated, "resultProof.simulated"),
    kernelState: optionalToken(record.kernelState, "resultProof.kernelState"),
    exitCode: requireInteger(record.exitCode, "resultProof.exitCode"),
    rawExitCode: optionalInteger(record.rawExitCode, "resultProof.rawExitCode"),
    rebootRequired: requireBoolean(record.rebootRequired, "resultProof.rebootRequired"),
    completedAt: requireInstant(record.completedAt, "resultProof.completedAt"),
  };
}

/** V2 keeps every V1 field and adds the canonical candidate-fact digest. */
export function normalizeResultProofV2Body(
  body: unknown,
  authoritativeNonce?: string,
): ResultProofBodyV2 {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    invalid("RESULT_PROOF_INVALID", "result proof must be an object");
  }
  const record = body as Record<string, any>;
  const allowed = new Set<string>([...RESULT_PROOF_V2_FIELDS, ...RESULT_PROOF_V1_METADATA_FIELDS]);
  const unknown = Object.keys(record).filter((key) => !allowed.has(key));
  if (unknown.length > 1 || (unknown.length === 1 && unknown[0] !== "signature")) {
    invalid("RESULT_PROOF_INVALID", `result proof contains unsupported fields: ${unknown.sort().join(",")}`);
  }
  const { pkgPreflightHash: _hash, ...v1Record } = record;
  const base = normalizeResultProofBody(v1Record, authoritativeNonce);
  const hash = record.pkgPreflightHash;
  if (typeof hash !== "string" || !/^(?:[0-9a-f]{64})?$/.test(hash)) {
    invalid("RESULT_PROOF_FIELD", "resultProof.pkgPreflightHash must be empty or a lowercase SHA-256 digest");
  }
  return { ...base, pkgPreflightHash: hash };
}

function fieldValue(field: string, value: unknown): string {
  if (value === null || value === undefined) {
    // The wire has no null integer, so an ABSENT raw exit code is 0 in the
    // signed bytes. The Go mirror does the same (an int field cannot be null),
    // and any other default here would make the two languages disagree.
    return field === "rawExitCode" ? "0" : "";
  }
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") return String(value);
  if (typeof value === "string") return value;
  return invalid("RESULT_PROOF_INVALID", "result proof field is not serializable");
}

/**
 * The exact bytes a device signs and the server re-derives.
 *
 * `authoritativeNonce` replaces the claimed nonce: the verifier passes the
 * nonce it resolved from the store, so a proof that was signed for a different
 * delivery cannot verify even if the caller also edits the field.
 */
export function canonicalResultProofText(body: unknown, authoritativeNonce?: string): string {
  const normalized = normalizeResultProofBody(body, authoritativeNonce);
  const lines: string[] = [RESULT_PROOF_DOMAIN];
  for (const field of RESULT_PROOF_V1_FIELDS) {
    lines.push(`${field}=${fieldValue(field, (normalized as Record<string, unknown>)[field])}`);
  }
  return `${lines.join("\n")}\n`;
}

export function canonicalResultProofBytes(body: unknown, authoritativeNonce?: string): Buffer {
  return Buffer.from(canonicalResultProofText(body, authoritativeNonce), "utf8");
}

export function canonicalResultProofV2Text(body: unknown, authoritativeNonce?: string): string {
  const normalized = normalizeResultProofV2Body(body, authoritativeNonce);
  const lines: string[] = [RESULT_PROOF_V2_DOMAIN];
  for (const field of RESULT_PROOF_V2_FIELDS) {
    lines.push(`${field}=${fieldValue(field, (normalized as Record<string, unknown>)[field])}`);
  }
  return `${lines.join("\n")}\n`;
}

export function canonicalResultProofV2Bytes(body: unknown, authoritativeNonce?: string): Buffer {
  return Buffer.from(canonicalResultProofV2Text(body, authoritativeNonce), "utf8");
}

function privateKeyFromB64(privateKeyB64: string): crypto.KeyObject {
  if (typeof privateKeyB64 !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(privateKeyB64)) {
    invalid("RESULT_PROOF_KEY", "result private key is not a 32-byte Ed25519 private key");
  }
  const seed = Buffer.from(privateKeyB64, "base64url");
  if (seed.length !== 32) invalid("RESULT_PROOF_KEY", "result private key is not a 32-byte Ed25519 private key");
  const pkcs8Prefix = Buffer.from("302e020100300506032b657004220420", "hex");
  try {
    return crypto.createPrivateKey({ key: Buffer.concat([pkcs8Prefix, seed]), format: "der", type: "pkcs8" });
  } catch {
    return invalid("RESULT_PROOF_KEY", "result private key is not a valid Ed25519 private key");
  }
}

function publicKeyFromB64(publicKeyB64: string): crypto.KeyObject {
  ed25519PublicKeyBytes(publicKeyB64, "result public key");
  try {
    return crypto.createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: publicKeyB64 } as any, format: "jwk" });
  } catch {
    return invalid("RESULT_PROOF_KEY", "result public key is not a valid Ed25519 public key");
  }
}

/**
 * Sign a result body with the DEVICE-held result key. The caller supplies the
 * nonce separately so a proof is always bound to the delivery it belongs to.
 */
export function signResultProof(
  body: ResultProofBodyV1 | Record<string, any>,
  authoritativeNonce: string,
  privateKeyB64: string,
): ResultProofV1 {
  const normalized = normalizeResultProofBody(body, authoritativeNonce);
  const bytes = canonicalResultProofBytes(normalized, authoritativeNonce);
  const signature = `ed25519:${crypto.sign(null, bytes, privateKeyFromB64(privateKeyB64)).toString("base64url")}`;
  return { version: RESULT_PROOF_VERSION, ...normalized, signature };
}

export function signResultProofV2(
  body: ResultProofBodyV2 | Record<string, any>,
  authoritativeNonce: string,
  privateKeyB64: string,
): ResultProofV2 {
  const normalized = normalizeResultProofV2Body(body, authoritativeNonce);
  const bytes = canonicalResultProofV2Bytes(normalized, authoritativeNonce);
  const signature = `ed25519:${crypto.sign(null, bytes, privateKeyFromB64(privateKeyB64)).toString("base64url")}`;
  return { version: RESULT_PROOF_V2_VERSION, ...normalized, signature };
}

/**
 * Verify a device result proof against the AUTHORITATIVE command binding.
 *
 * Order matters: the identity/expiry-independent field checks run first so the
 * caller gets an honest reason, then the signature is checked over bytes that
 * already carry the authoritative nonce. Returns false for every failure -
 * a malformed proof is a failed verification, never a thrown error at a trust
 * boundary.
 */
export function verifyResultProof(
  proof: unknown,
  binding: ResultProofCommandBinding,
  publicKeyB64: string,
): boolean {
  try {
    const record = proof as Record<string, any>;
    if (!record || typeof record !== "object" || Array.isArray(record)) return false;
    if (record.version !== undefined && record.version !== RESULT_PROOF_VERSION && record.version !== RESULT_PROOF_V2_VERSION) return false;
    if (typeof record.signature !== "string" || !ED25519_SIGNATURE.test(record.signature)) return false;
    const body = record.version === RESULT_PROOF_V2_VERSION
      ? normalizeResultProofV2Body(record, binding.nonce)
      : normalizeResultProofBody(record, binding.nonce);
    if (body.taskId !== binding.taskId) return false;
    if (body.deviceId !== binding.deviceId) return false;
    if ((body.tenantId ?? null) !== (binding.tenantId ?? null)) return false;
    if (body.action !== binding.action) return false;
    if (record.nonce !== binding.nonce) return false;
    const bytes = record.version === RESULT_PROOF_V2_VERSION
      ? canonicalResultProofV2Bytes(body, binding.nonce)
      : canonicalResultProofBytes(body, binding.nonce);
    const signature = Buffer.from(record.signature.slice("ed25519:".length), "base64url");
    if (signature.length !== 64) return false;
    return crypto.verify(null, bytes, publicKeyFromB64(publicKeyB64), signature);
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------
// Enrollment proof of possession (the same key, proved before it is trusted).
// ---------------------------------------------------------------------------

/**
 * The exact bytes an enrolling device signs to prove it holds the result key
 * it is registering. Binds the server-issued challenge, the device id, and the
 * resolved tenant, so a captured enrollment request cannot be replayed against
 * a different device or tenant.
 */
export function enrollmentResultKeyProofText(input: { challenge: string; deviceId: string; tenantId: string | null }): string {
  if (typeof input.challenge !== "string" || !CHALLENGE_TOKEN.test(input.challenge)) {
    invalid("RESULT_ENROLLMENT_PROOF_INVALID", "resultKeyProof challenge is not a bare token");
  }
  const challenge = input.challenge;
  const deviceId = requireToken(input.deviceId, "resultKeyProof deviceId");
  const tenantId = requireToken(input.tenantId ?? "", "resultKeyProof tenantId");
  return `${RESULT_PROOF_ENROLLMENT_PREFIX}|${challenge}|${deviceId}|${tenantId}`;
}

export const DECLARED_RECLAIM_PREFIX = "declared-reclaim-v1";

/**
 * The exact bytes a RE-enrolling device signs to prove it still holds the
 * result key registered for the device row it declares. The challenge is
 * the enroll token's jti (unique per minted token, already held by the
 * device — same derivation as enrollmentResultKeyChallenge), so the proof
 * is bound to THIS enrollment attempt and cannot be replayed under a
 * different token; csrKeyFingerprint additionally binds it to the exact
 * CSR key being enrolled, so a captured (token, proof) pair is useless
 * under a different CSR. Tenant binding is deliberately absent: the caller
 * has already verified the token (scope + tenant resolution) before this
 * gate, and the agent cannot know the RESOLVED tenant id (the token may
 * carry the 't_default' alias). Cross-language mirror:
 * agent/supervisor/main.go declaredReclaimProofText — keep byte-identical.
 */
export function declaredReclaimProofText(input: { challenge: string; deviceId: string; csrKeyFingerprint: string }): string {
  if (typeof input.challenge !== "string" || !CHALLENGE_TOKEN.test(input.challenge)) {
    invalid("RESULT_ENROLLMENT_PROOF_INVALID", "declaredReclaimProof challenge is not a bare token");
  }
  if (typeof input.csrKeyFingerprint !== "string" || !/^[0-9a-f]{64}$/.test(input.csrKeyFingerprint)) {
    invalid("RESULT_ENROLLMENT_PROOF_INVALID", "declaredReclaimProof csrKeyFingerprint must be lowercase sha256 hex");
  }
  const deviceId = requireToken(input.deviceId, "declaredReclaimProof deviceId");
  return `${DECLARED_RECLAIM_PREFIX}|${input.challenge}|${deviceId}|${input.csrKeyFingerprint}`;
}

/** Verify a declared-reclaim possession proof against the STORED public key. Never throws. */
export function verifyDeclaredReclaimProof(input: {
  challenge: string;
  deviceId: string;
  csrKeyFingerprint: string;
  publicKeyB64: string;
  declaredProof: unknown;
}): boolean {
  try {
    if (typeof input.declaredProof !== "string" || !/^[A-Za-z0-9_-]{86}$/.test(input.declaredProof)) return false;
    const message = Buffer.from(declaredReclaimProofText({ challenge: input.challenge, deviceId: input.deviceId, csrKeyFingerprint: input.csrKeyFingerprint }), "utf8");
    const signature = Buffer.from(input.declaredProof, "base64url");
    if (signature.length !== 64) return false;
    return crypto.verify(null, message, publicKeyFromB64(input.publicKeyB64), signature);
  } catch {
    return false;
  }
}

export interface EnrollmentResultKeyInput {
  challenge: string;
  deviceId: string;
  tenantId: string | null;
  resultKeyId: string;
  resultPublicKeyB64: string;
  resultKeyProof: string;
}

/** The persisted shape of a device result key. There is no private half, by design. */
export interface DeviceResultKeyRecord {
  keyId: string;
  publicKeyB64: string;
  fingerprint: string;
  proofAlgorithm: string;
  proof: string;
}

/**
 * Validate the whole enrollment key material: shape, key id, public half, and a
 * proof of possession over the server-issued challenge. Returns exactly the
 * columns `DeviceResultKey` may hold.
 */
export function verifyEnrollmentResultKeyProof(input: EnrollmentResultKeyInput): DeviceResultKeyRecord {
  const keyId = typeof input.resultKeyId === "string" ? input.resultKeyId.trim() : "";
  if (!KEY_ID.test(keyId)) invalid("RESULT_ENROLLMENT_PROOF_INVALID", "resultKeyId is invalid");
  if (typeof input.resultKeyProof !== "string" || !/^[A-Za-z0-9_-]{86}$/.test(input.resultKeyProof)) {
    invalid("RESULT_ENROLLMENT_PROOF_INVALID", "resultKeyProof must be a base64url Ed25519 signature");
  }
  let fingerprint: string;
  try {
    fingerprint = keyFingerprintHex(ed25519PublicKeyBytes(input.resultPublicKeyB64, "resultPublicKeyB64"));
  } catch (error: any) {
    if (error instanceof ResultProofError) throw error;
    throw new ResultProofError("RESULT_ENROLLMENT_PROOF_KEY", String(error?.message || error));
  }
  const message = Buffer.from(enrollmentResultKeyProofText({
    challenge: input.challenge,
    deviceId: input.deviceId,
    tenantId: input.tenantId,
  }), "utf8");
  const signature = Buffer.from(input.resultKeyProof, "base64url");
  if (signature.length !== 64 || !crypto.verify(null, message, publicKeyFromB64(input.resultPublicKeyB64), signature)) {
    invalid("RESULT_ENROLLMENT_PROOF_INVALID", "resultKeyProof does not prove possession of the registered result key");
  }
  return { keyId, publicKeyB64: String(input.resultPublicKeyB64), fingerprint, proofAlgorithm: "Ed25519", proof: input.resultKeyProof };
}

/** The public half of a result key, for enrollment responses and diagnostics. */
export function resultKeyPublicMaterial(publicKeyB64: string): { publicKeyB64: string; fingerprint: string } {
  return { publicKeyB64: String(publicKeyB64), fingerprint: keyFingerprintHex(ed25519PublicKeyBytes(publicKeyB64, "resultPublicKeyB64")) };
}

/**
 * The challenge an enrolling device proves its result key against.
 *
 * For a token-credentialed enrollment it is the enroll token's own `jti`: the
 * device already holds that token, so proof of possession needs no extra round
 * trip, and the value is unique per minted token. A credential with no `jti`
 * (a legacy token) can register no result key — the alternative would be a
 * challenge both sides can guess, which proves nothing.
 */
export function enrollmentResultKeyChallenge(tokenPayload: unknown): string | null {
  const jti = (tokenPayload as any)?.jti;
  if (typeof jti !== "string") return null;
  return BARE_TOKEN.test(jti) ? jti : null;
}

/**
 * The challenge a CERT-credentialed rotation proves against: the device's
 * current cert fingerprint, which the device already presents on every dial and
 * which rotates with the cert, so a captured renewal cannot be replayed later.
 */
export function rotationResultKeyChallenge(certFingerprint: unknown): string | null {
  const fp = typeof certFingerprint === "string" ? certFingerprint.trim().toLowerCase() : "";
  return /^[0-9a-f]{64}$/.test(fp) ? fp : null;
}

// ---------------------------------------------------------------------------
// The two-step registration for a FIRST enrollment.
//
// The proof message binds the device id, and on a first enrollment the SERVER
// mints that id - the device cannot know it before the response, so it cannot
// sign a proof about it yet. Rather than hand the device a key (never) or
// weaken the proof (never), the enroll response carries a short-lived, signed,
// device-and-tenant-bound CHALLENGE the device redeems in one authenticated
// follow-up call. It is stateless: no column, no table, and a challenge is
// useless to any other device or tenant.
//
// EST does not need this step: a device that already has an id knows it, so it
// registers the key inline against the enroll token's jti (or its cert pin).
// ---------------------------------------------------------------------------

const RESULT_KEY_CHALLENGE_SCOPE = "result-key";
const RESULT_KEY_CHALLENGE_TTL = "15m";

/** Mint the redeemable challenge. Short-lived, single-purpose, device-bound. */
export function issueResultKeyChallenge(input: { deviceId: string; tenantId: string; secret: string }): string {
  return jwt.sign({ scope: RESULT_KEY_CHALLENGE_SCOPE, deviceId: input.deviceId, tenantId: input.tenantId }, input.secret, {
    expiresIn: RESULT_KEY_CHALLENGE_TTL,
    jwtid: randomUUID(),
  });
}

/**
 * Verify a redeemed challenge. Returns the device/tenant it is bound to, or
 * null. A challenge for another device or tenant is refused here, before the
 * proof is even looked at.
 */
export function verifyResultKeyChallenge(input: { challenge: string; secret: string }): { deviceId: string; tenantId: string } | null {
  try {
    const payload: any = jwt.verify(input.challenge, input.secret, { algorithms: ["HS256"] });
    if (payload?.scope !== RESULT_KEY_CHALLENGE_SCOPE) return null;
    if (typeof payload.deviceId !== "string" || !BARE_TOKEN.test(payload.deviceId)) return null;
    if (typeof payload.tenantId !== "string" || !BARE_TOKEN.test(payload.tenantId)) return null;
    return { deviceId: payload.deviceId, tenantId: payload.tenantId };
  } catch {
    return null;
  }
}
