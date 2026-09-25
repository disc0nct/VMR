import crypto from "node:crypto";
import { getOrCreateSigningKey } from "./pki.js";

/**
 * AG-001 - the ONE canonical command envelope.
 *
 * Every producer signs with `signCommandEnvelope` and the agent re-derives the
 * same bytes with `canonicalEnvelopeBytes`. The canonical form is a MIRROR of
 * `shared/command-envelope.ts` and `agent/supervisor/command_envelope.go`:
 * top-level fields in declared order, nested object keys sorted, dense arrays,
 * finite numbers only. Changing one without the other two silently breaks every
 * command in the fleet, so the shape lives in one place per language and the
 * plan's published dry-run hash/signature pair is the cross-check.
 *
 * The types below are declared here rather than imported from `shared/` on
 * purpose: the backend compiles with `rootDir: src`, so a cross-workspace type
 * import would break `tsc -p tsconfig.json`. `shared/types.ts` owns the
 * published shape; this is its build-compatible copy.
 *
 * Why fixed order instead of "whatever JSON.stringify produced": the signature
 * is over BYTES. A serializer whose key order depends on insertion order would
 * make the same logical command produce different signatures on two nodes, and
 * would let a proxy reorder keys into a different (still valid) command.
 */

export interface CommandArtifactV1 {
  kind: string;
  url: string;
  sizeBytes: number;
  sha256: string;
  keyId: string;
}

export interface CommandEnvelopeV1 {
  version: 1;
  taskId: string;
  deviceId: string;
  tenantId: string | null;
  action: string;
  params: Record<string, unknown>;
  dryRun: boolean;
  nonce: string;
  issuedAt: string;
  expiresAt: string;
  artifacts: CommandArtifactV1[];
  payloadHash: string;
  signature: string;
}

export const COMMAND_ENVELOPE_VERSION = 1 as const;

/** The signed field set, in the exact order the canonical bytes emit them. */
export const COMMAND_ENVELOPE_V1_FIELDS = [
  "version",
  "taskId",
  "deviceId",
  "tenantId",
  "action",
  "params",
  "dryRun",
  "nonce",
  "issuedAt",
  "expiresAt",
  "artifacts",
] as const;

/** Carried alongside the signed body, never part of what is signed. */
export const COMMAND_ENVELOPE_V1_METADATA_FIELDS = ["payloadHash", "signature"] as const;

/**
 * Every action an agent may execute. Deliberately the agent allow-list
 * vocabulary: a producer that invents an action gets a signed envelope the
 * agent will refuse, which is the behaviour we want (a typo must not become an
 * unsigned command).
 */
export const COMMAND_ENVELOPE_ACTIONS: ReadonlySet<string> = new Set([
  "patch_install",
  "pkg_update",
  "pip_update",
  "npm_update",
  "software_remove",
  "service_disable",
  "registry_set",
  "firewall_rule",
  "config_hardening",
  "script_run_sandboxed",
  "run_scan",
  "wua_update",
  "precheck",
  "postcheck",
  "rollback",
  "uninstall_agent",
  "self_update",
  "self_update_windows",
  "self_update_linux",
  "system_reboot",
  "snapshot_create",
  "posture_audit",
  "offline_pkg_install",
]);

export type CommandEnvelopeErrorCode =
  | "COMMAND_ENVELOPE_INVALID"
  | "COMMAND_ENVELOPE_FIELD"
  | "COMMAND_ENVELOPE_VERSION"
  | "COMMAND_ENVELOPE_ACTION"
  | "COMMAND_ENVELOPE_ARTIFACT"
  | "COMMAND_ENVELOPE_NUMBER"
  | "COMMAND_ENVELOPE_TIME"
  | "COMMAND_ENVELOPE_EXPIRED"
  | "COMMAND_ENVELOPE_HASH"
  | "COMMAND_ENVELOPE_SIGNATURE"
  | "COMMAND_ENVELOPE_KEY"
  | "COMMAND_ENVELOPE_DRY_RUN";

export class CommandEnvelopeError extends Error {
  readonly code: CommandEnvelopeErrorCode;

  constructor(code: CommandEnvelopeErrorCode, message: string) {
    super(message);
    this.name = "CommandEnvelopeError";
    this.code = code;
  }
}

function invalid(message: string): never {
  throw new CommandEnvelopeError("COMMAND_ENVELOPE_INVALID", message);
}

const SHA256_HEX = /^[0-9a-f]{64}$/;
const ED25519_SIGNATURE = /^ed25519:[A-Za-z0-9_-]{86}$/;
const KEY_ID = /^[A-Za-z0-9._-]{1,64}$/;
const ARTIFACT_KIND = /^[a-z][a-z0-9._-]{0,63}$/;
const BARE_TOKEN = /^[A-Za-z0-9._:-]{1,256}$/;
const MAX_URL = 2048;
const MAX_ARTIFACTS = 32;
/** Clock skew allowed between the signer and the verifier for `issuedAt`. */
export const COMMAND_ENVELOPE_CLOCK_SKEW_MS = 5 * 60 * 1000;

function canonicalNestedValue(value: unknown, path: string, ancestors: Set<object>): string {
  if (value === null) return "null";
  if (typeof value === "string") return JSON.stringify(value);
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new CommandEnvelopeError("COMMAND_ENVELOPE_NUMBER", `${path} must be a finite number`);
    return JSON.stringify(value);
  }
  if (typeof value !== "object") invalid(`${path} is not JSON-serializable`);
  if (ancestors.has(value as object)) throw new CommandEnvelopeError("COMMAND_ENVELOPE_INVALID", `${path} contains a cycle`);
  ancestors.add(value as object);
  try {
    if (Array.isArray(value)) {
      // A sparse array serializes to `null` here and to nothing in Go: refuse it
      // rather than sign bytes the agent cannot reproduce.
      if (Object.keys(value).length !== value.length) invalid(`${path} must be a dense JSON array`);
      return `[${value.map((entry, index) => canonicalNestedValue(entry, `${path}[${index}]`, ancestors)).join(",")}]`;
    }
    const prototype = Object.getPrototypeOf(value);
    if ((prototype !== Object.prototype && prototype !== null) || Object.getOwnPropertySymbols(value as object).length > 0) {
      invalid(`${path} must be a plain JSON object`);
    }
    const object = value as Record<string, unknown>;
    return `{${Object.keys(object).sort().map((key) => `${JSON.stringify(key)}:${canonicalNestedValue(object[key], `${path}.${key}`, ancestors)}`).join(",")}}`;
  } finally {
    ancestors.delete(value as object);
  }
}

/** The exact bytes a producer signs and a consumer re-derives. */
export function canonicalEnvelopeText(envelope: Partial<CommandEnvelopeV1> | Record<string, any>): string {
  if (!envelope || typeof envelope !== "object" || Array.isArray(envelope)) invalid("envelope must be an object");
  const record = envelope as Record<string, any>;
  const allowed = new Set<string>([...COMMAND_ENVELOPE_V1_FIELDS, ...COMMAND_ENVELOPE_V1_METADATA_FIELDS]);
  const unknown = Object.keys(record).filter((key) => !allowed.has(key));
  if (unknown.length > 0) invalid(`envelope contains unsupported fields: ${unknown.sort().join(",")}`);
  for (const field of COMMAND_ENVELOPE_V1_FIELDS) {
    if (!Object.prototype.hasOwnProperty.call(record, field)) throw new CommandEnvelopeError("COMMAND_ENVELOPE_FIELD", `envelope.${field} is required`);
  }
  if (record.version !== COMMAND_ENVELOPE_VERSION) {
    throw new CommandEnvelopeError("COMMAND_ENVELOPE_VERSION", `envelope.version must be ${COMMAND_ENVELOPE_VERSION}`);
  }
  const parts: string[] = [];
  for (const field of COMMAND_ENVELOPE_V1_FIELDS) {
    parts.push(`${JSON.stringify(field)}:${canonicalNestedValue(record[field], `envelope.${field}`, new Set())}`);
  }
  return `{${parts.join(",")}}`;
}

export function canonicalEnvelopeBytes(envelope: Partial<CommandEnvelopeV1> | Record<string, any>): Buffer {
  return Buffer.from(canonicalEnvelopeText(envelope), "utf8");
}

function requireToken(value: unknown, name: string): string {
  if (typeof value !== "string" || !BARE_TOKEN.test(value)) throw new CommandEnvelopeError("COMMAND_ENVELOPE_FIELD", `${name} must be a non-empty bare token`);
  return value;
}

function requireInstant(value: unknown, name: string): number {
  if (typeof value !== "string" || value.length > 64) throw new CommandEnvelopeError("COMMAND_ENVELOPE_TIME", `${name} must be an ISO-8601 instant`);
  const parsed = Date.parse(value);
  if (!Number.isFinite(parsed)) throw new CommandEnvelopeError("COMMAND_ENVELOPE_TIME", `${name} must be an ISO-8601 instant`);
  return parsed;
}

function requireArtifact(value: unknown, index: number): CommandArtifactV1 {
  const path = `envelope.artifacts[${index}]`;
  if (!value || typeof value !== "object" || Array.isArray(value)) invalid(`${path} must be an object`);
  const record = value as Record<string, any>;
  const keys = Object.keys(record).sort().join(",");
  if (keys !== "keyId,kind,sha256,sizeBytes,url") invalid(`${path} must carry exactly kind, url, sizeBytes, sha256, keyId`);
  const kind = String(record.kind || "");
  const url = String(record.url || "");
  const sha256 = String(record.sha256 || "").toLowerCase();
  const keyId = String(record.keyId || "");
  const sizeBytes = record.sizeBytes;
  if (!ARTIFACT_KIND.test(kind)) throw new CommandEnvelopeError("COMMAND_ENVELOPE_ARTIFACT", `${path}.kind is invalid`);
  if (typeof url !== "string" || !url || url.length > MAX_URL) throw new CommandEnvelopeError("COMMAND_ENVELOPE_ARTIFACT", `${path}.url is invalid`);
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(url);
  } catch {
    throw new CommandEnvelopeError("COMMAND_ENVELOPE_ARTIFACT", `${path}.url must be absolute`);
  }
  if (parsedUrl.protocol !== "http:" && parsedUrl.protocol !== "https:") {
    throw new CommandEnvelopeError("COMMAND_ENVELOPE_ARTIFACT", `${path}.url must be http(s)`);
  }
  if (parsedUrl.username || parsedUrl.password) throw new CommandEnvelopeError("COMMAND_ENVELOPE_ARTIFACT", `${path}.url must not carry credentials`);
  if (typeof sizeBytes !== "number" || !Number.isSafeInteger(sizeBytes) || sizeBytes < 0) {
    throw new CommandEnvelopeError("COMMAND_ENVELOPE_ARTIFACT", `${path}.sizeBytes must be a non-negative integer`);
  }
  if (!SHA256_HEX.test(sha256)) throw new CommandEnvelopeError("COMMAND_ENVELOPE_ARTIFACT", `${path}.sha256 must be a lowercase SHA-256 hex digest`);
  if (!KEY_ID.test(keyId)) throw new CommandEnvelopeError("COMMAND_ENVELOPE_ARTIFACT", `${path}.keyId is invalid`);
  return { kind, url, sizeBytes, sha256, keyId };
}

/**
 * Full structural validation of an unsigned envelope body. Called by both the
 * signer and the verifier so a malformed command is refused at the boundary
 * rather than after a signature check that could not have passed anyway.
 */
export function normalizeCommandEnvelope(envelope: Record<string, any>): Record<string, any> {
  if (!envelope || typeof envelope !== "object" || Array.isArray(envelope)) invalid("envelope must be an object");
  if (envelope.version !== COMMAND_ENVELOPE_VERSION) {
    throw new CommandEnvelopeError("COMMAND_ENVELOPE_VERSION", `envelope.version must be ${COMMAND_ENVELOPE_VERSION}`);
  }
  const taskId = requireToken(envelope.taskId, "envelope.taskId");
  const deviceId = requireToken(envelope.deviceId, "envelope.deviceId");
  const tenantId = envelope.tenantId === null ? null : requireToken(envelope.tenantId, "envelope.tenantId");
  const action = requireToken(envelope.action, "envelope.action");
  if (!COMMAND_ENVELOPE_ACTIONS.has(action)) {
    throw new CommandEnvelopeError("COMMAND_ENVELOPE_ACTION", `envelope.action ${action} is not an agent action`);
  }
  if (typeof envelope.dryRun !== "boolean") invalid("envelope.dryRun must be a boolean");
  const nonce = requireToken(envelope.nonce, "envelope.nonce");
  const issuedAt = requireInstant(envelope.issuedAt, "envelope.issuedAt");
  const expiresAt = requireInstant(envelope.expiresAt, "envelope.expiresAt");
  if (expiresAt <= issuedAt) throw new CommandEnvelopeError("COMMAND_ENVELOPE_TIME", "envelope.expiresAt must be after issuedAt");
  const params = envelope.params;
  if (params === null || typeof params !== "object" || Array.isArray(params)) invalid("envelope.params must be a JSON object");
  if (!Array.isArray(envelope.artifacts)) invalid("envelope.artifacts must be an array");
  if (envelope.artifacts.length > MAX_ARTIFACTS) invalid(`envelope.artifacts must carry at most ${MAX_ARTIFACTS} records`);
  const artifacts = envelope.artifacts.map(requireArtifact);
  // Canonicalize params now so a non-finite number or a prototype-polluted
  // object is refused here, not deep inside the signer.
  canonicalNestedValue(params, "envelope.params", new Set());
  return {
    version: COMMAND_ENVELOPE_VERSION,
    taskId,
    deviceId,
    tenantId,
    action,
    params,
    dryRun: envelope.dryRun,
    nonce,
    issuedAt: envelope.issuedAt,
    expiresAt: envelope.expiresAt,
    artifacts,
  };
}

function privateKeyFromB64(privateKeyB64: string): crypto.KeyObject {
  if (typeof privateKeyB64 !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(privateKeyB64)) {
    throw new CommandEnvelopeError("COMMAND_ENVELOPE_KEY", "signing key is not a 32-byte Ed25519 private key");
  }
  const seed = Buffer.from(privateKeyB64, "base64url");
  if (seed.length !== 32) throw new CommandEnvelopeError("COMMAND_ENVELOPE_KEY", "signing key is not a 32-byte Ed25519 private key");
  // Node's Ed25519 JWK import needs `x` alongside `d`; the wire/CLI contract
  // carries the 32-byte seed only, so wrap it in the standard PKCS#8 prefix
  // and let Node derive the public half.
  const pkcs8Prefix = Buffer.from("302e020100300506032b657004220420", "hex");
  try {
    return crypto.createPrivateKey({ key: Buffer.concat([pkcs8Prefix, seed]), format: "der", type: "pkcs8" });
  } catch {
    throw new CommandEnvelopeError("COMMAND_ENVELOPE_KEY", "signing key is not a valid Ed25519 private key");
  }
}

function publicKeyFromB64(publicKeyB64: string): crypto.KeyObject {
  if (typeof publicKeyB64 !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(publicKeyB64)) {
    throw new CommandEnvelopeError("COMMAND_ENVELOPE_KEY", "verify key is not a 32-byte Ed25519 public key");
  }
  try {
    return crypto.createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: publicKeyB64 } as any, format: "jwk" });
  } catch {
    throw new CommandEnvelopeError("COMMAND_ENVELOPE_KEY", "verify key is not a valid Ed25519 public key");
  }
}

export interface CommandEnvelopeVerificationOptions {
  /**
   * When supplied, the envelope must also be INSIDE its issue window at that
   * instant. Omitted by design for audit/replay verification: a signature stays
   * verifiable forever, while `assertCommandEnvelopeFresh` (server dispatch)
   * and the agent's own `verifyCommandEnvelopeAt` are the acceptance gates.
   */
  now?: Date;
}

/**
 * Sign the canonical bytes of a fully enriched envelope. Callers MUST have
 * finished artifact enrichment first: the server signs after enrichment, never
 * before, or the signature would not cover the artifact array.
 */
export function signCommandEnvelope(
  envelope: Record<string, any>,
  privateKeyB64?: string,
): CommandEnvelopeV1 {
  const body = normalizeCommandEnvelope(envelope);
  const bytes = canonicalEnvelopeBytes(body);
  const key = privateKeyB64 ? privateKeyFromB64(privateKeyB64) : privateKeyFromB64(getOrCreateSigningKey().privateKeyB64);
  const payloadHash = crypto.createHash("sha256").update(bytes).digest("hex");
  const signature = `ed25519:${crypto.sign(null, bytes, key).toString("base64url")}`;
  return { ...(body as unknown as CommandEnvelopeV1), payloadHash, signature };
}

/**
 * Recompute the canonical bytes, compare the payload hash, then verify the
 * Ed25519 signature. Every independent mutation of any signed field - action,
 * device, task, dryRun, params, nonce, tenant, artifact URL/size/digest/keyId
 * - changes the bytes and fails here.
 */
export function verifyCommandEnvelope(
  envelope: unknown,
  publicKeyB64: string,
  options: CommandEnvelopeVerificationOptions = {},
): boolean {
  try {
    const record = envelope as Record<string, any>;
    if (!record || typeof record !== "object" || Array.isArray(record)) return false;
    if (typeof record.payloadHash !== "string" || !SHA256_HEX.test(record.payloadHash)) return false;
    if (typeof record.signature !== "string" || !ED25519_SIGNATURE.test(record.signature)) return false;
    const body = normalizeCommandEnvelope(record);
    const bytes = canonicalEnvelopeBytes(body);
    if (crypto.createHash("sha256").update(bytes).digest("hex") !== record.payloadHash) return false;
    if (options.now !== undefined) {
      const now = new Date(options.now);
      if (!Number.isFinite(now.getTime())) return false;
      if (!isCommandEnvelopeFresh(body, now)) return false;
    }
    const signature = Buffer.from(record.signature.slice("ed25519:".length), "base64url");
    if (signature.length !== 64) return false;
    return crypto.verify(null, bytes, publicKeyFromB64(publicKeyB64), signature);
  } catch {
    // A malformed envelope is a failed verification, never a thrown error at a
    // trust boundary: the caller's answer is the same either way.
    return false;
  }
}

/**
 * Issue-window gate. Deliberately SEPARATE from signature verification so a
 * persisted, auditable envelope stays verifiable after it expires while
 * execution of it stops at `expiresAt`.
 */
export function isCommandEnvelopeFresh(envelope: Record<string, any>, now: Date = new Date()): boolean {
  const nowMs = now instanceof Date ? now.getTime() : NaN;
  if (!Number.isFinite(nowMs)) return false;
  const issuedAt = Date.parse(String(envelope?.issuedAt ?? ""));
  const expiresAt = Date.parse(String(envelope?.expiresAt ?? ""));
  if (!Number.isFinite(issuedAt) || !Number.isFinite(expiresAt)) return false;
  return issuedAt <= nowMs + COMMAND_ENVELOPE_CLOCK_SKEW_MS && expiresAt > nowMs;
}

/** Throw a typed error instead of returning false, for producer-side checks. */
export function assertCommandEnvelopeFresh(envelope: Record<string, any>, now: Date = new Date()): void {
  if (!isCommandEnvelopeFresh(envelope, now)) {
    throw new CommandEnvelopeError("COMMAND_ENVELOPE_EXPIRED", "command envelope is outside its issue window");
  }
}

// ---------------------------------------------------------------------------
// Artifact enrichment (AG-001: the server signs AFTER this has run).
// ---------------------------------------------------------------------------

/**
 * The (url, digest, kind) param pairs a producer may stamp onto a command. Each
 * pair becomes ONE signed artifact record, so the agent can prove the URL it is
 * about to fetch is the URL the server signed - the split that turns a signed
 * command into "download whatever this URL says".
 */
const ARTIFACT_PARAM_PAIRS: ReadonlyArray<{ kind: string; url: string; sha256: string; sizeBytes?: string }> = [
  { kind: "agent-binary", url: "binaryUrl", sha256: "binarySha256", sizeBytes: "binarySizeBytes" },
  { kind: "msu", url: "msuUrl", sha256: "msuSha256", sizeBytes: "msuSizeBytes" },
  { kind: "package", url: "msiUrl", sha256: "msiSha256", sizeBytes: "msiSizeBytes" },
  { kind: "bundle", url: "bundleUrl", sha256: "bundleSha256", sizeBytes: "bundleSizeBytes" },
];

/**
 * Derive the signed artifact array from already-enriched params.
 *
 * A pair is included only when BOTH the URL and a well-formed digest are
 * present: a URL without a digest is not an artifact this envelope can
 * authorize, and the agent refuses it. `sizeBytes` is 0 when the producer has
 * no length to pin (the digest is the binding; 0 means "length not pinned").
 */
export function deriveCommandArtifacts(
  params: Record<string, any> | null | undefined,
  opts: { keyId: string; origin?: string | null } = { keyId: "" },
): CommandArtifactV1[] {
  const keyId = KEY_ID.test(String(opts.keyId || "")) ? String(opts.keyId) : "";
  if (!keyId) return [];
  const source = params && typeof params === "object" && !Array.isArray(params) ? params : {};
  const artifacts: CommandArtifactV1[] = [];
  const seen = new Set<string>();
  for (const pair of ARTIFACT_PARAM_PAIRS) {
    const rawUrl = source[pair.url];
    const rawSha = source[pair.sha256];
    if (typeof rawUrl !== "string" || !rawUrl.trim()) continue;
    if (typeof rawSha !== "string" || !SHA256_HEX.test(rawSha.trim().toLowerCase())) continue;
    const sha256 = rawSha.trim().toLowerCase();
    let url = rawUrl.trim();
    if (!/^https?:\/\//i.test(url)) {
      if (!opts.origin) continue;
      url = `${String(opts.origin).replace(/\/+$/, "")}/${url.replace(/^\/+/, "")}`;
    }
    if (seen.has(url)) continue;
    seen.add(url);
    const rawSize = pair.sizeBytes ? source[pair.sizeBytes] : undefined;
    const sizeBytes = typeof rawSize === "number" && Number.isSafeInteger(rawSize) && rawSize >= 0 ? rawSize : 0;
    artifacts.push({ kind: pair.kind, url, sizeBytes, sha256, keyId });
  }
  return artifacts;
}

// ---------------------------------------------------------------------------
// AG-002: the signed dry-run branch.
//
// `dryRun` is an OUTER SIGNED field. It is the ONLY input that selects
// simulation, and it is read before any package manager, downloader, filesystem
// mutator, service call, process creation, or AWX request happens. A `params`
// key literally named "dryRun" is ordinary untrusted data: reading it anywhere
// near this decision would let a command param both re-enable execution inside
// a signed dry run and manufacture a simulation for a real one.
// ---------------------------------------------------------------------------

/** Hard cap on the returned plan, mirrored by the Go agent's identical cap. */
export const MAX_SIMULATION_PLAN_STEPS = 8;

/**
 * The allow-listed plan, keyed by action. Every step is a FIXED LITERAL: no
 * param value is echoed in, so a hostile params blob cannot smuggle text into a
 * plan an operator reads as trusted. An action outside the table gets the
 * generic two-step plan rather than an invented one.
 */
const SIMULATION_PLANS: Readonly<Record<string, readonly string[]>> = Object.freeze({
  patch_install: ["verify signed command envelope", "resolve signed msu artifact record", "skip installer download", "skip wusa/dism installation", "skip post-install KB probe"],
  pkg_update: ["verify signed command envelope", "resolve package manager for this host", "skip package upgrade", "skip package manager fact refresh"],
  pip_update: ["verify signed command envelope", "resolve pip interpreter", "skip pip upgrade"],
  npm_update: ["verify signed command envelope", "resolve npm installation", "skip npm upgrade"],
  software_remove: ["verify signed command envelope", "resolve package manager for this host", "skip package removal", "skip purge of cached package artifacts"],
  service_disable: ["verify signed command envelope", "skip service stop and start-type change"],
  registry_set: ["verify signed command envelope", "skip registry value write"],
  firewall_rule: ["verify signed command envelope", "skip firewall rule add and reload"],
  config_hardening: ["verify signed command envelope", "skip configuration hardening change"],
  script_run_sandboxed: ["verify signed command envelope", "skip script write and low-privilege execution"],
  wua_update: ["verify signed command envelope", "skip Windows Update Agent installation"],
  offline_pkg_install: ["verify signed command envelope", "resolve signed offline bundle record", "skip bundle download and install"],
  system_reboot: ["verify signed command envelope", "skip host reboot"],
  snapshot_create: ["verify signed command envelope", "skip snapshot creation"],
  uninstall_agent: ["verify signed command envelope", "skip agent uninstall and cleanup detach"],
  self_update: ["verify signed command envelope", "resolve signed agent binary artifact record", "skip binary download and staged swap"],
  self_update_windows: ["verify signed command envelope", "resolve signed agent binary artifact record", "skip binary download and staged swap"],
  self_update_linux: ["verify signed command envelope", "resolve signed agent binary artifact record", "skip binary download and staged swap"],
  rollback: ["verify signed command envelope", "skip inverse remediation"],
  precheck: ["verify signed command envelope", "skip precheck execution"],
  postcheck: ["verify signed command envelope", "skip postcheck execution"],
  posture_audit: ["verify signed command envelope", "skip auditor provisioning and audit run"],
  run_scan: ["verify signed command envelope", "skip inventory collection and scan push"],
});

const DEFAULT_SIMULATION_PLAN: readonly string[] = ["verify signed command envelope", "no host change is planned for this action family"];

export interface SimulatedCommandResult {
  resultKind: "dry_run";
  simulated: true;
  dryRun: true;
  exitCode: 0;
  action: string;
  taskId: string;
  deviceId: string;
  tenantId: string | null;
  nonce: string;
  /** Bounded, allow-listed, action-derived. Never contains param data. */
  plan: string[];
}

/**
 * Read the signed dry-run decision. This is the ONLY predicate that may be
 * consulted: it looks at the outer field and at nothing else, so a `params`
 * key named "dryRun" can neither turn simulation on nor off.
 */
export function isSignedDryRun(envelope: unknown): boolean {
  if (!envelope || typeof envelope !== "object" || Array.isArray(envelope)) return false;
  return (envelope as Record<string, unknown>).dryRun === true;
}

function boundedSimulationPlan(action: string): string[] {
  const steps = SIMULATION_PLANS[action] || DEFAULT_SIMULATION_PLAN;
  return steps.slice(0, MAX_SIMULATION_PLAN_STEPS).map((step) => String(step));
}

/**
 * The dry-run branch of an ALREADY-VERIFIED command. It returns a bounded
 * simulation plan and NEVER calls `onCall` - that callback is the mutating
 * seam, and invoking it here would make the signature meaningless.
 *
 * Fail-closed on the two ways a caller could get this wrong: an envelope whose
 * OUTER `dryRun` is not exactly `true` is refused (so a params key cannot
 * manufacture a simulation for a real command), and an action outside the
 * agent allow-list is refused (so a dry run is never a way to smuggle an
 * unlisted action past the executor's own gate).
 */
export function simulateEnvelope(
  envelope: Partial<CommandEnvelopeV1> | Record<string, any>,
  onCall?: (step: string, params: Record<string, any>) => unknown,
): SimulatedCommandResult {
  void onCall; // deliberately never invoked - the parameter exists so callers can prove it.
  if (!envelope || typeof envelope !== "object" || Array.isArray(envelope)) invalid("envelope must be an object");
  const record = envelope as Record<string, any>;
  if (record.dryRun !== true) {
    throw new CommandEnvelopeError("COMMAND_ENVELOPE_DRY_RUN", "envelope.dryRun is not the signed dry-run value; refusing to simulate");
  }
  const action = String(record.action || "");
  if (!COMMAND_ENVELOPE_ACTIONS.has(action)) {
    throw new CommandEnvelopeError("COMMAND_ENVELOPE_DRY_RUN", `envelope.action ${action} is not an agent action`);
  }
  return {
    resultKind: "dry_run",
    simulated: true,
    dryRun: true,
    exitCode: 0,
    action,
    taskId: String(record.taskId ?? ""),
    deviceId: String(record.deviceId ?? ""),
    tenantId: record.tenantId === null || record.tenantId === undefined ? null : String(record.tenantId),
    nonce: String(record.nonce ?? ""),
    plan: boundedSimulationPlan(action),
  };
}
