/**
 * AG-003 - the cross-language device result-proof contract.
 *
 * This module is the readable, dependency-free statement of what a device signs
 * when it reports a command result. It is mirrored (deliberately, and only
 * here) by two implementations that cannot import each other:
 *
 *   - `backend/src/lib/result-proof.ts` (TypeScript, node:crypto)
 *   - `agent/supervisor/result_proof.go`    (Go, crypto/ed25519)
 *
 * All three MUST produce byte-identical canonical output for the same result,
 * or the server refuses every result a genuine device reports.
 *
 * Canonical form (do not "simplify" this):
 *   - V1 uses domain separator `vmr-result-proof-v1`; V2 uses
 *     `vmr-result-proof-v2` and appends `pkgPreflightHash` to the V1 fields;
 *   - then one `field=value` line per signed field, in declaration order,
 *     LF-terminated including the final line;
 *   - `version` and `signature` are NOT part of the signed bytes;
 *   - every value is a bare token, a small enum, an integer, a boolean, or the
 *     empty string for "absent" - there is no escaping layer, which is exactly
 *     why the canonical form is a field list and not JSON.
 *
 * V2's `pkgPreflightHash` is empty when absent, otherwise lowercase SHA-256
 * over canonical UTF-8 JSON: recursively sorted object keys (UTF-8 byte order),
 * no whitespace, JSON string escaping, safe integers only, and `-0` normalized
 * to `0`. The Go and TypeScript hash vectors include Unicode, nested values,
 * booleans, null and negative zero.
 *
 * The signed field set is fixed by the security contract: a proof must bind
 * WHICH command (task, device, tenant, action, single-use nonce) and WHAT
 * happened (result kind, simulation flag, kernel state, exit codes, reboot
 * flag, completion instant). Dropping any of them would let a valid proof from
 * one delivery be replayed as the result of another.
 */

/** Domain separator: a signature over these bytes is a result proof and nothing else. */
export const RESULT_PROOF_DOMAIN = "vmr-result-proof-v1";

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

/** Fields carried alongside the signed body but never part of what is signed. */
export const RESULT_PROOF_V1_METADATA_FIELDS = ["version", "signature"] as const;

/** The two terminal result kinds. A closed vocabulary: no third kind exists. */
export const RESULT_PROOF_RESULT_KINDS = ["execution", "dry_run"] as const;

/**
 * What the device knew about the RUNNING kernel when it purged. `unknown` is a
 * real, reportable state - it is exactly why an unknown-kernel purge success is
 * refused: "I removed the running kernel family" is a claim, not a fact.
 */
export const RESULT_PROOF_KERNEL_STATES = ["not-running", "running", "unknown", "refused"] as const;

/** The proof-of-possession message an enrolling device signs before enrollment. */
export const RESULT_PROOF_ENROLLMENT_PREFIX = "enroll-result-key-v1";

/** The shape a device generates, signs, and sends. */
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

/** V2 adds a binding for structured candidate telemetry without breaking V1. */
export const RESULT_PROOF_V2_DOMAIN = "vmr-result-proof-v2";
export const RESULT_PROOF_V2_FIELDS = [
  ...RESULT_PROOF_V1_FIELDS,
  "pkgPreflightHash",
] as const;

export interface ResultProofV2 extends Omit<ResultProofV1, "version"> {
  version: 2;
  /** Lowercase SHA-256 over canonical UTF-8 JSON of pkgPreflight; empty when absent. */
  pkgPreflightHash: string;
}

/**
 * The enrollment handshake, in one place:
 *
 *   device: generate Ed25519 result keypair -> build the proof message
 *           `enroll-result-key-v1|<challenge>|<deviceId>|<tenantId>` -> sign it
 *           -> POST { resultKeyId, resultPublicKeyB64, resultKeyProof }
 *   server: verify the proof against the challenge it issued -> store ONLY
 *           { keyId, publicKeyB64, fingerprint, proofAlgorithm, proof }
 *
 * The server never returns a result private key on any enrollment path (regular
 * or EST), and `DeviceResultKey` has no private column to put one in.
 */
export const ENROLLMENT_RESULT_KEY_REQUEST_FIELDS = [
  "resultKeyId",
  "resultPublicKeyB64",
  "resultKeyProof",
  "challenge",
] as const;
