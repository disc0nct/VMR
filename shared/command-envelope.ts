/**
 * AG-001 - the cross-language command envelope contract.
 *
 * This module is the readable, dependency-free statement of what the server
 * signs and the agent verifies. It is mirrored (deliberately, and only here)
 * by two implementations that cannot import each other:
 *
 *   - `backend/src/lib/command-envelope.ts` (TypeScript, node:crypto)
 *   - `agent/supervisor/command_envelope.go`  (Go, crypto/ed25519)
 *
 * All three MUST produce byte-identical canonical output for the same envelope,
 * or the agent refuses a genuine command. The Go fixture in
 * agent/supervisor/command_envelope_test.go and the plan's published dry-run
 * hash/signature pair are the two independent checks on that agreement.
 *
 * Canonical form (do not "simplify" this):
 *   - the top-level keys are emitted in COMMAND_ENVELOPE_V1_FIELDS order;
 *   - every nested object emits its keys in lexicographic order;
 *   - arrays keep their order and must be dense;
 *   - numbers must be finite (NaN/Infinity have no JSON representation);
 *   - `payloadHash` and `signature` are NOT part of the signed bytes.
 */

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

/** Fields carried alongside the signed body but never part of what is signed. */
export const COMMAND_ENVELOPE_V1_METADATA_FIELDS = ["payloadHash", "signature"] as const;

/**
 * Every action an agent may execute from a signed envelope. This is the same
 * vocabulary the agent's `allowList` enforces, minus the pre-enrollment
 * inventory collection (which is never a command).
 */
export const COMMAND_ENVELOPE_V1_ACTIONS = [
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
] as const;

export type CommandEnvelopeAction = (typeof COMMAND_ENVELOPE_V1_ACTIONS)[number];

export class CommandEnvelopeError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "CommandEnvelopeError";
    this.code = code;
  }
}

function canonicalNestedValue(value: unknown, path: string, ancestors: Set<object>): string {
  if (value === null) return "null";
  if (typeof value === "string") return JSON.stringify(value);
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new CommandEnvelopeError("COMMAND_ENVELOPE_NUMBER", `${path} must be a finite number`);
    return JSON.stringify(value);
  }
  if (typeof value !== "object") throw new CommandEnvelopeError("COMMAND_ENVELOPE_VALUE", `${path} is not JSON-serializable`);
  if (ancestors.has(value as object)) throw new CommandEnvelopeError("COMMAND_ENVELOPE_CYCLE", `${path} contains a cycle`);
  ancestors.add(value as object);
  try {
    if (Array.isArray(value)) {
      // A sparse array would serialize to `null` in one language and vanish in
      // another, so the canonical form refuses it outright.
      if (Object.keys(value).length !== value.length) throw new CommandEnvelopeError("COMMAND_ENVELOPE_ARRAY", `${path} must be a dense array`);
      return `[${value.map((entry, index) => canonicalNestedValue(entry, `${path}[${index}]`, ancestors)).join(",")}]`;
    }
    const prototype = Object.getPrototypeOf(value);
    if ((prototype !== Object.prototype && prototype !== null) || Object.getOwnPropertySymbols(value as object).length > 0) {
      throw new CommandEnvelopeError("COMMAND_ENVELOPE_OBJECT", `${path} must be a plain JSON object`);
    }
    const object = value as Record<string, unknown>;
    return `{${Object.keys(object).sort().map((key) => `${JSON.stringify(key)}:${canonicalNestedValue(object[key], `${path}.${key}`, ancestors)}`).join(",")}}`;
  } finally {
    ancestors.delete(value as object);
  }
}

/** The exact JSON text the producer signs and the consumer re-derives. */
export function canonicalCommandEnvelopeJson(envelope: Record<string, unknown>): string {
  const source: Record<string, unknown> = {};
  for (const field of COMMAND_ENVELOPE_V1_FIELDS) {
    if (!Object.prototype.hasOwnProperty.call(envelope, field)) {
      throw new CommandEnvelopeError("COMMAND_ENVELOPE_FIELD", `envelope.${field} is required`);
    }
    source[field] = envelope[field];
  }
  const nested: Record<string, string> = {};
  for (const field of COMMAND_ENVELOPE_V1_FIELDS) nested[field] = canonicalNestedValue(source[field], `envelope.${field}`, new Set());
  return `{${COMMAND_ENVELOPE_V1_FIELDS.map((field) => `${JSON.stringify(field)}:${nested[field]}`).join(",")}}`;
}
