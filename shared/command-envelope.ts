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
 *
 * NUMBERS ARE A CROSS-LANGUAGE CONTRACT, NOT A DETAIL.
 *
 * TypeScript is the SIGNER and Go is the VERIFIER, so a number that renders
 * differently in the two languages produces a command the agent can NEVER
 * execute. The failure is silent and per-command: the agent reports "payloadHash
 * does not match the canonical bytes" and the operator is never told why.
 *
 * The one legal rendering is ECMAScript Number::toString, i.e. exactly what
 * JSON.stringify emits. All three implementations must produce it byte for
 * byte. The rules a hand-rolled formatter gets wrong:
 *
 *   - PLAIN DECIMAL, NOT AN EXPONENT, down to 1e-6: 1e-6 renders "0.000001",
 *     never "1e-06". Below 1e-6 the exponent form takes over: 1e-7 -> "1e-7".
 *   - Plain decimal also extends UP to 1e21: 1e20 -> "100000000000000000000",
 *     and only 1e21 itself -> "1e+21".
 *   - The exponent is never zero-padded: "1e-7", not Go's "1e-07". A positive
 *     exponent always carries a '+': "1e+21".
 *   - -0 renders "0", not "-0".
 *   - Digits are the SHORTEST string that round-trips to the same float64
 *     (1e20 renders 100000000000000000000, not 100000000000000000001).
 *
 * The Go side (agent/supervisor/command_envelope.go, canonicalNumber)
 * implements ECMA-262 Number::toString directly, taking the shortest digits and
 * exponent from strconv's round-trip 'e' format. It must NOT use
 * strconv.FormatInt(int64(f), 10) for integral values: that OVERFLOWS int64
 * above ~9.2e18 and rendered 1e20 as -9223372036854775808. It must not use
 * FormatFloat(f, 'g', -1, 64) either: Go's 'g' exponent form disagrees with
 * ECMAScript's switch-over points and zero-pads the exponent.
 *
 * REFUSAL RULE. A number whose canonical text does not round-trip identically in
 * BOTH languages must never be signed, because the server would then be signing
 * a command the agent must reject. Producers therefore refuse every number they
 * cannot render as a finite JSON number (NaN, +/-Infinity) and, in the absence
 * of a live Go process, rely on the agreed vector below being pinned by BOTH
 * suites: backend/src/lib/command-envelope-number.test.ts and
 * agent/supervisor/command_envelope_number_test.go. A rendering change on one
 * side that is not made on the other fails one of those two suites.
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
