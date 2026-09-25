/**
 * I1 regression, signing side: the number the server SIGNS must be the number
 * the agent RE-DERIVES.
 *
 * TypeScript is the signer (JSON.stringify) and Go is the verifier
 * (canonicalNumber in agent/supervisor/command_envelope.go). Every
 * operator-supplied number in `params` is a chance for the two renderings to
 * disagree, and a disagreement is a command the agent can never execute - a
 * permanent silent per-command denial of service.
 *
 * The EXPECTED column is V8's own output (String(x) / JSON.stringify(x)),
 * captured before the Go side was fixed. It is deliberately not this
 * implementation's output: a test that asserts the implementation agrees with
 * itself proves nothing.
 *
 * The table is deliberately the SAME vector the Go table pins
 * (agent/supervisor/command_envelope_number_test.go), so a change on one side
 * that is not made on the other fails here or there.
 */
import { describe, expect, it } from "vitest";
import { signCommandEnvelope, canonicalEnvelopeText, CommandEnvelopeError } from "./command-envelope.js";
import { verifyCommandEnvelope } from "./command-envelope.js";
import { serverPublicKeyB64, __setCommandKeyForTests, __clearTrustMaterialForTests } from "./pki.js";

// A real matching Ed25519 pair. Tests only - never trust material.
const TEST_PUBLIC_KEY = "FIrj6K8kYE_GRsZYe-WeDJVOCe2uOUVwz4sQdyFZB0M";
const TEST_PRIVATE_KEY = "auxpTW1kpnWTDgBAw0HWjMj3vxef8iHuWmjfrlB4RUY";

type Vector = { name: string; in: number; want: string };

/** want is V8's String(x), i.e. JSON.stringify(x) for a finite number. */
const VECTORS: Vector[] = [
  // The measured cross-language divergences.
  { name: "1e20", in: 1e20, want: "100000000000000000000" },
  { name: "1234567890123456789", in: 1234567890123456789, want: "1234567890123456800" },
  { name: "1e-6", in: 1e-6, want: "0.000001" },
  { name: "1e-7", in: 1e-7, want: "1e-7" },
  { name: "1.5e-7", in: 1.5e-7, want: "1.5e-7" },
  { name: "0.1 + 0.2", in: 0.1 + 0.2, want: "0.30000000000000004" },

  // Values that already agreed, pinned so a rewrite cannot break them.
  { name: "zero", in: 0, want: "0" },
  { name: "negative zero", in: -0, want: "0" },
  { name: "one", in: 1, want: "1" },
  { name: "negative one", in: -1, want: "-1" },
  { name: "42", in: 42, want: "42" },
  { name: "0.1", in: 0.1, want: "0.1" },
  { name: "-0.1", in: -0.1, want: "-0.1" },
  { name: "0.5", in: 0.5, want: "0.5" },
  { name: "one third", in: 1 / 3, want: "0.3333333333333333" },
  { name: "2.5", in: 2.5, want: "2.5" },
  { name: "1000000", in: 1000000, want: "1000000" },
  { name: "300000", in: 300000, want: "300000" },

  // The decimal/exponent switch-over at 1e-6, decimal on the inclusive side.
  { name: "1e-5", in: 1e-5, want: "0.00001" },
  { name: "1e-8", in: 1e-8, want: "1e-8" },
  { name: "1.5e-8", in: 1.5e-8, want: "1.5e-8" },
  { name: "1.234e-6", in: 1.234e-6, want: "0.000001234" },
  { name: "1.234e-7", in: 1.234e-7, want: "1.234e-7" },
  { name: "1.0000001e-6", in: 1.0000001e-6, want: "0.0000010000001" },
  { name: "9.999999e-7", in: 9.999999e-7, want: "9.999999e-7" },

  // The plain-decimal range ends at 1e21, exclusive.
  { name: "1e21", in: 1e21, want: "1e+21" },
  { name: "1.5e21", in: 1.5e21, want: "1.5e+21" },
  { name: "123456789012345678901", in: 123456789012345678901, want: "123456789012345680000" },
  { name: "-1e21", in: -1e21, want: "-1e+21" },
  { name: "-1e20", in: -1e20, want: "-100000000000000000000" },
  { name: "-1e-7", in: -1e-7, want: "-1e-7" },
  { name: "-1e-6", in: -1e-6, want: "-0.000001" },

  // Representable extremes.
  { name: "smallest subnormal", in: 5e-324, want: "5e-324" },
  { name: "smallest normal", in: 2.2250738585072014e-308, want: "2.2250738585072014e-308" },
  { name: "largest float64", in: Number.MAX_VALUE, want: "1.7976931348623157e+308" },
  { name: "2^53", in: 2 ** 53, want: "9007199254740992" },
  { name: "2^53 plus one", in: 2 ** 53 + 1, want: "9007199254740992" },
  { name: "math.PI", in: Math.PI, want: "3.141592653589793" },

  // Operator-plausible values that must never be corrupted.
  { name: "port 443", in: 443, want: "443" },
  { name: "percent 87.5", in: 87.5, want: "87.5" },
  { name: "cvss 9.8", in: 9.8, want: "9.8" },
  { name: "epss 0.00042", in: 0.00042, want: "0.00042" },
  { name: "epss tiny 0.0000042", in: 0.0000042, want: "0.0000042" },
  { name: "epss sub-boundary 4.2e-7", in: 4.2e-7, want: "4.2e-7" },
];

function baseEnvelope(params: Record<string, unknown>) {
  const now = Date.now();
  return {
    version: 1 as const,
    taskId: "task-number-1",
    deviceId: "device-number-1",
    tenantId: "t_default",
    action: "pkg_update",
    params,
    dryRun: false,
    nonce: "nonce-number-1",
    issuedAt: new Date(now).toISOString(),
    expiresAt: new Date(now + 300_000).toISOString(),
    artifacts: [],
  };
}

/** A float64 that provably differs from `value`. */
function nudgedNeighbour(value: number): number {
  for (const candidate of [
    value * (1 + Number.EPSILON),
    value * (1 - Number.EPSILON),
    value + 1,
    value - 1,
    -value,
    Number.MAX_VALUE,
    Number.MIN_VALUE,
    1e-7,
  ]) {
    if (Number.isFinite(candidate) && candidate !== value) return candidate;
  }
  throw new Error(`no distinct neighbour for ${value}`);
}

describe("I1: signed params numbers render exactly as ECMAScript does", () => {
  it.each(VECTORS)("renders $name as $want inside the signed params", ({ in: value, want }) => {
    const text = canonicalEnvelopeText(baseEnvelope({ threshold: value }));
    expect(text).toContain(`"threshold":${want}`);
    // And that is byte-identical to what the engine itself would emit, so the
    // signer and the engine cannot drift apart either.
    expect(JSON.stringify(value)).toBe(want);
  });

  it.each(VECTORS)("signs and verifies $name over the canonical bytes", ({ in: value }) => {
    __setCommandKeyForTests(TEST_PUBLIC_KEY, TEST_PRIVATE_KEY, "number-test-key");
    try {
      const signed = signCommandEnvelope(baseEnvelope({ threshold: value }), TEST_PRIVATE_KEY);
      expect(String(signed.payloadHash)).toMatch(/^[0-9a-f]{64}$/);
      expect(verifyCommandEnvelope(signed, TEST_PUBLIC_KEY)).toBe(true);
      // A changed number must break the signature: it is inside the signed
      // body, not metadata. The perturbation has to be a value that actually
      // differs, because the extremes of the range have no representable
      // neighbour in one direction and 0 has none at all in either.
      const nudged = nudgedNeighbour(value);
      expect(nudged).not.toBe(value);
      expect(verifyCommandEnvelope({ ...signed, params: { threshold: nudged } }, TEST_PUBLIC_KEY)).toBe(false);
      // A swap for a plain, obviously different number must also break it.
      const replaced = value === 42 ? 43 : 42;
      expect(verifyCommandEnvelope({ ...signed, params: { threshold: replaced } }, TEST_PUBLIC_KEY)).toBe(false);
    } finally {
      __clearTrustMaterialForTests();
    }
  });

  it("refuses a number it cannot render as a finite JSON number", () => {
    for (const bad of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
      expect(() => canonicalEnvelopeText(baseEnvelope({ threshold: bad }))).toThrow(CommandEnvelopeError);
    }
  });

  it("keeps a large-integral threshold byte-identical to the Go verifier's expectation", () => {
    // This is the exact rendering agent/supervisor/command_envelope.go now
    // produces. If either side changes, one of the two suites fails - which is
    // the point: a divergence is a command the agent silently refuses.
    const text = canonicalEnvelopeText(baseEnvelope({ threshold: 1e20 }));
    expect(text).toContain('"params":{"threshold":100000000000000000000}');
  });
});

describe("I1: the shared contract states the rule", () => {
  it("documents the ECMAScript Number::toString requirement and the refusal rule", async () => {
    const { readFileSync } = await import("node:fs");
    const { fileURLToPath } = await import("node:url");
    const path = await import("node:path");
    const shared = readFileSync(
      path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "shared", "command-envelope.ts"),
      "utf8",
    );
    // The contract is what the next implementer reads. It has to say which
    // algorithm is mandatory, not just "numbers must be finite".
    expect(shared).toContain("Number::toString");
    expect(shared).toMatch(/1e-6/);
    expect(shared).toMatch(/1e21/);
    expect(shared).toMatch(/int64/);
  });
});
