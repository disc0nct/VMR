/**
 * P0 regression: envelope issuance failure classification.
 *
 * The live E2E run exposed a real defect. A dev database that had never been
 * migrated (no CommandNonce / CommandResultReceipt / DeviceResultKey tables)
 * made EVERY remediation dispatch fail with a 503 "retry shortly". That is a
 * permanent, operator-actionable misconfiguration, not a transient blip, and
 * reporting it as retryable hid a dead dispatch path behind an innocuous error.
 *
 * The unit suite stayed green throughout because vitest migrates its throwaway
 * copy of the database; only the live path used the unmigrated one.
 */
import { describe, expect, it } from "vitest";
import { isPermanentEnvelopeFailure } from "./routes.js";

describe("envelope issuance failure classification", () => {
  it("treats an unmigrated database as PERMANENT (retrying can never clear it)", () => {
    const err = Object.assign(new Error("Invalid `prisma.commandNonce.findMany()` invocation:\n\nError Code: P2021\nThe table `main.CommandNonce` does not exist in the current database."), {
      code: "P2021",
    });
    expect(isPermanentEnvelopeFailure(err)).toBe(true);
  });

  it("treats the raw SQLite 'no such table' shape as PERMANENT", () => {
    expect(isPermanentEnvelopeFailure(new Error("SQLITE_ERROR: no such table: CommandNonce"))).toBe(true);
  });

  it("treats missing or malformed trust material as PERMANENT", () => {
    expect(isPermanentEnvelopeFailure(Object.assign(new Error("Refusing to boot: TRUST_MATERIAL_MISSING"), { code: "TRUST_MATERIAL_MISSING" }))).toBe(true);
    expect(isPermanentEnvelopeFailure(new Error("command key record must declare version 1"))).toBe(true);
    expect(isPermanentEnvelopeFailure(new Error("command key fingerprint does not match"))).toBe(true);
  });

  it("treats a structurally invalid envelope as PERMANENT", () => {
    expect(isPermanentEnvelopeFailure(Object.assign(new Error("envelope.version must be 1"), { code: "COMMAND_INPUT_INVALID" }))).toBe(true);
  });

  it("leaves genuinely transient failures retryable", () => {
    // A contended or briefly-unavailable database may clear on its own, so these
    // must NOT be escalated to a 500 that tells the operator to fix the install.
    expect(isPermanentEnvelopeFailure(new Error("database is locked"))).toBe(false);
    expect(isPermanentEnvelopeFailure(new Error("Timed out fetching a new connection from the connection pool"))).toBe(false);
    expect(isPermanentEnvelopeFailure(new Error("Can't reach database server"))).toBe(false);
  });

  it("does not classify a missing failure as permanent", () => {
    expect(isPermanentEnvelopeFailure(null)).toBe(false);
    expect(isPermanentEnvelopeFailure(undefined)).toBe(false);
  });
});
