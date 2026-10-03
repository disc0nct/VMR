import { describe, expect, it } from "vitest";
import { compareVersions, type VersionDialect } from "./version.js";
import { RPM_DIALECT_CASES } from "./version-dialect-cases.js";

/**
 * The SERVER half of the cross-language version contract.
 *
 * `RPM_DIALECT_CASES` exists so the Go agent and this server can be compared at
 * all: a vitest process cannot execute Go, so this file cannot check the agent,
 * and the Go half of the contract lives in
 * `agent/supervisor/rpm_dialect_contract_test.go`. This file is what keeps the
 * table honest on THIS side. Without it the table would be a set of pairs with
 * no server-side assertion, a later edit to `cmpRpm` would move the server's
 * answers, and the Go contract test would still be green against a table
 * nobody had checked - the exact "a test that cannot fail" shape this repository
 * keeps paying for.
 *
 * Each row is asserted here AND by the Go contract test, independently, against
 * the same externally-specified `want`. Break either implementation and one side
 * goes red; break the table and both go red.
 */
describe("rpm dialect: the shared cross-language case table (server half)", () => {
  it("pins compareVersions to every row of the shared table", () => {
    expect(RPM_DIALECT_CASES.length).toBeGreaterThan(0);
    for (const [dialect, a, b, want, why] of RPM_DIALECT_CASES) {
      expect(
        compareVersions(a, b, dialect as VersionDialect),
        `${dialect} compare(${a}, ${b}) - ${why}`,
      ).toBe(want);
    }
  });

  it("the table is antisymmetric, so a one-sided comparator cannot satisfy it", () => {
    for (const [dialect, a, b, want, why] of RPM_DIALECT_CASES) {
      // Normalise -0 to 0: a self-equal row has want 0, and Object.is(0, -0) is
      // false in vitest, so a bare -want would fail for a correct comparator.
      const mirrored = want === 0 ? 0 : -want;
      expect(
        compareVersions(b, a, dialect as VersionDialect),
        `${dialect} compare(${b}, ${a}) - ${why}`,
      ).toBe(mirrored);
    }
  });

  it("carries the rows that make the ROUTING load-bearing", () => {
    // These three exist because dpkg and rpm give different answers for them.
    // If the table stops containing them, the cross-language contract can no
    // longer detect a router that compares rpm strings with dpkg rules - which
    // is precisely the AG-019 defect. Guarding the guard.
    const routingSensitive: [string, string][] = [
      ["1.0-1.0", "1.0-1_0"],
      ["1:1.0-1^20240101", "1:1.0-1.0"],
      ["4.17.4-1.1.el9", "4.17.4-1.el9"],
    ];
    for (const [a, b] of routingSensitive) {
      const present = RPM_DIALECT_CASES.some(
        (row) => (row[1] === a && row[2] === b) || (row[1] === b && row[2] === a),
      );
      expect(present, `shared table lost its routing-sensitive pair ${a} vs ${b}`).toBe(true);
    }
  });

  it("every row explains itself", () => {
    for (const [dialect, a, b, want, why] of RPM_DIALECT_CASES) {
      expect(why.length, `row ${dialect} ${a} ${b} ${want} has no justification`).toBeGreaterThan(20);
      expect([dialect, a, b].every((s) => typeof s === "string" && s.length > 0)).toBe(true);
      expect([1, 0, -1]).toContain(want);
    }
  });
});
