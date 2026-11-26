import { describe, expect, it } from "vitest";
import { DEFAULT_EOL_SCOPE, inDefaultEolScope } from "./lifecycle-summary";

describe("Lifecycle page default inventory scope", () => {
  it("includes a host in extended_support", () => {
    // The shipped list was ["eol", "approaching_eol", "eol_grace"], so an
    // Ubuntu 20.04 host 537 days past standard support (extended_support) was
    // filtered out of the default table while the empty state claimed every
    // host was inside its vendor support window.
    expect(inDefaultEolScope("extended_support")).toBe(true);
    expect(DEFAULT_EOL_SCOPE).toContain("extended_support");
  });

  it("includes every end-of-life state and excludes supported/unknown", () => {
    for (const state of ["eol", "approaching_eol", "eol_grace"]) {
      expect(inDefaultEolScope(state), state).toBe(true);
    }
    for (const state of ["supported", "unknown", "", null, undefined, 42]) {
      expect(inDefaultEolScope(state), String(state)).toBe(false);
    }
  });
});
