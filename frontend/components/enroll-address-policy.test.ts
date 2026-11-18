import { describe, it, expect } from "vitest";
import { enrollAddressPolicy, validateCustomOrigin } from "./enroll-wizard";

/**
 * These two helpers ARE the safety decision of the enrollment wizard, and both
 * are pure — so they are testable without a DOM (this suite has none).
 *
 * The rule they encode: a `?serverUrl=` may only be appended when the SERVER
 * said it honours one (`widening`), or when the value is one the server itself
 * offered. Appending one to a pinned deployment makes `install.sh|ps1` download
 * a `400 BOOTSTRAP_ORIGIN_CONFLICT` JSON body and execute it as a script.
 */

const wifi = { url: "http://172.20.10.3:3001", ip: "172.20.10.3", iface: "Wi-Fi" };
const pinned = { url: "http://192.168.1.130:3001", ip: "192.168.1.130", iface: "configured" };

describe("enrollAddressPolicy — when the command may carry ?serverUrl=", () => {
  it("a widening server passes the operator's pick, including an unlisted one", () => {
    const p = enrollAddressPolicy("http://172.20.10.3:3001", [wifi, pinned], true);
    expect(p.bakeParam).toBe(`?serverUrl=${encodeURIComponent("http://172.20.10.3:3001")}`);
    expect(p.pinnedOnly).toBe(false);
  });

  it("a pinned deployment passes nothing for an unlisted origin", () => {
    const p = enrollAddressPolicy("http://10.9.9.9:3001", [pinned], false);
    expect(p.bakeParam).toBe("");
    expect(p.pinnedOnly).toBe(true);
    expect(p.sanctioned).toBe(false);
  });

  it("a pinned deployment still passes its own origin (the sanctioned value)", () => {
    const p = enrollAddressPolicy("http://192.168.1.130:3001", [pinned], false);
    expect(p.bakeParam).toBe(`?serverUrl=${encodeURIComponent("http://192.168.1.130:3001")}`);
    expect(p.sanctioned).toBe(true);
  });

  it("an older backend that does not state `widening` never gets the parameter", () => {
    // The legacy `{urls: string[]}` payload carries NO iface labels. Inferring
    // "widened" from a missing label is what appended a parameter to a pinned
    // deployment, so an unstated answer must be treated as NOT widening.
    const legacyList = [{ url: "http://10.9.9.9:3001", ip: "10.9.9.9", iface: "" }];
    for (const unknown of [undefined, null, "true", 1]) {
      // An UNLISTED origin: nothing sanctions it, and the server did not say it
      // would honour one, so no parameter may be appended.
      const p = enrollAddressPolicy("http://10.9.9.8:3001", legacyList, unknown);
      expect(p.bakeParam, `widening=${String(unknown)} must not bake`).toBe("");
      expect(p.pinnedOnly).toBe(false); // we cannot claim it is pinned either
      // ...but a value the server itself offered is still sanctioned.
      expect(enrollAddressPolicy("http://10.9.9.9:3001", legacyList, unknown).bakeParam).not.toBe("");
    }
  });
});

describe("validateCustomOrigin — what the operator may type", () => {
  it("accepts a bare origin and normalises it", () => {
    expect(validateCustomOrigin("http://192.168.1.20:3001", [pinned], false)).toEqual({ origin: "http://192.168.1.20:3001" });
    expect(validateCustomOrigin("  HTTP://192.168.1.20:3001/  ", [pinned], false)).toEqual({ origin: "http://192.168.1.20:3001" });
  });

  it("refuses a bare host, a non-http scheme, and a path", () => {
    for (const bad of ["192.168.1.20:3001", "ftp://192.168.1.20:3001", "http://192.168.1.20:3001/api/v1", "   "]) {
      const r = validateCustomOrigin(bad, [pinned], false);
      expect("error" in r, `${JSON.stringify(bad)} should be refused`).toBe(true);
    }
  });

  it("refuses an origin the pinned deployment will reject", () => {
    const r = validateCustomOrigin("http://10.9.9.9:3001", [pinned], true);
    expect("error" in r && r.error).toMatch(/pins the server origin/);
    // ...but the pinned origin itself is accepted.
    expect(validateCustomOrigin("http://192.168.1.130:3001", [pinned], true)).toEqual({ origin: "http://192.168.1.130:3001" });
  });

  it("refuses a hostname a shell would act on", () => {
    // `new URL` accepts these; the origin is then pasted raw into a
    // PowerShell `-Command "iwr -Uri <origin>/..."` and a single-quoted literal.
    // Measured: `$(calc)` and `'` both survive the URL parser.
    for (const bad of [
      "http://a$(calc):3001",
      "http://a'b:3001",
      "http://a`id`:3001",
      "http://a%24b:3001",        // decodes to a literal `$`
      "http://a b:3001",
    ]) {
      const r = validateCustomOrigin(bad, [pinned], false);
      expect("error" in r, `${bad} should be refused`).toBe(true);
    }
  });

  it("accepts the hostnames a server can actually have", () => {
    // Positive control for the charset rule: it must not refuse real input.
    expect(validateCustomOrigin("http://[::1]:3001", [pinned], false)).toEqual({ origin: "http://[::1]:3001" });
    expect(validateCustomOrigin("http://vmr.corp.local:3001", [pinned], false)).toEqual({ origin: "http://vmr.corp.local:3001" });
    expect(validateCustomOrigin("https://vmr.example.com", [pinned], false)).toEqual({ origin: "https://vmr.example.com" });
    expect(validateCustomOrigin("http://192.168.1.20:3001", [pinned], false)).toEqual({ origin: "http://192.168.1.20:3001" });
  });

  it("refuses an address too long to be a server URL", () => {
    const r = validateCustomOrigin(`http://${"a".repeat(2100)}.local:3001`, [pinned], false);
    expect("error" in r && r.error).toMatch(/too long/);
  });
});
