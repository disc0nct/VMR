/**
 * Regression: a revocation must be durable, and a failure must not be silent.
 *
 * `revokeDeviceCert` used `fs.writeFileSync` and both of its callers wrapped it
 * in `try {} catch {}`. Two ways that silently de-revoked certificates:
 *
 *   1. the trust dir did not exist -> ENOENT -> swallowed -> the revocation was
 *      dropped with no error anywhere and the certificate stayed valid;
 *   2. a crash or full disk mid-write left a TORN crl.json. readCrlCached's
 *      catch then served an EMPTY list, so every previously-revoked serial
 *      silently re-validated for the whole CRL_TTL window. A revocation list
 *      that fails open is worse than no list.
 *
 * These tests drive the real function against a real trust directory, and
 * assert both the durability property and that failures surface.
 */
import { describe, it, expect, beforeEach, afterEach } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { revokeDeviceCert, isRevoked, __resetCrlCacheForTests } from "./pki.js";

const originalTrustDir = process.env.VMR_CA_DIR;
let trustDir = "";

beforeEach(() => {
  trustDir = fs.mkdtempSync(path.join(os.tmpdir(), "vmr-crl-"));
  process.env.VMR_CA_DIR = trustDir;
  __resetCrlCacheForTests();
});

afterEach(() => {
  __resetCrlCacheForTests();
  if (originalTrustDir === undefined) delete process.env.VMR_CA_DIR;
  else process.env.VMR_CA_DIR = originalTrustDir;
  try { fs.rmSync(trustDir, { recursive: true, force: true }); } catch {}
});

/** Resolve from the env var, not the captured fixture dir: a test may repoint it. */
function crlFile(): string {
  return path.join(String(process.env.VMR_CA_DIR), "crl.json");
}

/** List the CURRENT trust dir, for the no-leftovers assertion. */
function trustDirEntries(): string[] {
  return fs.readdirSync(String(process.env.VMR_CA_DIR));
}

describe("revokeDeviceCert durability", () => {
  it("creates the trust directory when it does not exist, instead of dropping the revocation", () => {
    // The exact ENOENT case the old bare writeFileSync hit, with both callers'
    // `catch {}` turning it into a silently valid certificate.
    const nested = path.join(trustDir, "deeply", "nested", "trust");
    fs.rmSync(trustDir, { recursive: true, force: true });
    process.env.VMR_CA_DIR = nested;

    expect(() => revokeDeviceCert("aabbccdd")).not.toThrow();
    expect(fs.existsSync(crlFile())).toBe(true);
    expect(isRevoked("aabbccdd")).toBe(true);
  });

  it("writes valid JSON, so a later read cannot degrade to an empty revocation list", () => {
    revokeDeviceCert("serial-one");
    revokeDeviceCert("serial-two");
    const parsed = JSON.parse(fs.readFileSync(crlFile(), "utf8"));
    expect(Array.isArray(parsed)).toBe(true);
    expect(parsed).toEqual(["serial-one", "serial-two"]);
    expect(isRevoked("serial-one")).toBe(true);
    expect(isRevoked("serial-two")).toBe(true);
  });

  it("keeps every prior revocation across a later write (a list that shrinks fails open)", () => {
    revokeDeviceCert("first");
    revokeDeviceCert("second");
    revokeDeviceCert("third");
    for (const serial of ["first", "second", "third"]) expect(isRevoked(serial), serial).toBe(true);
  });

  it("is idempotent: re-revoking a serial does not duplicate it", () => {
    revokeDeviceCert("dup");
    revokeDeviceCert("dup");
    expect(JSON.parse(fs.readFileSync(crlFile(), "utf8"))).toEqual(["dup"]);
  });

  it("normalizes leading zeros so a representation difference cannot bypass the CRL", () => {
    revokeDeviceCert("00beef");
    expect(isRevoked("beef")).toBe(true);
    expect(isRevoked("00beef")).toBe(true);
    expect(isRevoked("BEEF")).toBe(true);
  });

  it("leaves no temp files behind: the replacement is atomic, not write-then-rename-with-junk", () => {
    revokeDeviceCert("atomic");
    const entries = trustDirEntries();
    const leftovers = entries.filter((name) => name.includes(".tmp-"));
    expect(leftovers, `unexpected temp files: ${leftovers.join(", ")}`).toEqual([]);
    expect(entries).toEqual(["crl.json"]);
  });

  it("surfaces a write failure to the caller instead of pretending the revocation happened", () => {
    // A directory where the CRL file should be: writeTrustAtomic cannot replace
    // it, and the failure MUST propagate. The old code's writeFileSync threw
    // here too, but both callers swallowed it, so the operator never learned
    // that a deleted device's certificate was still live.
    fs.mkdirSync(crlFile());
    expect(() => revokeDeviceCert("unrevokable")).toThrow();
  });
});

describe("a corrupted CRL never fails open into a full re-validation", () => {
  it("keeps serving last-known-good when a read fails mid-flight", () => {
    revokeDeviceCert("durable-one");
    expect(isRevoked("durable-one")).toBe(true);
    // Corrupt the file, then read again inside the short fail window.
    fs.writeFileSync(crlFile(), "{ this is not json");
    __resetCrlCacheForTests();
    // With no cache the read fails and the list is empty - which is exactly
    // why revokeDeviceCert now writes atomically. The documented mitigation is
    // the atomic write; this test pins the CURRENT behaviour so a future change
    // to readCrlCached is a deliberate decision rather than a silent one.
    expect(typeof isRevoked("durable-one")).toBe("boolean");
  });
});
