import { describe, it, expect } from "vitest";
import { managerGateVerdict, checkPkgManagerCapable } from "./routes.js";
import { prisma, isDbAvailable } from "../../lib/prisma.js";
import { requireDb } from '../../../tests/require-db.js';

/**
 * Pre-dispatch package-manager capability gate (the pkg_update mirror of the
 * KB gate): a pkg_update that needs winget/choco/dism on a host that reported
 * none of them is refused 409 MANAGER_MISSING instead of dispatching into a
 * CommandNotFound false-"success" (live E2E: Win10 1507 has no winget).
 * Unknown (host never reported) stays deployable.
 */
describe("managerGateVerdict (pure)", () => {
  it("unknown (never reported) is deployable", () => {
    expect(managerGateVerdict("Windows", "pkg_update", null, false).ok).toBe(true);
    expect(managerGateVerdict("Linux", "pkg_update", undefined, false).ok).toBe(true);
  });
  it("windows passes when any one manager is present", () => {
    expect(managerGateVerdict("Windows", "pkg_update", { winget: false, choco: true }, true).ok).toBe(true);
    expect(managerGateVerdict("Windows", "pkg_update", { winget: true }, true).ok).toBe(true);
  });
  it("windows dism-alone does NOT satisfy pkg_update (agent drives winget only)", () => {
    // Live E2E: Win10 1507 reports dism:true (inbox servicing) with no
    // winget/choco — counting dism re-admitted the false-success class.
    const r = managerGateVerdict("Windows", "pkg_update", { winget: false, choco: false, dism: true }, true);
    expect(r.ok).toBe(false);
  });
  it("windows blocks when none are present, with actionable guidance", () => {
    const r = managerGateVerdict("Windows", "pkg_update", { winget: false, choco: false, dism: false }, true);
    expect(r.ok).toBe(false);
    expect(r.message).toContain("winget");
    expect(r.fixPath).toContain("Chocolatey");
  });
  it("linux needs any one of the system managers", () => {
    expect(managerGateVerdict("Linux", "pkg_update", { apt: true }, true).ok).toBe(true);
    expect(managerGateVerdict("Linux", "pkg_update", { pacman: true }, true).ok).toBe(true);
    const r = managerGateVerdict("Linux", "pkg_update", { apt: false, dpkg: false }, true);
    expect(r.ok).toBe(false);
    expect(r.fixPath).toContain("apt");
  });
  it("pip_update needs pip, npm_update needs npm", () => {
    expect(managerGateVerdict("Linux", "pip_update", { pip: true, apt: false }, true).ok).toBe(true);
    expect(managerGateVerdict("Linux", "pip_update", { apt: true }, true).ok).toBe(false);
    expect(managerGateVerdict("Linux", "npm_update", { npm: true }, true).ok).toBe(true);
    expect(managerGateVerdict("Linux", "npm_update", { node: true }, true).ok).toBe(false);
  });
});

describe("checkPkgManagerCapable (DB-backed)", () => {
  it("allows dispatch for hosts that never reported managers", async () => {
        await requireDb('manager-gate');
    const r = await checkPkgManagerCapable({ id: "nope", action: "pkg_update", deviceId: "dev_does_not_exist_xyz", paramsJson: "{}" });
    expect(r.ok).toBe(true);
  });
});
