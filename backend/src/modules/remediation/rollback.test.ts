import { describe, it, expect } from "vitest";
import { buildRollbackParams } from "./validation.js";

describe("rollback", () => {
  it("windows patch rollback uses wusa uninstall", () => {
    const r = buildRollbackParams({ action: "patch_install", paramsJson: { kb: "KB5034441" }, rollbackJson: { preState: { kb: "KB5034441" } } });
    expect(r.command).toMatch(/wusa \/uninstall \/kb:5034441/i);
    expect(r.params.rollback).toBe(true);
  });
  it("linux pkg rollback downgrades to oldVersion", () => {
    const r = buildRollbackParams({ action: "pkg_update", paramsJson: { pkg: "openssl", targetVersion: "3.0.14" }, rollbackJson: { preState: { pkg: "openssl", version: "3.0.2" } } });
    expect(r.params.targetVersion).toBe("3.0.2");
    expect(r.command).toMatch(/apt install openssl=3\.0\.2|yum history undo/);
  });
  it("snap revert for app", () => {
    const r = buildRollbackParams({ action: "pkg_update", paramsJson: { pkg: "chromium", targetVersion: "120.0" }, rollbackJson: { preState: { pkg: "chromium", version: "119.0", snap: true } } });
    // either downgrade or snap revert should be present
    expect(r.command).toMatch(/snap revert|apt install/);
    expect(r.params.rollback).toBe(true);
  });
  it("snap revert generic", () => {
    const r = buildRollbackParams({ action: "software_remove", paramsJson: { pkg: "myapp" }, rollbackJson: { preState: { pkg: "myapp" } } });
    expect(r.command).toMatch(/snap revert/);
  });
});

describe("rollback inverses for language package managers", () => {
  it("pip_update rollback pins the pre-remediation version", () => {
    const r = buildRollbackParams({ action: "pip_update", paramsJson: { pkg: "requests", targetVersion: "2.31.0" }, rollbackJson: { preState: { pkg: "requests", version: "2.28.0" } } });
    expect(r.action).toBe("pip_update");
    expect(r.params.targetVersion).toBe("2.28.0");
    expect(r.command).toMatch(/pip install requests==2\.28\.0/);
  });
  it("npm_update rollback pins the pre-remediation version", () => {
    const r = buildRollbackParams({ action: "npm_update", paramsJson: { pkg: "lodash", targetVersion: "4.17.21" }, rollbackJson: { preState: { pkg: "lodash", version: "4.17.20" } } });
    expect(r.action).toBe("npm_update");
    expect(r.params.targetVersion).toBe("4.17.20");
    expect(r.command).toMatch(/npm install -g lodash@4\.17\.20/);
  });
});

describe("rollback for offline_pkg_install (S4: never re-install)", () => {
  it("maps to software_remove {pkg}, not a bundle re-install", () => {
    const r = buildRollbackParams({
      action: "offline_pkg_install",
      paramsJson: { pkg: "openssl", kind: "deb", sha256: "a".repeat(64), url: "http://x/api/v1/agent/offline-pkg/" + "a".repeat(64), targetVersion: "3.0.14" },
      rollbackJson: { preState: { pkg: "openssl", version: "3.0.2" } },
    });
    expect(r.action).toBe("software_remove");
    expect(r.params.pkg).toBe("openssl");
    expect(r.params.rollback).toBe(true);
    expect(r.command).toMatch(/dpkg --remove openssl/);
    // The inverse must not carry bundle bytes references.
    expect(JSON.stringify(r.params)).not.toMatch(/offline-pkg|sha256|targetVersion/);
  });
  it("falls back to preState/name when params lack pkg", () => {
    const r = buildRollbackParams({
      action: "offline_pkg_install",
      paramsJson: { name: "libssl3" },
      rollbackJson: { preState: {} },
    });
    expect(r.action).toBe("software_remove");
    expect(r.params.pkg).toBe("libssl3");
  });
});
