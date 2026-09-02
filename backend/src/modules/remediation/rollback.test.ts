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
