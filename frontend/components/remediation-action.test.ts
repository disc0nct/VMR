import { describe, it, expect } from "vitest";
import { pickRemediationAction, isKernelPinnedName } from "./format";

// Round-6: version-named kernel packages (linux-headers-5.15.0-46-generic)
// cannot be apt-upgraded - the only honest remediation is REMOVING the
// superseded package (purge). pickRemediationAction must route them there so
// the UI's Remediate button creates the right action instead of a doomed
// pkg_update.

describe("isKernelPinnedName", () => {
  it("matches version-named kernel families only", () => {
    expect(isKernelPinnedName("linux-headers-5.15.0-46-generic")).toBe(true);
    expect(isKernelPinnedName("linux-image-6.2.0-39-generic")).toBe(true);
    expect(isKernelPinnedName("linux-modules-extra-5.15.0-46-generic")).toBe(true);
    expect(isKernelPinnedName("linux-hwe-5.15-headers-5.15.0-46")).toBe(true); // QA F7.2 split shape
    expect(isKernelPinnedName("linux-headers-5.15.0-46-generic-hwe-20.04")).toBe(true);
    expect(isKernelPinnedName("linux-hwe-tools-5.15")).toBe(false);
    expect(isKernelPinnedName("linux-headers-generic")).toBe(false);
    expect(isKernelPinnedName("linux-lts-xenial-headers-generic")).toBe(false);
    expect(isKernelPinnedName("openssl")).toBe(false);
  });
});

describe("pickRemediationAction kernel purge routing", () => {
  it("routes pinned kernel packages to software_remove with purge", () => {
    const f = {
      evidenceJson: { software: { name: "linux-headers-5.15.0-46-generic", version: "5.15.0-46.49", vendor: "debian" } },
      vulnerability: { fixedVersion: "5.15.0-138.148~20.04.1" },
    };
    const r = pickRemediationAction(f);
    expect(r?.action).toBe("software_remove");
    expect(r?.pkg).toBe("linux-headers-5.15.0-46-generic");
    expect((r as any)?.purge).toBe(true);
  });
  it("non-kernel debian packages still pkg_update", () => {
    const f = { evidenceJson: { software: { name: "libssl1.1", version: "1.1.1f", vendor: "debian" } }, vulnerability: { fixedVersion: "1.1.1f-1ubuntu2.8" } };
    expect(pickRemediationAction(f)?.action).toBe("pkg_update");
  });
  it("refuses (null) when no real package exists: OS labels and lockfile targets never become action pkgs", () => {
    const osLabel = { evidenceJson: { os: { product: "windows", release: "7" }, pkg: "Windows 7 (7601)", target: "/" }, vulnerability: { fixedVersion: "none" } };
    expect(pickRemediationAction(osLabel)).toBeNull();
    const lock = { evidenceJson: { scanner: "trivy", pkg: "poetry.lock", target: "poetry.lock" }, vulnerability: {} };
    expect(pickRemediationAction(lock)).toBeNull();
  });
  it("pins the FIRST fixed version for every action (multi-fix lists are not installable)", () => {
    const f = { evidenceJson: { software: { name: "openssl", version: "1.0" } }, vulnerability: { fixedVersion: "2.0.6, 1.26.17" } };
    expect(pickRemediationAction(f)?.targetVersion).toBe("2.0.6");
    const none = { evidenceJson: { software: { name: "openssl", version: "1.0" } }, vulnerability: { fixedVersion: "None" } };
    expect(pickRemediationAction(none)?.targetVersion).toBe("latest");
  });
});
