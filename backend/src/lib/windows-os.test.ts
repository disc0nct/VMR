import { describe, expect, it } from "vitest";
import { matchesWindowsPatch, windowsCpe, windowsFullBuild, windowsIdentity, windowsReleaseFromBuild } from "./windows-os.js";

describe("windowsReleaseFromBuild", () => {
  it("maps consumer builds to releases", () => {
    expect(windowsReleaseFromBuild("windows", "10240")).toBe("1507");
    expect(windowsReleaseFromBuild("windows", "19045")).toBe("22H2");
    expect(windowsReleaseFromBuild("windows", "26100")).toBe("24H2");
    expect(windowsReleaseFromBuild("windows", "7")).toBe("7");
  });
  it("maps server builds to server releases", () => {
    expect(windowsReleaseFromBuild("windows-server", "14393")).toBe("2016");
    expect(windowsReleaseFromBuild("windows-server", "20348")).toBe("2022");
    expect(windowsReleaseFromBuild("windows", "99999")).toBeNull();
  });
  it("maps Win11 23H2 build to 23H2 (not 22H2)", () => {
    expect(windowsReleaseFromBuild("windows", "22631")).toBe("23H2");
    expect(windowsIdentity("Windows", "Microsoft Windows [Version 10.0.22631]", "22631")).toEqual({
      product: "windows", release: "23H2", fullBuild: "10.0.22631.0", revisionKnown: false,
    });
  });
});

describe("windowsIdentity", () => {
  it("builds the real Win10 1507 agent shape", () => {
    expect(windowsIdentity("Windows", "Microsoft Windows [Version 10.0.10240]", "10240")).toEqual({
      product: "windows", release: "1507", fullBuild: "10.0.10240.0", revisionKnown: false,
    });
  });
  it("returns null for Linux", () => {
    expect(windowsIdentity("Linux", "Ubuntu 22.04.5 LTS (Jammy Jellyfish)", "22.04 kernel 5.15.0-91-generic")).toBeNull();
  });
});

describe("matchesWindowsPatch", () => {
  const id = { product: "windows", release: "1507", fullBuild: "10.0.10240.0" };
  it("matches an older build against a fixed build", () => {
    expect(matchesWindowsPatch(id, { pkg: "windows_10_1507", fixedVersion: "10.0.10240.19829" })).toBe(true);
  });
  it("rejects other releases and patched builds", () => {
    expect(matchesWindowsPatch(id, { pkg: "windows_10_22h2", fixedVersion: "10.0.19045.9999" })).toBe(false);
    expect(matchesWindowsPatch({ ...id, fullBuild: "10.0.10240.19829" }, { pkg: "windows_10_1507", fixedVersion: "10.0.10240.19829" })).toBe(false);
  });
  it("disambiguates Win10 vs Win11 22H2 by build, both directions", () => {
    const win10 = { product: "windows", release: "22H2", fullBuild: "10.0.19045.0" };
    const win11 = { product: "windows", release: "22H2", fullBuild: "10.0.22621.0" };
    expect(matchesWindowsPatch(win10, { pkg: "windows_10_22h2", fixedVersion: "10.0.19045.9999" })).toBe(true);
    expect(matchesWindowsPatch(win11, { pkg: "windows_11_22h2", fixedVersion: "10.0.22631.9999" })).toBe(true);
    expect(matchesWindowsPatch(win11, { pkg: "windows_10_22h2", fixedVersion: "10.0.19045.9999" })).toBe(false);
    expect(matchesWindowsPatch(win10, { pkg: "windows_11_22h2", fixedVersion: "10.0.22631.9999" })).toBe(false);
  });
});

describe("windowsCpe/windowsFullBuild", () => {
  it("builds NVD-verbatim product strings and full builds directly", () => {
    expect(windowsCpe("windows", "1507", "10240")).toBe("windows_10_1507");
    expect(windowsCpe("windows", "22H2", "19045")).toBe("windows_10_22h2");
    expect(windowsCpe("windows", "22H2", "22621")).toBe("windows_11_22h2");
    expect(windowsCpe("windows-server", "2019", "17763")).toBe("windows_server_2019");
    expect(windowsCpe("windows", "7", "7601")).toBe("windows_7");
    expect(windowsCpe("windows", "", "10240")).toBe("");
    expect(windowsCpe("windows", "1507", "")).toBe("");
    expect(windowsFullBuild("Microsoft Windows [Version 10.0.10240]", "10240")).toBe("10.0.10240.0");
    expect(windowsFullBuild("nonsense", "")).toBeNull();
  });
  it("matches a server identity against a bare-product server patch", () => {
    expect(matchesWindowsPatch({ product: "windows-server", release: "2019", fullBuild: "10.0.17763.0" }, { pkg: "windows_server_2019", fixedVersion: "10.0.17763.9999" })).toBe(true);
  });
});

// Round-5 (2026-09-15): the cumulative-update revision (UBR) was discarded
// ("10.0.10240.0" hard-pinned), so KB-gated windows-os findings could NEVER
// resolve - a fully-serviced host stayed vulnerable forever. The agent now
// reports build.UBR (registry CurrentBuildNumber + UBR) and the identity keeps
// the revision when known, marking revisionKnown:false for legacy agents.
describe("UBR (update build revision) - round-5", () => {
  it("windowsFullBuild picks up the revision from 'build.ubr' osBuild", () => {
    expect(windowsFullBuild("Microsoft Windows [Version 10.0.10240]", "10240.17394")).toBe("10.0.10240.17394");
    expect(windowsFullBuild("Microsoft Windows [Version 10.0.10240.17394]", "10240")).toBe("10.0.10240.17394");
    expect(windowsFullBuild("Microsoft Windows [Version 10.0.10240]", "10240")).toBe("10.0.10240.0");
  });
  it("windowsIdentity carries the revision + revisionKnown and keeps release mapping", () => {
    const id = windowsIdentity("Windows", "Microsoft Windows [Version 10.0.10240]", "10240.17394");
    expect(id).toEqual({ product: "windows", release: "1507", fullBuild: "10.0.10240.17394", revisionKnown: true });
    const legacy = windowsIdentity("Windows", "Microsoft Windows [Version 10.0.10240]", "10240");
    expect(legacy).toEqual({ product: "windows", release: "1507", fullBuild: "10.0.10240.0", revisionKnown: false });
  });
  it("servicing to the fix line RESOLVES the patch match (was forever-true)", () => {
    const fixed = { pkg: "windows_10_1507", fixedVersion: "10.0.10240.17394" };
    expect(matchesWindowsPatch({ product: "windows", release: "1507", fullBuild: "10.0.10240.17394" }, fixed)).toBe(false); // at/above fix
    expect(matchesWindowsPatch({ product: "windows", release: "1507", fullBuild: "10.0.10240.17393" }, fixed)).toBe(true); // below fix
    // revision UNKNOWN (.0): conservative - keep flagging (never falsely resolve), the host reports UBR after agent update
    expect(matchesWindowsPatch({ product: "windows", release: "1507", fullBuild: "10.0.10240.0" }, fixed)).toBe(true);
  });
  it("Win11 25H2 (26200) maps - future hosts get coverage instead of silent zero-findings", () => {
    const id = windowsIdentity("Windows", "Microsoft Windows [Version 10.0.26200]", "26200.1");
    expect(id).toEqual({ product: "windows", release: "25H2", fullBuild: "10.0.26200.1", revisionKnown: true });
    expect(windowsCpe("windows", "25H2", "26200")).toBe("windows_11_25h2");
  });
});
