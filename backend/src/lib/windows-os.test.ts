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
});

describe("windowsIdentity", () => {
  it("builds the real Win10 1507 agent shape", () => {
    expect(windowsIdentity("Windows", "Microsoft Windows [Version 10.0.10240]", "10240")).toEqual({
      product: "windows", release: "1507", fullBuild: "10.0.10240.0",
    });
  });
  it("returns null for Linux", () => {
    expect(windowsIdentity("Linux", "Ubuntu 22.04.5 LTS (Jammy Jellyfish)", "22.04 kernel 5.15.0-91-generic")).toBeNull();
  });
});

describe("matchesWindowsPatch", () => {
  const id = { product: "windows", release: "1507", fullBuild: "10.0.10240.0" };
  it("matches an older build against a fixed build", () => {
    expect(matchesWindowsPatch(id, { pkg: "windows_10:1507", fixedVersion: "10.0.10240.19829" })).toBe(true);
  });
  it("rejects other releases and patched builds", () => {
    expect(matchesWindowsPatch(id, { pkg: "windows_10:22H2", fixedVersion: "10.0.19045.9999" })).toBe(false);
    expect(matchesWindowsPatch({ ...id, fullBuild: "10.0.10240.19829" }, { pkg: "windows_10:1507", fixedVersion: "10.0.10240.19829" })).toBe(false);
  });
});
