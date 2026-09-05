import { describe, expect, it } from "vitest";
import { lifecycleStateFor, normalizeOs } from "./lifecycle.js";

describe("normalizeOs", () => {
  it("maps Ubuntu VERSION_ID to product+cycle", () => {
    expect(normalizeOs("Ubuntu", "22.04.5 LTS (Jammy Jellyfish)")).toEqual({ product: "ubuntu", cycle: "22.04" });
  });
  it("maps Windows build number to server cycle", () => {
    expect(normalizeOs("Windows", "Microsoft Windows [Version 10.0.17763]", "17763")).toEqual({ product: "windows-server", cycle: "2019" });
  });
  it("returns null for unknown os", () => {
    expect(normalizeOs("Frobnix", "1.0")).toBeNull();
  });

  // Regression (review C1): the Go agent reports os:"Linux" for every distro —
  // the distro name lives only in osVersion (PRETTY_NAME) and osBuild. These
  // cases use the agent's EXACT reporting shape (collectors.go:38,84).
  const agentShape = (osVersion: string, osBuild: string) => normalizeOs("Linux", osVersion, osBuild);
  it("resolves Ubuntu 22.04 from the real agent shape", () => {
    expect(agentShape("Ubuntu 22.04.5 LTS (Jammy Jellyfish)", "22.04 kernel 5.15.0-91-generic")).toEqual({ product: "ubuntu", cycle: "22.04" });
  });
  it("resolves Debian 11 from the real agent shape", () => {
    expect(agentShape("Debian GNU/Linux 11 (bullseye)", "11 kernel 5.10.0-28-amd64")).toEqual({ product: "debian", cycle: "11" });
  });
  it("resolves Rocky 9 from the real agent shape", () => {
    expect(agentShape("Rocky Linux 9.4 (Blue Onyx)", "9.4 kernel 5.14.0-427.el9_4.x86_64")).toEqual({ product: "rocky-linux", cycle: "9" });
  });
  it("resolves RHEL 9 from the real agent shape", () => {
    expect(agentShape("Red Hat Enterprise Linux 9.4 (Plow)", "9.4 kernel 5.14.0-427.el9_4.x86_64")).toEqual({ product: "rhel", cycle: "9" });
  });
  it("resolves CentOS 7 from the real agent shape", () => {
    expect(agentShape("CentOS Linux 7 (Core)", "7 kernel 3.10.0-1160.el7.2.x86_64")).toEqual({ product: "centos", cycle: "7" });
  });
  it("resolves AlmaLinux 9 from the real agent shape", () => {
    expect(agentShape("AlmaLinux 9.4 (Blue Onyx)", "9.4 kernel 5.14.0-427.el9_4.alma.1.x86_64")).toEqual({ product: "almalinux", cycle: "9" });
  });
  it("resolves Oracle Linux 9 from the real agent shape", () => {
    expect(agentShape("Oracle Linux Server 9.4", "9.4 kernel 5.15.0-201.0.1.el9uek.x86_64")).toEqual({ product: "oracle-linux", cycle: "9" });
  });
  it("returns null for generic Linux with no distro token", () => {
    expect(agentShape("some unknown distro", "1.0 kernel 5.15.0-91-generic")).toBeNull();
    expect(normalizeOs("Linux", "", "")).toBeNull();
  });
  it("Windows agent shape is unchanged", () => {
    expect(normalizeOs("Windows", "Microsoft Windows [Version 10.0.17763]", "17763")).toEqual({ product: "windows-server", cycle: "2019" });
    expect(normalizeOs("Windows", "Microsoft Windows [Version 10.0.19045]", "19045")).toEqual({ product: "windows", cycle: "10" });
  });
  it("resolves legacy consumer Windows (7/8/8.1) from build numbers and strings", () => {
    // Real agent shapes: winOSVersion() = `cmd /c ver` output; osBuild = third dotted token
    expect(normalizeOs("Windows", "Microsoft Windows [Version 6.1.7601]", "7601")).toEqual({ product: "windows", cycle: "7" });
    expect(normalizeOs("Windows", "Microsoft Windows [Version 6.2.9200]", "9200")).toEqual({ product: "windows", cycle: "8" });
    expect(normalizeOs("Windows", "Microsoft Windows [Version 6.3.9600]", "9600")).toEqual({ product: "windows", cycle: "8.1" });
    // String fallback when the build number is missing
    expect(normalizeOs("Windows", "Windows 7 Ultimate", undefined)).toEqual({ product: "windows", cycle: "7" });
    expect(normalizeOs("Windows", "Windows 8.1 Pro", undefined)).toEqual({ product: "windows", cycle: "8.1" });
  });
  it("resolves desktop Windows 10 for every 10xxx-19xxx build", () => {
    expect(normalizeOs("Windows", "Microsoft Windows [Version 10.0.10240]", "10240")).toEqual({ product: "windows", cycle: "10" });
    expect(normalizeOs("Windows", "Microsoft Windows [Version 10.0.10586]", "10586")).toEqual({ product: "windows", cycle: "10" });
    expect(normalizeOs("Windows", "Microsoft Windows [Version 10.0.15063]", "15063")).toEqual({ product: "windows", cycle: "10" });
    expect(normalizeOs("Windows", "Microsoft Windows [Version 10.0.18363]", "18363")).toEqual({ product: "windows", cycle: "10" });
  });
  it("resolves desktop Windows 11 for 22000/22621/22631", () => {
    expect(normalizeOs("Windows", "Microsoft Windows [Version 10.0.22000]", "22000")).toEqual({ product: "windows", cycle: "11" });
    expect(normalizeOs("Windows", "Microsoft Windows [Version 10.0.22621]", "22621")).toEqual({ product: "windows", cycle: "11" });
    expect(normalizeOs("Windows", "Microsoft Windows [Version 10.0.22631]", "22631")).toEqual({ product: "windows", cycle: "11" });
  });
  it("resolves Windows Server 2008 / 2008 R2 only with the server token", () => {
    expect(normalizeOs("Windows Server", "Microsoft Windows [Version 6.0.6001]", "6001")).toEqual({ product: "windows-server", cycle: "2008" });
    expect(normalizeOs("Windows Server", "Microsoft Windows [Version 6.1.7601]", "7601")).toEqual({ product: "windows-server", cycle: "2008-r2" });
  });
  it("resolves Vista without the server token", () => {
    expect(normalizeOs("Windows", "Microsoft Windows [Version 6.0.6002]", "6002")).toEqual({ product: "windows", cycle: "vista" });
  });
  it("resolves Debian 13 from the real agent shape", () => {
    expect(agentShape("Debian GNU/Linux 13 (trixie)", "13 kernel 6.1.0-30-amd64")).toEqual({ product: "debian", cycle: "13" });
  });
  it("resolves Ubuntu 25.04 from the real agent shape", () => {
    expect(agentShape("Ubuntu 25.04 (Plucky Puffin)", "25.04 kernel 6.14.0-15-generic")).toEqual({ product: "ubuntu", cycle: "25.04" });
  });
  it("resolves Rocky 10 (el10) from the real agent shape", () => {
    expect(agentShape("Rocky Linux 10.0 (Red Quartz)", "10.0 kernel 6.12.0-124.el10.x86_64")).toEqual({ product: "rocky-linux", cycle: "10" });
  });
  // Legacy Win10: explicit pre-1904x builds classify as windows/10. (14393 with a
  // generic Windows name stays server-precedented via serverFromBuild above, so
  // a desktop 1607 host keeps its existing classification.)
  it("maps legacy Win10 builds to the windows/10 cycle", () => {
    expect(normalizeOs("Windows", "Microsoft Windows [Version 10.0.10240]", "10240")).toEqual({ product: "windows", cycle: "10" });
    expect(normalizeOs("Windows", "Microsoft Windows [Version 10.0.10586]", "10586")).toEqual({ product: "windows", cycle: "10" });
  });
});

describe("lifecycleStateFor", () => {
  const rel = { product: "testos", cycle: "2099", eolDate: new Date("2026-01-01T00:00:00Z"), extendedDate: null };
  it("marks long-past EOL as eol with day count", () => {
    const r = lifecycleStateFor({ product: "testos", cycle: "2099" }, [rel], new Date("2026-09-04T00:00:00Z"));
    expect(r.state).toBe("eol");
    expect(r.daysSinceEol).toBe(246);
  });
});
