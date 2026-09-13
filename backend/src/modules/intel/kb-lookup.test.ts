import { describe, expect, it } from "vitest";
import { extractKbs, rankKbsForDevice, KbArticle } from "./kb-lookup.js";

describe("extractKbs", () => {
  it("extracts from support.microsoft.com/help URLs", () => {
    const text = "https://support.microsoft.com/help/5003646 https://support.microsoft.com/help/4474419";
    expect(extractKbs(text)).toEqual(["5003646", "4474419"]);
  });
  it("extracts bare KB tokens", () => {
    expect(extractKbs("Patch with KB4474419 or kb5034441 resolves the issue")).toEqual(["4474419", "5034441"]);
  });
  it("returns empty for no KB references", () => {
    expect(extractKbs("https://example.com/nothing-here")).toEqual([]);
  });
  it("deduplicates", () => {
    expect(extractKbs("KB123456 and also KB123456 again")).toEqual(["123456"]);
  });
});

const art = (kb: string, product: string): KbArticle => ({ kb, product });

// CVE-2021-34527 article shapes (one row per MSRC affected product).
const PRINT_NIGHTMARE: KbArticle[] = [
  art("5004950", "Windows 10 for x64-based Systems"),
  art("5019959", "Windows 10 Version 22H2 for x64-based Systems"),
  art("5018427", "Windows 11 Version 22H2 for x64-based Systems"),
  art("5008212", "Windows 10 Version 21H2 for x64-based Systems"),
  art("5007215", "Windows 11 version 21H2 for x64-based Systems"),
  art("5004948", "Windows 10 Version 1607 for x64-based Systems"),
  art("5004947", "Windows 10 Version 1809 for x64-based Systems"),
  art("5005575", "Windows Server 2022 (Server Core installation)"),
  art("5004945", "Windows 10 Version 20H2 for 32-bit Systems"),
  art("5004954", "Windows RT 8.1"),
  art("5004953", "Windows Server 2008 R2 for x64-based Systems Service Pack 1"),
  art("5004955", "Windows Server 2008 for x64-based Systems Service Pack 2"),
  art("5004958", "Windows Server 2012 R2 (Server Core installation)"),
  art("5004956", "Windows Server 2012 (Server Core installation)"),
];

const WIN10_1507_X64 = { os: "Windows", osVersion: "Microsoft Windows [Version 10.0.10240]", osBuild: "10240", arch: "x86_64" };

describe("rankKbsForDevice", () => {
  it("Win10 1507 x64 host: only the exact 1507 row is deployable", () => {
    const { ranked, bestKb } = rankKbsForDevice(PRINT_NIGHTMARE, WIN10_1507_X64);
    expect(bestKb).toBe("5004950");
    const byKb = Object.fromEntries(ranked.map((a) => [a.kb, a.match]));
    expect(byKb["5004950"]).toBe("best");
    for (const kb of ["5019959", "5018427", "5008212", "5007215", "5004948", "5004947", "5005575", "5004945", "5004954", "5004953", "5004955", "5004958", "5004956"]) {
      expect(byKb[kb]).toBe("other");
    }
  });
  it("Win11 23H2 host: Win11 23H2 row is best, Win10 rows are hidden", () => {
    const device = { os: "Windows", osVersion: "Microsoft Windows [Version 10.0.22631]", osBuild: "22631", arch: "x86_64" };
    const { ranked, bestKb } = rankKbsForDevice(
      [art("5034123", "Windows 11 Version 23H2 for x64-based Systems"), art("5034124", "Windows 10 Version 22H2 for x64-based Systems"), art("5034125", "Windows 11 Version 22H2 for x64-based Systems")],
      device
    );
    expect(bestKb).toBe("5034123");
    expect(Object.fromEntries(ranked.map((a) => [a.kb, a.match]))).toEqual({ "5034123": "best", "5034124": "other", "5034125": "other" });
  });
  it("Server 2022 host: server row surfaces, client rows hide", () => {
    const device = { os: "Windows Server", osVersion: "Microsoft Windows [Version 10.0.20348]", osBuild: "20348", arch: "x86_64" };
    const { ranked } = rankKbsForDevice(
      [art("5005575", "Windows Server 2022 (Server Core installation)"), art("5019959", "Windows 10 Version 22H2 for x64-based Systems")],
      device
    );
    const byKb = Object.fromEntries(ranked.map((a) => [a.kb, a.match]));
    expect(byKb["5005575"]).not.toBe("other");
    expect(byKb["5019959"]).toBe("other");
  });
  it("x86 host: x64-only row hides, x86 row is best", () => {
    const device = { os: "Windows", osVersion: "Microsoft Windows [Version 10.0.19045]", osBuild: "19045", arch: "x86" };
    const { ranked, bestKb } = rankKbsForDevice(
      [art("5019959", "Windows 10 Version 22H2 for 32-bit Systems"), art("5019960", "Windows 10 Version 22H2 for x64-based Systems")],
      device
    );
    expect(bestKb).toBe("5019959");
    expect(Object.fromEntries(ranked.map((a) => [a.kb, a.match]))["5019960"]).toBe("other");
  });
  it("unknown host release: wrong-generation rows still hide, release judgment stays soft", () => {
    const device = { os: "Windows", osVersion: "Microsoft Windows [Version 10.0.10240]", osBuild: "", arch: "x86_64" };
    const { ranked } = rankKbsForDevice(
      [art("5019959", "Windows 10 Version 22H2 for x64-based Systems"), art("5018427", "Windows 11 Version 22H2 for x64-based Systems")],
      device
    );
    const byKb = Object.fromEntries(ranked.map((a) => [a.kb, a.match]));
    expect(byKb["5019959"]).toBe("family");
    expect(byKb["5018427"]).toBe("other");
  });
  it("Win10 host: legacy Win7/8/8.1 rows hide (no arch-points leak)", () => {
    const { ranked, bestKb } = rankKbsForDevice(
      [
        art("5004950", "Windows 10 for x64-based Systems"),
        art("5014001", "Windows 8.1 for x64-based Systems"),
        art("5014002", "Windows 7 for x64-based Systems"),
      ],
      WIN10_1507_X64
    );
    expect(bestKb).toBe("5004950");
    expect(Object.fromEntries(ranked.map((a) => [a.kb, a.match]))).toEqual({
      "5004950": "best",
      "5014001": "other",
      "5014002": "other",
    });
  });
  it("no device: unranked, bestKb null", () => {
    const { ranked, bestKb } = rankKbsForDevice(PRINT_NIGHTMARE, null);
    expect(bestKb).toBeNull();
    expect(ranked.every((a) => a.match === undefined)).toBe(true);
  });
});
