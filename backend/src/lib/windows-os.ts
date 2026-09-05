import { isVersionLess } from "./version.js";
import { normalizeOs } from "./lifecycle.js";

const DESKTOP_RELEASES: Record<string, string> = {
  "10240": "1507", "10586": "1511", "14393": "1607", "15063": "1703",
  "16299": "1709", "17134": "1803", "17763": "1809", "18362": "1903",
  "18363": "1909", "19041": "2004", "19042": "20H2", "19043": "21H1",
  "19044": "21H2", "19045": "22H2", "22000": "21H2", "22621": "22H2",
  "22631": "23H2", "26100": "24H2",
};
const SERVER_RELEASES: Record<string, string> = {
  "14393": "2016", "17763": "2019", "20348": "2022", "26100": "2025",
};

export function windowsReleaseFromBuild(product: string, build: string): string | null {
  if (!build) return null;
  if (product === "windows-server") return SERVER_RELEASES[build] ?? null;
  if (product !== "windows") return null;
  if (build === "7" || build === "8" || build === "8.1") return build;
  return DESKTOP_RELEASES[build] ?? null;
}

// NVD-verbatim product contract (live-verified against the NVD API): real NVD
// criteria bake the release INTO the product — `windows_10_1507`,
// `windows_11_22h2`, `windows_7`, `windows_8`, `windows_8.1`,
// `windows_server_2019` — with the version slot `*`/`-` and
// versionEndExcluding carrying the full fixed build. windowsCpe therefore
// returns the verbatim lowercased NVD product; the old colon form
// (`windows_10:1507`) matches NOTHING in real NVD data.
// "21H2"/"22H2" exist on both Win10 and Win11, so the BUILD resolves the
// 10-vs-11 ambiguity: 22000 is the Win11 floor (22000/22621/22631/26100 are
// Win11, everything below is Win10). Empty release or empty build returns ""
// (never match).
export function windowsCpe(product: string, release: string, build: string): string {
  if (!release || !build) return "";
  if (product === "windows-server") return `windows_server_${release}`.toLowerCase();
  const rel = String(release).toLowerCase();
  if (rel === "7" || rel === "8" || rel === "8.1") return `windows_${rel}`;
  const prefix = Number(build) >= 22000 ? "windows_11" : "windows_10";
  return `${prefix}_${rel}`;
}

const TRIPLE_RE = /(\d+)\.(\d+)\.(\d+)/;

export function windowsFullBuild(osVersion?: string, osBuild?: string): string | null {
  const m = `${osVersion ?? ""} ${osBuild ?? ""}`.match(TRIPLE_RE);
  if (!m) return null;
  return `${m[1]}.${m[2]}.${m[3]}.0`;
}

export function windowsIdentity(os?: string, osVersion?: string, osBuild?: string) {
  const norm = normalizeOs(os ?? "", osVersion ?? "", osBuild);
  if (!norm || (norm.product !== "windows" && norm.product !== "windows-server")) return null;
  const buildMatch = `${osVersion ?? ""} ${osBuild ?? ""}`.match(/(?:^|\D)(\d{4,5})(?:\D|$)/);
  const build = buildMatch ? buildMatch[1] : norm.cycle;
  const release = ["7", "8", "8.1"].includes(norm.cycle)
    ? norm.cycle
    : windowsReleaseFromBuild(norm.product, build);
  if (!release) return null;
  const fullBuild = windowsFullBuild(osVersion, osBuild);
  if (!fullBuild) return null;
  return { product: norm.product, release, fullBuild };
}

export function matchesWindowsPatch(
  identity: { product: string; release: string; fullBuild: string },
  patch: { pkg: string; fixedVersion: string },
): boolean {
  if (!identity || !patch?.pkg || !patch?.fixedVersion) return false;
  const build = String(identity.fullBuild).split(".")[2] ?? "";
  if (String(patch.pkg).toLowerCase() !== windowsCpe(identity.product, identity.release, build)) return false;
  // Whole-product match (fixedVersion "*"): NVD rows for EOL legacy families
  // carry no version range — the product match itself IS the vulnerability
  // (verified 2026-09-05: every windows_7 CVE in NVD has no EndExcluding).
  if (String(patch.fixedVersion) === "*") return true;
  return isVersionLess(identity.fullBuild, patch.fixedVersion);
}
