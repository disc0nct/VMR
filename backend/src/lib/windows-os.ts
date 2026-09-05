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

// NVD names desktop families windows_10 / windows_11 (/windows_7/8/8_1) with the
// release (1507, 22H2, ...) as the CPE version: criteria
// "cpe:2.3:o:microsoft:windows_10:1507:..." -> pkg "windows_10:1507" (Task 2
// normalizeNvd builds `${product}:${release}` for versioned rows; server rows
// are unversioned so normalizeNvd emits the bare product, e.g.
// "windows_server_2019"). windowsCpe mirrors that shape —
// "<nvd_product>:<release>" on desktop, bare "<nvd_product>_<release>" on
// server — all lowercase, so matchesWindowsPatch joins identity to Patch
// rows exactly.
// NOTE (brief deviation, documented): the brief's draft returned
// `${p}_${release}` ("windows_1507"), which matches NOTHING — neither the
// brief's own test pkg ("windows_10:1507") nor any real NVD row. Fixed here.
// "21H2"/"22H2" exist for both Win10 and Win11 but windowsCpe(product,
// release) cannot disambiguate by signature; v1 attributes them to windows_10
// (the EOL fleet priority). Safe direction: a Win11 22H2 host
// (10.0.22621.0) can never false-positive against Win10 22H2 patches
// (fixed 10.0.19045.x — isVersionLess is false), it just misses Win11-22H2
// coverage until the matcher threads the build major through (follow-up).
const DESKTOP_CPE_PRODUCT: Record<string, string> = {
  "7": "windows_7", "8": "windows_8", "8.1": "windows_8_1",
  "1507": "windows_10", "1511": "windows_10", "1607": "windows_10", "1703": "windows_10",
  "1709": "windows_10", "1803": "windows_10", "1809": "windows_10", "1903": "windows_10",
  "1909": "windows_10", "2004": "windows_10", "20H2": "windows_10", "21H1": "windows_10",
  "21H2": "windows_10", "22H2": "windows_10", "23H2": "windows_11", "24H2": "windows_11",
};

export function windowsCpe(product: string, release: string): string {
  if (product === "windows-server") return `windows_server_${release}`.toLowerCase();
  const p = DESKTOP_CPE_PRODUCT[release] ?? "windows";
  return `${p}:${release}`.toLowerCase();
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
  if (String(patch.pkg).toLowerCase() !== windowsCpe(identity.product, identity.release)) return false;
  return isVersionLess(identity.fullBuild, patch.fixedVersion);
}
