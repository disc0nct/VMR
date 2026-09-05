// NVD CVE API 2.0 importer for Windows CVEs (Task 2).
//
// Pure fetch + normalize only — NO prisma writes here. The CLI at
// backend/scripts/sync-windows-cves.ts owns all DB upserts.
//
// normalizeNvd returns one row per affected windows CPE match; skip counts
// live in the sibling classifyNvdSkips (no global state). Both consume the
// shared eachWindowsMatch iterator so their classification can never drift.
//
// pkg contract (NVD-verbatim, live-verified): pkg is the lowercased parts[4]
// product VERBATIM — `windows_10_1507`, `windows_7`, `windows_server_2019`,
// ... Real NVD criteria bake the release into the product with the version
// slot `*`/`-` (e.g. `cpe:2.3:o:microsoft:windows_10_1507:*:...`), so NO
// release-suffix construction (`product:release` colon form) — that form
// matches nothing in real NVD data. Never collapse products across the
// desktop/server or 10/11 boundary; the pkg-equality gate in
// matchesWindowsPatch is what keeps cross-release matches safe.
//
// (The concrete per-release CPE family list queried by the CLI lives in
// backend/scripts/sync-windows-cves.ts.)

const NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0";
const KEV_URL =
  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

// Concrete per-release CPE families queried by the sync CLI. Live-verified
// 2026-09-05: NVD `cpeName` with a wildcard version (windows_10:*) returns
// HTTP 404, and release-as-version (windows_10:1507) matches almost nothing —
// NVD bakes the release INTO the product, so queries use the product-bound
// dash form, which returns the full set (windows_10_1507:- -> 1285 CVEs).
export const WINDOWS_OS_PRODUCTS: string[] = [
  "windows_10_1507", "windows_10_1511", "windows_10_1607", "windows_10_1703",
  "windows_10_1709", "windows_10_1803", "windows_10_1809", "windows_10_1903",
  "windows_10_1909", "windows_10_2004", "windows_10_20h2", "windows_10_21h1",
  "windows_10_21h2", "windows_10_22h2",
  "windows_11_21h2", "windows_11_22h2", "windows_11_23h2", "windows_11_24h2",
  "windows_7", "windows_8", "windows_8.1",
  "windows_server_2016", "windows_server_2019", "windows_server_2022",
  "windows_server_2025",
];

export function buildFamilyCpes(): string[] {
  return WINDOWS_OS_PRODUCTS.map(
    (p) => `cpe:2.3:o:microsoft:${p}:-:*:*:*:*:*:*:*`,
  );
}

// Narrow a family list to products matching any comma-separated token
// (`--only windows_10_1507,windows_7`). Empty/undefined returns the full list.
export function filterFamilies(families: string[], only?: string): string[] {
  const tokens = String(only ?? "")
    .split(",")
    .map((t) => t.trim().toLowerCase())
    .filter(Boolean);
  if (!tokens.length) return families;
  return families.filter((f) => tokens.some((t) => f.toLowerCase().includes(t)));
}

export interface WindowsPatchRow {
  os: "windows";
  pkg: string;
  fixedVersion: string;
}

export interface NormalizedWindowsCve {
  vuln: {
    cveId: string;
    cvss?: number;
    description: string;
    advisoryUrl?: string;
  };
  patches: WindowsPatchRow[];
}

export interface NvdSkipCounts {
  noFixed: number;
  unversioned: number;
}

interface WindowsMatch {
  product: string;
  release: string;
  fixed?: string;
}

// Yields vulnerable microsoft/windows CPE matches verbatim (lowercased).
// Non-vulnerable, non-microsoft, and non-windows matches are ignored
// silently (not counted as skips) — mirrors the upsert path, which has
// nothing to record for them.
function *eachWindowsMatch(cve: any): Generator<WindowsMatch> {
  for (const config of cve?.configurations ?? []) {
    for (const node of config?.nodes ?? []) {
      for (const m of node?.cpeMatch ?? []) {
        if (m?.vulnerable !== true) continue;
        const parts = String(m?.criteria || "").toLowerCase().split(":");
        // ["cpe","2.3","o","microsoft","windows_10","1507",...]
        if (parts.length < 6 || parts[2] !== "o" || parts[3] !== "microsoft") continue;
        const product = parts[4] || "";
        if (!product.startsWith("windows")) continue;
        const release = parts[5] || "";
        const fixed = m?.versionEndExcluding;
        yield { product, release, fixed: fixed != null ? String(fixed) : undefined };
      }
    }
  }
}

function isVersionedRelease(release: string): boolean {
  return !!release && release !== "*" && release !== "-";
}

// Bare 10/11 family products carry no release (old-form `windows_10:<rel>`
// shape has the release in the version slot instead). A bare product with a
// `*`/`-` version is unmatchable — skip + count as unversioned (nearly dead
// safety net: bare products never occur in real data, the release is always
// baked into the product).
function isBareFamilyProduct(product: string): boolean {
  return product === "windows_10" || product === "windows_11";
}

// EOL legacy families: NVD rows for these products carry NO version ranges
// (verified 2026-09-05: every windows_7 CVE in NVD has release=* or - and
// zero EndExcluding/Including). NVD's own semantics for these are "all
// versions of this product are affected" — so the importer emits whole-
// product Patch rows with fixedVersion "*" and the evaluator matches any
// host whose identity joins that pkg. KB remediation (msu catalog) remains
// available separately.
const LEGACY_FAMILY_PRODUCTS = new Set(["windows_7", "windows_8", "windows_8.1"]);

function extractCvss(cve: any): number | undefined {
  const metrics = cve?.metrics ?? {};
  return (
    metrics?.cvssMetricV40?.[0]?.cvssData?.baseScore ??
    metrics?.cvssMetricV31?.[0]?.cvssData?.baseScore ??
    metrics?.cvssMetricV30?.[0]?.cvssData?.baseScore ??
    metrics?.cvssMetricV2?.[0]?.cvssData?.baseScore
  );
}

function extractDescription(cve: any): string {
  return String(
    (cve?.descriptions ?? []).find((d: any) => d?.lang === "en")?.value ?? "",
  ).slice(0, 2000);
}

function extractAdvisoryUrl(cve: any): string | undefined {
  const refs: string[] = (cve?.references ?? [])
    .map((r: any) => String(r?.url || ""))
    .filter(Boolean);
  return refs.find((u) => u.includes("msrc.microsoft.com")) ?? refs[0];
}

function isCveId(cveId: string): boolean {
  // Accept real CVEs; the 2099 branch exists so fixtures flow through the same code.
  if (/^CVE-2099-\d+$/.test(cveId)) return true;
  return /^CVE-\d{4}-\d+$/.test(cveId);
}

export function normalizeNvd(cve: any): NormalizedWindowsCve[] {
  const cveId = String(cve?.id || "");
  if (!isCveId(cveId)) return [];
  const cvss = extractCvss(cve);
  const description = extractDescription(cve);
  const advisoryUrl = extractAdvisoryUrl(cve);
  const vuln = { cveId, cvss, description, advisoryUrl };
  const patches: WindowsPatchRow[] = [];
  for (const m of eachWindowsMatch(cve)) {
    if (!isVersionedRelease(m.release)) {
      // Real NVD rows bake the release into the product
      // (windows_10_1507:*:... + versionEndExcluding): emit the verbatim
      // product on a single desktop/server path. Bare-family rows
      // (windows_10 / windows_11 with * / -) carry no release, so they stay
      // skipped + counted as unversioned.
      if (!isBareFamilyProduct(m.product) && m.fixed) {
        patches.push({ os: "windows", pkg: m.product, fixedVersion: m.fixed });
      } else if (LEGACY_FAMILY_PRODUCTS.has(m.product)) {
        // EOL legacy families (windows_7 / windows_8 / windows_8.1): NVD rows
        // for these carry NO version range at all (verified 2026-09-05 —
        // every windows_7 CVE has release=* and no EndExcluding/Including).
        // NVD's own semantics are "all versions of this product are
        // affected". fixedVersion "*" marks a whole-product match: the
        // evaluator flags any host whose identity joins this pkg, no build
        // comparison possible or needed. KB remediation remains available
        // separately via the msu catalog.
        patches.push({ os: "windows", pkg: m.product, fixedVersion: "*" });
      }
      continue;
    }
    if (!m.fixed) continue;
    patches.push({ os: "windows", pkg: m.product, fixedVersion: m.fixed });
  }
  if (!patches.length) return [];
  // Dedupe identical (pkg, fixedVersion) rows (same CPE often appears once
  // per arch: x64/x86/arm64).
  const seen = new Set<string>();
  const unique = patches.filter((p) => {
    const k = p.pkg + "|" + p.fixedVersion;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
  return [{ vuln, patches: unique }];
}

export function classifyNvdSkips(cve: any): NvdSkipCounts {
  const counts: NvdSkipCounts = { noFixed: 0, unversioned: 0 };
  for (const m of eachWindowsMatch(cve)) {
    if (!isVersionedRelease(m.release)) {
      // Mirrors normalizeNvd: emitted verbatim-product rows are not skips.
      if (!isBareFamilyProduct(m.product) && m.fixed) continue;
      if (LEGACY_FAMILY_PRODUCTS.has(m.product)) continue;
      counts.unversioned++;
      continue;
    }
    if (!m.fixed) counts.noFixed++;
  }
  return counts;
}

export async function fetchNvdPage(
  cpe: string,
  startIndex: number,
  apiKey?: string,
): Promise<any> {
  const url = `${NVD_BASE}?cpeName=${encodeURIComponent(cpe)}&resultsPerPage=2000&startIndex=${startIndex}`;
  const headers: Record<string, string> = { "User-Agent": "VMR-intel/0.1" };
  if (apiKey) headers["apiKey"] = apiKey;
  const res = await fetch(url, { headers, signal: AbortSignal.timeout(60000) });
  if (!res.ok) {
    throw new Error(`NVD fetch failed for ${cpe} at ${startIndex}: HTTP ${res.status}`);
  }
  return res.json();
}

// Fetches the CISA KEV catalog once; returns UPPERCASED cveId -> dueDate
// (null when absent). Keys are uppercased (with cveID || cveId fallback) to
// mirror routes.ts; lookups must uppercase before has/get.
export async function fetchKevMap(): Promise<Map<string, string | null>> {
  const res = await fetch(KEV_URL, {
    headers: { "User-Agent": "VMR-intel/0.1" },
    signal: AbortSignal.timeout(60000),
  });
  if (!res.ok) {
    throw new Error(`KEV fetch failed: HTTP ${res.status}`);
  }
  const body: any = await res.json();
  const map = new Map<string, string | null>();
  for (const v of body?.vulnerabilities ?? []) {
    const id = String(v?.cveID || v?.cveId || "").toUpperCase();
    if (!id) continue;
    map.set(id, v?.dueDate != null ? String(v.dueDate) : null);
  }
  return map;
}
