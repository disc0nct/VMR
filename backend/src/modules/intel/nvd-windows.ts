// NVD CVE API 2.0 importer for Windows CVEs (Task 2).
//
// Pure fetch + normalize only — NO prisma writes here. The CLI at
// backend/scripts/sync-windows-cves.ts owns all DB upserts.
//
// normalizeNvd returns one row per affected windows CPE match; skip counts
// live in the sibling classifyNvdSkips (no global state). Both consume the
// shared eachWindowsMatch iterator so their classification can never drift.
//
// pkg contract (ratified, Task 1 review): verbatim DISTINCT NVD product
// strings, all lowercase, `<product>:<release>` for versioned desktop rows —
// e.g. `windows_10:1507`, `windows_11:22h2` — and the bare product for
// unversioned server rows (e.g. `windows_server_2019`). Never collapse
// products across the desktop/server or 10/11 boundary; the pkg-equality
// gate in matchesWindowsPatch is what keeps cross-release matches safe.

const NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0";
const KEV_URL =
  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

// CPE families queried by the CLI (exact strings; the CLI logs the family
// and continues on persistent per-family fetch failure).
export const WINDOWS_CPE_FAMILIES = [
  "cpe:2.3:o:microsoft:windows_10:*:*:*:*:*:*:*:*",
  "cpe:2.3:o:microsoft:windows_11:*:*:*:*:*:*:*:*",
  "cpe:2.3:o:microsoft:windows_7:*:*:*:*:*:*:*:*",
  "cpe:2.3:o:microsoft:windows_8:*:*:*:*:*:*:*:*",
  "cpe:2.3:o:microsoft:windows_8_1:*:*:*:*:*:*:*:*",
  "cpe:2.3:o:microsoft:windows_server_2016:*:*:*:*:*:*:*:*",
  "cpe:2.3:o:microsoft:windows_server_2019:*:*:*:*:*:*:*:*",
  "cpe:2.3:o:microsoft:windows_server_2022:*:*:*:*:*:*:*:*",
  "cpe:2.3:o:microsoft:windows_server_2025:*:*:*:*:*:*:*:*",
];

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
  const out: NormalizedWindowsCve[] = [];
  for (const m of eachWindowsMatch(cve)) {
    if (!isVersionedRelease(m.release)) {
      // Server releases are unversioned in NVD (e.g. windows_server_2019 with
      // release "*" / "-"): emit the bare product so server CVEs are not
      // silently dropped. Desktop unversioned rows stay skipped.
      if (m.product.startsWith("windows_server") && m.fixed) {
        out.push({
          vuln: { cveId, cvss, description, advisoryUrl },
          patches: [{ os: "windows", pkg: m.product, fixedVersion: m.fixed }],
        });
      }
      continue;
    }
    if (!m.fixed) continue;
    out.push({
      vuln: { cveId, cvss, description, advisoryUrl },
      patches: [{ os: "windows", pkg: `${m.product}:${m.release}`, fixedVersion: m.fixed }],
    });
  }
  return out;
}

export function classifyNvdSkips(cve: any): NvdSkipCounts {
  const counts: NvdSkipCounts = { noFixed: 0, unversioned: 0 };
  for (const m of eachWindowsMatch(cve)) {
    if (!isVersionedRelease(m.release)) {
      // Mirrors normalizeNvd: emitted server bare-product rows are not skips.
      if (m.product.startsWith("windows_server") && m.fixed) continue;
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
