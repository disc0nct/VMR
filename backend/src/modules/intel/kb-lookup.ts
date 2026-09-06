// KB lookup for Windows OS findings: given a CVE id, extract the Windows
// update KB article number(s) — primary source is the MSRC Security Update
// Guide API (authoritative CVE→KB→product mapping, includes catalog download
// URLs); fallback is NVD reference URLs. Results cached 6h in memory.

const MSRC_AFFECTED = "https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct";
const NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0";
const KB_RE = /\b(?:kb)?(\d{6,8})\b/gi;

export interface KbArticle {
  kb: string; // digit-only, e.g. "4499164"
  downloadUrl?: string; // Microsoft Update Catalog link
  type?: string; // "Monthly Rollup" | "Security Only" | ...
  rebootRequired?: boolean;
}
export interface KbLookupResult {
  cveId: string;
  kbs: string[]; // digit-only, unique across sources
  articles: KbArticle[];
  source: "msrc" | "nvd" | "none";
}

function dedupe(articles: KbArticle[]): KbArticle[] {
  const seen = new Set<string>();
  return articles.filter((a) => {
    if (seen.has(a.kb)) return false;
    seen.add(a.kb);
    return true;
  });
}

// MSRC affectedProduct API: authoritative CVE → KB mapping. Returns one row
// per (CVE, product); each carries kbArticles with catalog download links.
async function lookupMsrc(cveId: string): Promise<KbArticle[]> {
  const filter = encodeURIComponent(`cveNumber eq '${cveId}'`);
  const res = await fetch(`${MSRC_AFFECTED}?$filter=${filter}`, {
    headers: { "User-Agent": "VMR-intel/0.1" },
    signal: AbortSignal.timeout(15000),
  });
  if (!res.ok) return [];
  const j: any = await res.json();
  const out: KbArticle[] = [];
  for (const row of j?.value ?? []) {
    for (const kb of row?.kbArticles ?? []) {
      const num = String(kb?.articleName || "").replace(/^kb/i, "").replace(/\D/g, "");
      if (!num) continue;
      out.push({
        kb: num,
        downloadUrl: kb?.downloadUrl || undefined,
        type: kb?.downloadName || undefined,
        rebootRequired: String(kb?.rebootRequired || "").toLowerCase() === "yes",
      });
    }
  }
  return dedupe(out);
}

// Extract KB numbers from free text (NVD reference URLs, descriptions).
export function extractKbs(text: string): string[] {
  const found = new Set<string>();
  const help = /support\.microsoft\.com\/(?:help|kb)\/(\d{6,8})/gi;
  let m: RegExpExecArray | null;
  while ((m = help.exec(text))) found.add(m[1]);
  const bare = /\bKB(\d{6,8})\b/gi;
  while ((m = bare.exec(text))) found.add(m[1]);
  return [...found];
}

// Fallback: query NVD for the CVE and pull KB mentions from references/description.
async function lookupNvd(cveId: string): Promise<KbArticle[]> {
  try {
    const res = await fetch(`${NVD_BASE}?cveId=${cveId}`, {
      headers: { "User-Agent": "VMR-intel/0.1" },
      signal: AbortSignal.timeout(15000),
    });
    if (!res.ok) return [];
    const j: any = await res.json();
    const item = j?.vulnerabilities?.[0]?.cve;
    if (!item) return [];
    const refText = (item?.references ?? []).map((r: any) => String(r?.url || "")).join(" ");
    const descText = (item?.descriptions ?? []).map((d: any) => String(d?.value || "")).join(" ");
    return dedupe([...extractKbs(refText), ...extractKbs(descText)].map((kb) => ({ kb })));
  } catch {
    return [];
  }
}

export async function lookupKbsForCve(cveId: string): Promise<KbLookupResult> {
  const clean = String(cveId || "").toUpperCase().trim();
  if (!/^CVE-\d{4}-\d{4,7}$/.test(clean)) {
    return { cveId: clean, kbs: [], articles: [], source: "none" };
  }
  try {
    const msrc = await lookupMsrc(clean);
    if (msrc.length) {
      return { cveId: clean, kbs: msrc.map((a) => a.kb), articles: msrc, source: "msrc" };
    }
  } catch { /* fall through to NVD */ }
  const nvd = await lookupNvd(clean).catch(() => [] as KbArticle[]);
  if (nvd.length) {
    return { cveId: clean, kbs: nvd.map((a) => a.kb), articles: nvd, source: "nvd" };
  }
  return { cveId: clean, kbs: [], articles: [], source: "none" };
}

// 6h in-memory cache: (cveId -> result). Bounded at 1000 entries.
const cache = new Map<string, { result: KbLookupResult; at: number }>();
const TTL = 6 * 3600 * 1000;

export async function lookupKbsCached(cveId: string): Promise<KbLookupResult> {
  const key = String(cveId || "").toUpperCase();
  const hit = cache.get(key);
  if (hit && Date.now() - hit.at < TTL) return hit.result;
  const r = await lookupKbsForCve(key);
  if (cache.size > 1000) {
    const oldest = [...cache.entries()].sort((a, b) => a[1].at - b[1].at)[0];
    if (oldest) cache.delete(oldest[0]);
  }
  cache.set(key, { result: r, at: Date.now() });
  return r;
}
