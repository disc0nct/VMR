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
  product?: string; // MSRC affected product, e.g. "Windows 7 for x64-based Systems Service Pack 1"
  match?: "best" | "family" | "other"; // ranked vs the requesting device's OS (route annotates)
}
export interface KbLookupResult {
  cveId: string;
  kbs: string[]; // digit-only, unique across sources
  articles: KbArticle[];
  source: "msrc" | "nvd" | "none";
  bestKb?: string | null; // highest-ranked KB for the requesting device (when deviceId given)
}

function dedupe(articles: KbArticle[]): KbArticle[] {
  const seen = new Set<string>();
  return articles.filter((a) => {
    // Key on (kb, product): one KB number commonly serves MULTIPLE products
    // (e.g. KB4499175 = Win7 SP1 x64 AND Server 2008 R2 x64) — collapsing by
    // kb alone would keep whichever product row came first and lose the
    // client-edition mapping needed for device-OS ranking.
    const key = `${a.kb}|${a.product || ""}`;
    if (seen.has(key)) return false;
    seen.add(key);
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
    const product = String(row?.product || row?.fullProductName || row?.productName || "") || undefined;
    for (const kb of row?.kbArticles ?? []) {
      const num = String(kb?.articleName || "").replace(/^kb/i, "").replace(/\D/g, "");
      if (!num) continue;
      out.push({
        kb: num,
        downloadUrl: kb?.downloadUrl || undefined,
        type: kb?.downloadName || undefined,
        rebootRequired: String(kb?.rebootRequired || "").toLowerCase() === "yes",
        product,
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
      // Unique KB numbers (one KB commonly serves several products; the ranked
      // `articles` below carries the per-KB product mapping for the UI).
      return { cveId: clean, kbs: [...new Set(msrc.map((a) => a.kb))], articles: msrc, source: "msrc" };
    }
  } catch { /* fall through to NVD */ }
  const nvd = await lookupNvd(clean).catch(() => [] as KbArticle[]);
  if (nvd.length) {
    return { cveId: clean, kbs: nvd.map((a) => a.kb), articles: nvd, source: "nvd" };
  }
  return { cveId: clean, kbs: [], articles: [], source: "none" };
}

// rankKbsForDevice annotates KB articles with how well each matches the
// requesting device's OS (arch + Windows family + build). MSRC returns one
// row per affected product — without ranking, a Win7 operator sees KBs for
// Vista/Server 2008/Itanium first. Best match first; ties keep MSRC order.
export function rankKbsForDevice(
  articles: KbArticle[],
  device: { os?: string; osVersion?: string; osBuild?: string; arch?: string } | null
): { ranked: KbArticle[]; bestKb: string | null } {
  if (!articles.length) return { ranked: articles, bestKb: null };
  if (!device) return { ranked: articles, bestKb: null };
  const arch = String(device.arch || "").toLowerCase();
  const wantX64 = arch.includes("64"); // x86_64/x64/arm64 — MSRC uses "x64-based"
  const wantX86 = arch.includes("x86") && !arch.includes("64");
  const osVer = String(device.osVersion || "").toLowerCase();
  const devOs = String(device.os || "").toLowerCase();
  const build = String(device.osBuild || "");
  const win7Family = /windows (7|server 2008 r2)/.test(osVer) || build === "7601";
  const win10Family = /windows (10|11|server 2016|server 2019|server 2022)/.test(osVer) || /^\d{4,5}$/.test(build); // Win10 builds are 5 digits (10240+)
  // Win10/11 release (1507/1607/.../22H2) from the build number — MSRC product
  // strings carry the release ("Windows 10 Version 1607"), so scoring it is
  // what separates 1507 from 22H2 within the same family.
  const WIN10_RELEASE_BY_BUILD: Record<string, string> = {
    "10240": "1507", "10586": "1511", "14393": "1607", "15063": "1703",
    "16299": "1709", "17134": "1803", "17763": "1809", "18362": "1903",
    "18363": "1909", "19041": "2004", "19042": "20H2", "19043": "21H1",
    "19044": "21H2", "19045": "22H2", "22000": "21H2", "22621": "22H2",
    "22631": "23H2", "26100": "24H2",
  };
  const win10Release = WIN10_RELEASE_BY_BUILD[build] || "";
  // Kernel 6.1 is shared by Win7 (client) and Server 2008 R2, and `ver` output
  // is identical on both — the inventory alone cannot disambiguate. Unless the
  // device EXPLICITLY reports a server OS, prefer client editions (the vast
  // majority of managed fleet devices are workstations; a mis-ranked server
  // KB simply fails "not applicable" while a client KB on a server would too).
  const isServerDevice = /server/.test(osVer) || /server/.test(devOs);
  // Host generation: a bare build number >= 22000 is Windows 11 even when the
  // inventory OS string just says "Windows". hostKnownWindows gates the
  // Win11-row demotion so it also applies when the inventory is too vague to
  // prove Win10 (e.g. missing build) — a Windows host that isn't Win11 still
  // can't install Win11 packages.
  const hostKnownWindows = /windows/.test(osVer) || /windows/.test(devOs);
  const hostIsWin11 = hostKnownWindows && (/windows 11/.test(osVer) || /windows 11/.test(devOs) || Number(build) >= 22000);
  const isArmHost = arch.includes("arm");
  const isX64Host = wantX64 && !isArmHost;

  // Hard mismatch: returns true when the product can NEVER install on this
  // host. Hard mismatches score -200 (match "other", hidden by default but
  // one toggle away) instead of leaking into "family" via partial bonuses.
  // Previously Win11/Server/wrong-release/x86 rows all showed by default on
  // a Win10 host (e.g. 9 of 17 "compatible" for a 1507 host) — the modal's
  // primary list must hold only deployable candidates.
  const hardMismatch = (p: string): boolean => {
    const isServerProduct = /server/.test(p);
    const isWin11Product = /windows 11/.test(p);
    const isWin10Product = /windows 10/.test(p);
    const isExplicitClientProduct = /windows (10|11|7|8|vista|xp)|windows rt/.test(p);
    // OS generation: Win11 packages never apply to a Windows host that isn't
    // Win11, and vice versa.
    if (hostKnownWindows && !hostIsWin11 && isWin11Product) return true;
    if (hostIsWin11 && isWin10Product) return true;
    // Server/client edition: explicit cross-edition rows never apply.
    // (Unattributed products keep soft scoring — without a signal we can't judge.)
    if (!isServerDevice && isServerProduct) return true;
    if (isServerDevice && !isServerProduct && isExplicitClientProduct) return true;
    // Legacy client generations: Win7/8/8.1/RT/Vista/XP rows never apply to
    // a modern (Win10/11) host, and Win10/11 rows never apply to a Win7 host.
    // (Previously these survived on arch points alone and cluttered the
    // default list — e.g. Win8.1 rows on a Win10 1507 host.)
    if ((win10Family || hostIsWin11) && !isServerDevice && /windows (7|8\.1|8\b|rt|vista|xp)\b/.test(p)) return true;
    if (win7Family && !isServerDevice && /windows (10|11|8\.1|8\b|rt|vista|xp)\b/.test(p)) return true;
    // Release inside the generation (only when the host build maps to a known
    // release — otherwise we can't judge and keep soft scoring).
    if (win10Release) {
      // Case-insensitive: products are lowercased but release keys ("22H2")
      // are not — a case-sensitive match silently never fires (latent bug:
      // the old +60 release bonus below never applied to versioned rows).
      const relEsc = win10Release.replace(/[.+*]/g, "\\$&");
      const namesThisRelease = new RegExp(`version ${relEsc}\\b`, "i").test(p);
      const namesAnyRelease = /version \d{2}h\d|version \d{4}/.test(p);
      if (namesAnyRelease && !namesThisRelease) return true;
      // Bare "Windows 10/11 for ..." products are the Gold release (1507 /
      // 21H2 respectively) — wrong on any other known release.
      if (!namesAnyRelease) {
        if (/windows 10 for/.test(p) && win10Release !== "1507") return true;
        if (hostIsWin11 && /windows 11 for/.test(p) && win10Release !== "21H2") return true;
      }
    }
    // Architecture: an explicitly foreign-arch package never installs.
    if (isX64Host && /arm|itanium/.test(p)) return true;
    if (isX64Host && /x86|32-bit/.test(p) && !/x64|64-bit/.test(p)) return true;
    if (wantX86 && /x64/.test(p)) return true;
    if (isArmHost && /x64-based/.test(p) && !/arm/.test(p)) return true;
    return false;
  };

  const scoreOf = (a: KbArticle): number => {
    const p = String(a.product || "").toLowerCase();
    if (!p) return 0;
    if (hardMismatch(p)) return -200;
    const isServerProduct = /server/.test(p);
    let s = 0;
    if (isServerDevice && isServerProduct) s += 20;
    // Family match dominates: KBs for another Windows generation are noise.
    if (win7Family && /windows 7|server 2008 r2/.test(p)) s += 100;
    if (win10Family && /windows 10|windows 11|server 201[69]|server 2022/.test(p)) s += 100;
    if (!win7Family && !win10Family && /windows (vista|xp)/.test(p)) s -= 40;
    // Release match inside the family (e.g. "Version 1607" == 1607). The bare
    // "Windows 10 for x64-based Systems" product IS release 1507/Gold (and
    // bare "Windows 11 for ..." IS 21H2) — exact release makes "recommended".
    if (win10Release) {
      const relEsc = win10Release.replace(/[.+*]/g, "\\$&");
      if (new RegExp(`version ${relEsc}\\b`, "i").test(p)) s += 60;
      if (win10Release === "1507" && /windows 10 for/.test(p) && !/version \d/.test(p)) s += 60;
      if (hostIsWin11 && win10Release === "21H2" && /windows 11 for/.test(p) && !/version \d/.test(p)) s += 60;
    }
    // Service-pack hint.
    if (/service pack 1|sp1/.test(p) && (win7Family || build === "7601")) s += 10;
    // Arch match: a 64-bit host should not install the x86 package.
    if (wantX64 && /x64|64-bit/.test(p)) s += 50;
    if (wantX86 && /x86|32-bit/.test(p) && !/64/.test(p)) s += 50;
    return s;
  };

  // Group by KB: a KB can serve several products — rank by its
  // best-matching product and keep all product labels for the UI.
  const byKb = new Map<string, { article: KbArticle; score: number; products: string[] }>();
  for (const a of articles) {
    const score = scoreOf(a);
    const cur = byKb.get(a.kb);
    if (!cur) {
      byKb.set(a.kb, { article: { ...a }, score, products: a.product ? [a.product] : [] });
    } else {
      cur.products.push(a.product || "");
      if (score > cur.score) {
        cur.score = score;
        cur.article = { ...a };
      }
    }
  }
  const merged = [...byKb.values()].map((v) => ({
    ...v.article,
    product: v.article.product || (v.products.find(Boolean) || undefined),
    products: v.products.filter(Boolean),
    _score: v.score,
    match: (v.score >= 150 ? "best" : v.score > 0 ? "family" : "other") as KbArticle["match"],
  }));
  merged.sort((a, b) => (b as any)._score - (a as any)._score);
  const ranked = merged.map(({ _score, ...rest }) => rest as KbArticle);
  const best = ranked.find((a) => (a as any).match === "best");
  return { ranked, bestKb: best ? best.kb : null };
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
