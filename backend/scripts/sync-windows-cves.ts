// CLI: fetch Windows CVEs from NVD CVE API 2.0 -> normalize -> KEV join -> upsert.
//
// Usage:
//   npm run intel:windows -- [--dry-run]
//   npx tsx scripts/sync-windows-cves.ts --dry-run
//
// --dry-run prints the same per-family + totals summary with zero writes.
// Exit non-zero with the failing family + reason on persistent fetch failure.
// Upserts are per-row idempotent (upsert-by-cveId, findFirst-then-create for
// patches), so a rerun after a failure never half-commits silently.
//
// Decision: only CVEs yielding >= 1 normalized row are upserted, so every
// windows Vulnerability row owns >= 1 windows Patch row (per-patch fixed
// versions live on Patch; Vulnerability.fixedVersion stays null, aliases
// untouched).
import "dotenv/config";
import { isDbAvailable, prisma } from "../src/lib/prisma.js";
import {
  classifyNvdSkips,
  fetchKevMap,
  fetchNvdPage,
  normalizeNvd,
} from "../src/modules/intel/nvd-windows.js";

// Concrete per-release CPE families (live-verified: wildcard-version cpeName
// queries such as windows_10:* return HTTP 404; concrete per-release CPEs
// return 200). Prefer `*` arch; the per-family loop below skips persistent
// per-family 404s with a warning (safety net, unchanged).
const WIN10_RELEASES = [
  "1507", "1511", "1607", "1703", "1709", "1803", "1809",
  "1903", "1909", "2004", "20H2", "21H1", "21H2", "22H2",
];
const WIN11_RELEASES = ["21H2", "22H2", "23H2", "24H2"];
const DASH_VERSION_FAMILIES = [
  "windows_7",
  "windows_8",
  "windows_8.1",
  "windows_server_2016",
  "windows_server_2019",
  "windows_server_2022",
  "windows_server_2025",
];
export const WINDOWS_CPE_FAMILIES: string[] = [
  ...WIN10_RELEASES.map((r) => `cpe:2.3:o:microsoft:windows_10:${r}:*:*:*:*:*:*:*`),
  ...WIN11_RELEASES.map((r) => `cpe:2.3:o:microsoft:windows_11:${r}:*:*:*:*:*:*:*`),
  ...DASH_VERSION_FAMILIES.map((p) => `cpe:2.3:o:microsoft:${p}:-:*:*:*:*:*:*:*`),
];

const PAGE_DELAY_MS = 6000;
const MAX_ATTEMPTS = 3;

export interface SyncTotals {
  vulnsUpserted: number;
  patchesUpserted: number;
  skippedNoFixed: number;
  skippedUnversioned: number;
  kevMarked: number;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

// Timestamp (ms epoch) of the last NVD request start; 0 = none yet.
let lastNvdRequestAt = 0;

async function paceNvdRequests(): Promise<void> {
  const wait = Math.max(0, PAGE_DELAY_MS - (Date.now() - lastNvdRequestAt));
  if (wait > 0) await sleep(wait);
  lastNvdRequestAt = Date.now();
}

function toDate(v: string | null | undefined): Date | null {
  if (!v) return null;
  const d = new Date(v);
  return Number.isNaN(d.getTime()) ? null : d;
}

async function fetchPageWithRetry(cpe: string, startIndex: number, apiKey?: string): Promise<any> {
  // Global NVD rate-limit pacing: minimum 6s between the START of any two
  // physical NVD requests (5 req/30s unauthenticated). The per-family
  // pagination sleep cannot cover the cross-family boundary (family N+1's
  // first request would otherwise fire immediately after family N's last one
  // and risk HTTP 429), so every attempt paces itself here. Pacing lives
  // INSIDE the loop (not at entry): paceNvdRequests() stamps lastNvdRequestAt
  // at each physical request start, so a retry that succeeds at T0+6s leaves
  // last=T0+6s and the next request correctly waits its full gap. This no-ops
  // when the caller/backoff already slept (elapsed >= 6s).
  let lastErr: unknown;
  for (let attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
    await paceNvdRequests();
    try {
      return await fetchNvdPage(cpe, startIndex, apiKey);
    } catch (e) {
      lastErr = e;
      if (attempt < MAX_ATTEMPTS) await sleep(PAGE_DELAY_MS * attempt);
    }
  }
  throw lastErr;
}

export async function syncWindowsCves(opts: { dryRun?: boolean } = {}): Promise<SyncTotals> {
  const dryRun = !!opts.dryRun;
  if (!dryRun && !(await isDbAvailable())) {
    throw new Error("DATABASE_URL not reachable — refusing sync (use --dry-run for a no-write preview)");
  }
  const apiKey = process.env.NVD_API_KEY || undefined;
  const kev = await fetchKevMap().catch((e) => {
    console.warn(`[intel:windows] KEV feed unavailable (${String(e).slice(0, 120)}) — continuing with kev=false`);
    return new Map<string, string | null>();
  });

  const totals: SyncTotals = {
    vulnsUpserted: 0,
    patchesUpserted: 0,
    skippedNoFixed: 0,
    skippedUnversioned: 0,
    kevMarked: 0,
  };
  const seenVulns = new Set<string>();
  const seenKev = new Set<string>();

  for (const family of WINDOWS_CPE_FAMILIES) {
    const fam = { rows: 0, patches: 0, noFixed: 0, unversioned: 0, kev: 0, cves: 0 };
    try {
      let startIndex = 0;
      let totalResults = Infinity;
      let firstPage = true;
      while (startIndex < totalResults) {
        if (!firstPage) await sleep(PAGE_DELAY_MS);
        firstPage = false;
        const page = await fetchPageWithRetry(family, startIndex, apiKey);
        totalResults = Number(page?.totalResults ?? 0);
        const items: any[] = page?.vulnerabilities ?? [];
        fam.cves += items.length;
        for (const item of items) {
          const cve = item?.cve;
          if (!cve) continue;
          const skips = classifyNvdSkips(cve);
          fam.noFixed += skips.noFixed;
          fam.unversioned += skips.unversioned;
          const rows = normalizeNvd(cve);
          if (!rows.length) continue;
          fam.rows += rows.length;
          const { cveId, cvss, description, advisoryUrl } = rows[0].vuln;
          const kevId = cveId.toUpperCase();
          const isKev = kev.has(kevId);
          const kevDueDate = toDate(kev.get(kevId) ?? null);
          if (isKev) fam.kev++;
          if (!dryRun) {
            const vuln = await prisma.vulnerability.upsert({
              where: { cveId },
              update: { cvss, kev: isKev, kevDueDate, description, advisoryUrl, fixedVersion: null },
              create: { cveId, cvss, kev: isKev, kevDueDate, description, advisoryUrl, fixedVersion: null },
            });
            for (const row of rows) {
              for (const p of row.patches) {
                const existing = await prisma.patch.findFirst({
                  where: { vulnerabilityId: vuln.id, os: p.os, pkg: p.pkg, fixedVersion: p.fixedVersion },
                });
                if (!existing) {
                  await prisma.patch.create({
                    data: { vulnerabilityId: vuln.id, os: p.os, pkg: p.pkg, fixedVersion: p.fixedVersion, source: "nvd" },
                  });
                  fam.patches++;
                }
              }
            }
          } else {
            fam.patches += rows.reduce((n, r) => n + r.patches.length, 0);
          }
          if (!seenVulns.has(cveId)) {
            seenVulns.add(cveId);
            totals.vulnsUpserted++;
            if (isKev) {
              seenKev.add(cveId);
              totals.kevMarked++;
            }
          }
        }
        startIndex += page?.resultsPerPage ?? items.length;
        if (!items.length) break;
      }
    } catch (e: any) {
      const reason = String(e?.message || e).slice(0, 200);
      if (/HTTP 404/.test(reason)) {
        console.warn(`[intel:windows] family ${family} unknown to NVD (404) — skipping family`);
        continue;
      }
      throw new Error(`family ${family} failed: ${reason}`);
    }
    totals.patchesUpserted += fam.patches;
    totals.skippedNoFixed += fam.noFixed;
    totals.skippedUnversioned += fam.unversioned;
    console.log(
      `[intel:windows]${dryRun ? " [dry-run]" : ""} ${family} cves=${fam.cves} rows=${fam.rows} patches=${fam.patches} noFixed=${fam.noFixed} unversioned=${fam.unversioned} kev=${fam.kev}`,
    );
  }
  console.log(
    `[intel:windows]${dryRun ? " [dry-run]" : ""} TOTALS vulnsUpserted=${totals.vulnsUpserted} patchesUpserted=${totals.patchesUpserted} skippedNoFixed=${totals.skippedNoFixed} skippedUnversioned=${totals.skippedUnversioned} kevMarked=${totals.kevMarked}`,
  );
  return totals;
}

const isMain = process.argv[1]?.replace(/\\/g, "/").endsWith("scripts/sync-windows-cves.ts");
if (isMain) {
  const dryRun = process.argv.includes("--dry-run");
  syncWindowsCves({ dryRun })
    .then(() => prisma.$disconnect())
    .catch(async (e) => {
      console.error("[intel:windows] failed:", e?.message || e);
      await prisma.$disconnect().catch(() => {});
      process.exit(1);
    });
}
