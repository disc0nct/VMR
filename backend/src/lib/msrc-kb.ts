/**
 * Round-6: MSRC CVE->KB auto-close primitives.
 *
 * The Win7/8-era catalog rows carry fixedVersion '*' (NVD has no version data
 * for EOL families), so matchesWindowsPatch flags them forever - ~1,362 of the
 * Win7 host's 2,338 windows-os findings are already fixed by installed
 * rollups. MSRC's Security Update Guide (already used by intel/kb-lookup)
 * gives the per-CVE KB articles; the agent reports installed KBs (Software
 * vendor 'windows-kb' rows from wmic qfe / Get-HotFix / CBS packages).
 * This module holds the PURE mapping/coverage logic; the msrc-refresh worker
 * persists Patch rows (source 'msrc', fixedVersion 'KB<digits>') and
 * evaluateWindowsOs consults them through kbCoversFinding.
 */

const WIN10_RELEASE_BY_BUILD: Record<string, string> = {
  '10240': '1507', '10586': '1511', '14393': '1607', '15063': '1703', '16299': '1709',
  '17134': '1803', '17763': '1809', '18362': '1903', '18363': '1909', '19041': '2004',
  '19042': '20H2', '19043': '21H1', '19044': '21H2', '19045': '22H2',
};

/**
 * MSRC product display name -> catalog CPE-family token (as produced by
 * windowsCpe: windows_7, windows_10_1507, windows_11_23h2, windows_server_2019...).
 * Returns null when the product is not a Windows OS family we evaluate
 * (Office, Edge, RT, tools) or the release cannot be placed.
 */
export function msrcFamilyForProduct(product: string): string | null {
  // MSRC names arrive with packaging noise: "Windows 7 for x64-based Systems
  // Service Pack 1", "Windows Server 2008 R2 (Server Core installation)".
  // Strip parentheticals/arch/SP suffixes before matching the core name.
  let p = String(product || '').trim();
  p = p.replace(/\([^)]*\)/g, ' ');
  p = p.replace(/\b(for x64|for x86|for 32-bit|for 64-bit|based systems|service pack\s*\d*|server core installation|edition)\b/gi, ' ');
  p = p.replace(/[-\s]+/g, ' ').trim(); // collapse leftover separator hyphens ("x64-based" -> "-based")
  if (/^windows\s*7$/i.test(p)) return 'windows_7';
  if (/^windows\s*8\.1$/i.test(p)) return 'windows_8.1';
  if (/^windows\s*8$/i.test(p)) return 'windows_8';
  if (/^windows\s*vista$/i.test(p)) return 'windows_vista';
  // Server 2008 R2 shares the Win7 kernel (6.1) and the windows_7 catalog rows.
  if (/^windows\s*server\s*2008(\s*r2)?$/i.test(p)) return /r2/i.test(p) ? 'windows_7' : 'windows_vista';
  if (/^windows\s*server\s*2012\s*r2$/i.test(p)) return 'windows_server_2012r2';
  if (/^windows\s*server\s*2012$/i.test(p)) return 'windows_server_2012';
  if (/^windows\s*server\s*2016$/i.test(p)) return 'windows_server_2016';
  if (/^windows\s*server\s*2019$/i.test(p)) return 'windows_server_2019';
  if (/^windows\s*server\s*2022$/i.test(p)) return 'windows_server_2022';
  if (/^windows\s*server\s*(version\s*)?(2004|20H2|21H2|23H2|24H2|25H2)$/i.test(p)) {
    const rel = p.replace(/^.*\s(\d{4}H\d|\d{2}H\d)$/i, '$1').toUpperCase();
    return `windows_server_${rel}`.toLowerCase();
  }
  let m = /^windows\s*10\s*(?:version\s*)?(?:1507|1511|1607|1703|1709|1803|1809|1903|1909|2004|20H2|21H1|21H2|22H2)$/i.exec(p);
  if (m) {
    const rel = p.replace(/^windows\s*10\s*(?:version\s*)?/i, '').toUpperCase();
    const norm = /^\d{4}$/.test(rel) ? rel : rel; // '1507'...'22H2'
    return `windows_10_${norm.toLowerCase()}`;
  }
  m = /^windows\s*10\s*version\s*(\d{5})$/i.exec(p);
  if (m && WIN10_RELEASE_BY_BUILD[m[1]]) return `windows_10_${WIN10_RELEASE_BY_BUILD[m[1]].toLowerCase()}`;
  if (/^windows\s*10\s*initial\s*release$/i.test(p)) return 'windows_10_1507';
  m = /^windows\s*11\s*(?:version\s*)?(21H2|22H2|23H2|24H2|25H2)$/i.exec(p);
  if (m) return `windows_11_${m[1].toLowerCase()}`;
  m = /^windows\s*11\s*version\s*(2\d{4})$/i.exec(p); // build-number form (22621 etc.)
  if (m) {
    const map: Record<string, string> = { '22000': '21h2', '22621': '22h2', '22631': '23h2', '26100': '24h2', '26200': '25h2' };
    const rel = map[m[1]];
    return rel ? `windows_11_${rel}` : null;
  }
  return null;
}

/** Normalize the device's windows-kb Software rows to a KB-digit set. */
export function kbNamesFromInstalledSoftware(rows: Array<{ name?: string | null; vendor?: string | null }>): Set<string> {
  const out = new Set<string>();
  for (const r of rows || []) {
    if (String(r?.vendor || '').toLowerCase() !== 'windows-kb') continue;
    const m = /^(?:KB)?(\d{5,8})$/i.exec(String(r?.name || '').trim());
    if (m) out.add(m[1]);
  }
  return out;
}

/**
 * Coverage rule: a CVE whose MSRC-mapped fix KBs intersect the installed set
 * is NOT actionable on this host - the fix is in. Conservative in both
 * directions: no mapped KBs, or no intersection -> not covered.
 */
export function kbCoversFinding(mappedKbDigits: string[], installed: Set<string>): boolean {
  if (!mappedKbDigits?.length || !installed?.size) return false;
  return mappedKbDigits.some((k) => installed.has(String(k).replace(/^KB/i, '')));
}
