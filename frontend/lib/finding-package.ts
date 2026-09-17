/**
 * Frontend mirror of backend/src/lib/finding-package.ts — ONE package identity
 * chain for the Package column, the remediate-action params, and the detail
 * panel (production readiness 2026-09-15). Keep in sync with the backend
 * version; ASCII-only strings per the repo's source rule.
 */

export interface DeviceFallback {
  os?: string | null;
  osBuild?: string | null;
}

const WIN10_RELEASES = new Set(["1507", "1511", "1607", "1703", "1709", "1803", "1809", "1903", "1909", "2004", "20H2", "21H1", "21H2"]);
const WIN11_RELEASES = new Set(["23H2", "24H2", "25H2"]);
const CLASSIC = new Set(["vista", "7", "8", "8.1"]);

function buildFamily(build: number): string | null {
  if (build >= 6000 && build <= 6003) return "Vista";
  if (build >= 7600 && build <= 7603) return "7";
  if (build >= 9200 && build < 9600) return "8";
  if (build >= 9600 && build < 10000) return "8.1";
  if (build >= 10240 && build <= 19045) return "10";
  if (build >= 22000) return "11";
  return null;
}

export function osPackageLabel(os: any): string {
  const product = String(os?.product || "").toLowerCase();
  const release = String(os?.release || "").trim();
  const fullBuild = String(os?.fullBuild || "").trim();
  const parts = fullBuild.split(".");
  const build = parts.length >= 3 ? parts[2] : fullBuild || "";
  const buildNum = parseInt(build, 10);
  const suffix = build ? ` (${build})` : " (OS)";
  if (product === "windows-server") {
    return release ? `Windows Server ${release}${suffix}` : build ? `Windows Server ${build} (OS)` : "Windows Server (OS)";
  }
  if (!release) return build ? `Windows ${build} (OS)` : "Windows (OS)";
  const rel = release.toLowerCase();
  if (CLASSIC.has(rel)) return `Windows ${release}${suffix}`;
  if (WIN11_RELEASES.has(rel)) return `Windows 11 ${release}${suffix}`;
  if (WIN10_RELEASES.has(rel)) return `Windows 10 ${release}${suffix}`;
  if (rel === "22h2") {
    const fam = Number.isFinite(buildNum) ? buildFamily(buildNum) : null;
    return `Windows ${fam || "10"} ${release}${suffix}`;
  }
  if (rel === "10" || rel === "11") return `Windows ${release}${suffix}`;
  const fam = Number.isFinite(buildNum) ? buildFamily(buildNum) : null;
  if (fam) return `Windows ${fam} ${release}${suffix}`;
  return `Windows ${release}${suffix}`;
}

export function eolPackageLabel(product?: unknown, cycle?: unknown, device?: DeviceFallback): string {
  const p = String(product || "").toLowerCase();
  const c = String(cycle || "").trim();
  if (p.startsWith("windows-server")) return c ? `Microsoft Windows Server ${c} (OS)` : "Windows Server (OS)";
  if (p === "windows") return c ? `Microsoft Windows ${c} (OS)` : "Windows (OS)";
  if (p) return c ? `${p.charAt(0).toUpperCase() + p.slice(1)} ${c} (OS)` : `${p} (OS)`;
  if (device?.os) return `${device.os}${device.osBuild ? " " + device.osBuild : ""} (OS)`.trim();
  return "OS end-of-life";
}

/** First non-blank identity, or "" when genuinely unknown. */
export function deriveFindingPackage(raw: any, device?: DeviceFallback): string {
  let ev: any = raw;
  if (typeof ev === "string") {
    try { ev = JSON.parse(ev); } catch { return ""; }
  }
  if (!ev || typeof ev !== "object") return "";
  const s = (v: any) => String(v ?? "").trim();
  const from = (e: any): string => {
    if (!e || typeof e !== "object") return "";
    const sw = e.software && typeof e.software === "object" ? s(e.software.name) : "";
    if (sw) return sw;
    if (s(e.pkg)) return s(e.pkg);
    if (s(e.package)) return s(e.package);
    if (e.os && typeof e.os === "object") return osPackageLabel(e.os);
    if (e.lifecycle && typeof e.lifecycle === "object") return eolPackageLabel(e.lifecycle.product, e.lifecycle.cycle, device);
    return "";
  };
  const top = from(ev);
  if (top) return top;
  const prior = from(ev.priorEvidence);
  if (prior) return prior;
  const target = s(ev.target);
  if (target && !["/", ".", "\\"].includes(target)) return target;
  return "";
}

/** Display cell: derived identity or the em-dash placeholder.
 *
 * CONTRACT (round-6, frontend-owned mirror): this function owns the ONLY
 * sanctioned display derivation. Backend readers of finding evidence must
 * use derivePackage() (backend/src/lib/finding-package.ts) — never restate
 * the software > pkg > package > os > lifecycle > priorEvidence > target
 * ||-chain inline. Inline chains drift (the 2026-09-15 prod bug rendered an
 * EMPTY cell when trivy sent pkg:""); the single derivation cannot.
 * Blank/unknown identity renders "—", never "".
 */
export function pkgCell(f: any, device?: DeviceFallback): string {
  return deriveFindingPackage(f?.evidenceJson, device) || "—";
}

/**
 * First installable fixed version: trivy fixed lists like "2.0.6, 1.26.17"
 * are not installable as-is (only the first entry pins), and the "None"
 * sentinel means no pinned fix is known. Mirrors backend firstFixed()
 * (backend/src/lib/finding-package.ts) — keep the two in step.
 *
 * Canonical name is `firstFixed` (matches the backend stream's alias);
 * `firstFixedVersion` remains as a deprecated alias for older call sites.
 */
export function firstFixed(raw: unknown): string {
  const first = String(raw ?? "").split(",")[0].trim();
  return !first || /^none$/i.test(first) ? "latest" : first;
}

/** @deprecated Use {@link firstFixed} (canonical backend-mirror name). */
export const firstFixedVersion = firstFixed;

/**
 * Package name for ACTION payloads (remediate/create-task params): REAL
 * installable packages only - unlike the display derivation, never falls back
 * to OS/EOL labels or lockfile targets (a pkg_update for "poetry.lock" or
 * "Windows 7 (7601)" is a doomed task; round-5 QA P2-5).
 */
export function derivePackageForAction(raw: any): string {
  let ev: any = raw;
  if (typeof ev === "string") { try { ev = JSON.parse(ev); } catch { return ""; } }
  if (!ev || typeof ev !== "object") return "";
  const s = (v: any) => String(v ?? "").trim();
  const sw = ev.software && typeof ev.software === "object" ? s(ev.software.name) : "";
  if (sw) return sw;
  const rawPkg = s(ev.pkg);
  if (rawPkg && rawPkg !== s(ev.target) && !ev.os && !ev.lifecycle) return rawPkg;
  if (s(ev.package)) return s(ev.package);
  const prior = ev.priorEvidence && typeof ev.priorEvidence === "object"
    ? s(ev.priorEvidence.software?.name) || s(ev.priorEvidence.pkg)
    : "";
  return prior;
}
