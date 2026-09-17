/**
 * Round-6 pg-parity: structured, dialect-safe index fields for finding
 * evidence and task params.
 *
 * The JSON-ish columns (Finding.evidenceJson, RemediationTask.paramsJson,
 * Policy.configJson, ...) are String on sqlite and Json on postgres, so
 * Prisma `contains` (substring LIKE) only works on sqlite - on pg it becomes
 * JSONB containment and silently matches nothing. Every structured predicate
 * that used to grep the raw JSON now runs against these indexed columns,
 * populated at write time and backfilled by scripts/round6-denormalize.ts.
 * The lock test src/lib/pg-parity.test.ts keeps production code clean.
 */
import { deriveFindingPackage } from './finding-package.js';

export type EvidenceKind = 'trivy' | 'correlation' | 'windows-os' | 'eol' | null;

function asObject(raw: unknown): any {
  if (raw && typeof raw === 'object') return raw;
  if (typeof raw === 'string') { try { return JSON.parse(raw); } catch { return null; } }
  return null;
}

/** Which discovery path produced this evidence. Priority: os/lifecycle
 * markers first (they survive resolver rewrites that keep scanner keys). */
export function classifyFindingEvidence(raw: unknown): EvidenceKind {
  const ev = asObject(raw);
  if (!ev || typeof ev !== 'object') return null;
  if (ev.os && typeof ev.os === 'object') return 'windows-os';
  if (ev.lifecycle && typeof ev.lifecycle === 'object') return 'eol';
  if (ev.scanner === 'trivy') return 'trivy';
  if (ev.matchedAlias === true || ev.software) return 'correlation';
  return null;
}

/** KB number (digits only) harvested from kb-named evidence fields ONLY - a
 * bare digit run inside versions/builds is never a KB. Within a kb-named
 * field, the KB may be embedded in prose ("KB5040442 installed", "see
 * KB 5040442") — match the KB-prefixed form anywhere in the value, else the
 * whole value when it is exactly a KB-ish number. Also unifies with the
 * agent windows-kb inventory source: Software rows (vendor 'windows-kb',
 * name 'KB5040442'/'5040442') surfaced in evidence as {software:{vendor,
 * name}} or a literal `windows-kb` key are harvested the same way. */
export function extractEvidenceKb(raw: unknown): string {
  const ev = asObject(raw);
  if (!ev || typeof ev !== 'object') return '';
  const out: string[] = [];
  const kbFromText = (s: string): string | null => {
    const em = String(s).match(/(?:^|[^\dA-Za-z])KB[-\s]?(\d{5,8})(?![\d])/i);
    if (em) return em[1];
    const m = String(s).trim().match(/^(?:KB)?(\d{5,8})$/i);
    return m ? m[1] : null;
  };
  const visit = (obj: any, key?: string) => {
    if (!obj || out.length) return;
    if (typeof obj === 'string' && key && (/kb/i.test(key) || key === 'windows-kb' || key === 'windowsKb')) {
      const hit = kbFromText(obj);
      if (hit) { out.push(hit); return; }
    }
    if (typeof obj === 'number' && key && /kb/i.test(key)) { out.push(String(obj)); return; }
    if (obj && typeof obj === 'object' && !Array.isArray(obj)) {
      // windows-kb software shape: {vendor:'windows-kb', name:'KB1234567'}
      const vendor = String((obj as any).vendor || '').toLowerCase();
      const name = String((obj as any).name || '');
      if (vendor === 'windows-kb' && name) {
        const hit = kbFromText(name);
        if (hit) { out.push(hit); return; }
      }
    }
    if (typeof obj === 'object') for (const k of Object.keys(obj)) visit(obj[k], k);
  };
  visit(ev);
  return out[0] || '';
}

/** Display package identity for search equality (single derivation reused). */
export function evidencePkgOf(raw: unknown): string {
  const ev = asObject(raw);
  if (!ev) return '';
  try { return deriveFindingPackage(ev); } catch { return ''; }
}

export function taskIndexFields(rawParams: unknown): { targetCve: string | null; targetPkg: string | null } {
  const p = asObject(rawParams);
  let cve = p && typeof p.cve === 'string' ? p.cve.trim().toUpperCase() : '';
  let pkg = p && typeof p.pkg === 'string' ? p.pkg.trim() : (p && typeof p.name === 'string' ? String(p.name).trim() : '');
  // Loose prefix check only: fleet data includes real CVE-YYYY-NNNNN ids AND
  // synthetic integration ids (CVE-2099-XXX...) that share the prefix.
  if (!/^CVE-[A-Z0-9][A-Z0-9-]{3,}$/.test(cve)) cve = '';
  return {
    targetCve: cve ? cve.slice(0, 64) : null,
    targetPkg: pkg ? pkg.slice(0, 128) : null,
  };
}

/** Spread onto any finding create/update `data` whose evidenceJson changes -
 * keeps the index columns in lockstep with the evidence bag. */
export function findingIndexFields(evidence: unknown): { evidenceKind: string | null; evidencePkg: string | null; evidenceKb: string | null } {
  return {
    evidenceKind: classifyFindingEvidence(evidence),
    evidencePkg: evidencePkgOf(evidence) || null,
    evidenceKb: extractEvidenceKb(evidence) || null,
  };
}

/**
 * Version-NAMED kernel family packages (linux-headers-5.15.0-46-generic,
 * linux-image-6.2.0-39, linux-modules-extra-...). apt cannot upgrade a
 * version-pinned package to another package's version; the honest remediation
 * is REMOVING the superseded one (purge). Mirrored in agent (main.go
 * isKernelPinnedPkg) and frontend (format.ts isKernelPinnedName) - keep the
 * three in step when the family list changes. Meta packages
 * (linux-headers-generic) are NOT pinned.
 */
export function isKernelPinnedPkg(name: unknown): boolean {
  const s = String(name || '');
  if (!s.startsWith('linux-')) return false;
  // QA F7.2: HWE split names put the flavor BEFORE the family
  // ('linux-hwe-5.15-headers-5.15.0-46') - strip that segment first.
  let rest = s.slice(6);
  const hm = /^hwe-\d+\.\d+-(.*)$/.exec(rest);
  if (hm) rest = hm[1];
  return ['headers-', 'image-', 'modules-extra-', 'modules-'].some(
    (fam) => rest.startsWith(fam) && rest.length > fam.length && rest[fam.length] >= '0' && rest[fam.length] <= '9',
  );
}
