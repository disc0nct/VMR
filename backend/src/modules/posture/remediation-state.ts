// Posture remediation provenance and compare-and-set transitions. One
// derivation of the catalog pin shared by propose/approve/reject.
import { z } from 'zod';
import { hashPayloadShort } from '../../lib/hash.js';

// Stale-catalog guard: propose-time pins {catalogVersion, scriptSha} live in
// paramsJson (kept a string; parsed defensively). Approval recomputes the
// current pin and refuses when the catalog moved under a proposed change.
function storedCatalogPin(rem: any): { catalogVersion: string; scriptSha: string } | null {
  try {
    const p = typeof rem.paramsJson === 'string' ? JSON.parse(rem.paramsJson) : rem.paramsJson;
    if (!p || typeof p !== 'object') return null;
    if (p.catalogVersion === undefined || p.scriptSha === undefined) return null;
    return { catalogVersion: String(p.catalogVersion), scriptSha: String(p.scriptSha) };
  } catch { return null; }
}

async function currentCatalogPin(checkId: string): Promise<{ catalogVersion: string; scriptSha: string } | null> {
  try {
    const cat: any = await import('../../lib/posture-catalog.js');
    const entry = typeof cat.postureCatalogFor === 'function' ? cat.postureCatalogFor(checkId) : null;
    if (!entry) return null;
    const catalogVersion = String(cat.CATALOG_VERSION ?? '1');
    let sha = '';
    try {
      if (typeof cat.scriptSha === 'function') sha = String(cat.scriptSha(entry.script));
      else {
        const h: any = await import('../../lib/hash.js');
        sha = String(h.hashPayloadShort(entry.script));
      }
    } catch {
      try {
        const h: any = await import('../../lib/hash.js');
        sha = String(h.hashPayloadShort(entry.script));
      } catch { sha = ''; }
    }
    return { catalogVersion, scriptSha: sha };
  } catch { return null; }
}

/** BE-016: the raw resultJson text exactly as the DATABASE holds it. */
function rawResultJson(row: any): string | null {
  const raw = row?.resultJson;
  return typeof raw === 'string' ? raw : raw == null ? null : JSON.stringify(raw);
}

/**
 * BE-016: the two-person approval's COMPARE-AND-SET.
 *
 * PostureRemediation.resultJson is String on BOTH providers (allowlisted for
 * unguarded JSON.stringify in src/lib/pg-parity.test.ts), so this is a scalar
 * and a scalar equality predicate is portable. It is deliberately NOT a
 * `contains`: that compiles to JSONB containment on postgres and silently
 * matches nothing, which is the exact trap pg-parity exists to stop.
 *
 * The predicate is the value the decision was computed from, plus the status
 * the transition starts at. A second approver that read the same `proposed` row
 * and commits first makes this count 0, and a `count: 0` is REPORTED as a 409 -
 * never absorbed. The previous `update({ where: { id } })` carried no predicate
 * at all, so the loser overwrote the winner's vote with its own: a two-person
 * gate whose recorded first approver was whichever write landed last, and whose
 * quorum could be walked through by two simultaneous presses.
 *
 * Returns the committed row, or `null` when the CAS was lost.
 */
export async function casApprove(tx: any, rem: any, data: Record<string, unknown>): Promise<any | null> {
  const cas = await tx.postureRemediation.updateMany({
    where: { id: rem.id, status: 'proposed', resultJson: rawResultJson(rem) },
    data: data as any,
  });
  if (Number(cas?.count ?? 0) !== 1) return null;
  return tx.postureRemediation.findUnique({ where: { id: rem.id } });
}

// provenance alike: parsed defensively from paramsJson, null when absent.
function provenanceOf(row: any): { catalogVersion: string; scriptSha: string } | null {
  return storedCatalogPin(row);
}

export function withProvenance(row: any): any {
  return { ...row, provenance: provenanceOf(row) };
}

// Approval-time catalog comparison. Returns a 409 payload when the stored
// pin exists and disagrees with (or outlived) the current catalog, else
// null. Legacy rows without pins predate provenance: nothing to compare.
export async function catalogStaleConflict(rem: any): Promise<any | null> {
  const stored = storedCatalogPin(rem);
  if (!stored) return null;
  const current = await currentCatalogPin(rem.checkId);
  const msg = `Posture catalog changed since this remediation was proposed (stored v${stored.catalogVersion} vs current v${current ? current.catalogVersion : 'unknown'}) - re-propose to review the current script`;
  if (!current || stored.catalogVersion !== current.catalogVersion || stored.scriptSha !== current.scriptSha) {
    return { conflict: msg, error: msg, code: 'CATALOG_STALE', stored, current: current ?? { catalogVersion: null, scriptSha: null } };
  }
  return null;
}

export const createRemediationSchema = z.object({
  checkId: z.string().min(1).max(128),
});
