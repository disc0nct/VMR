/**
 * THE canonical audit hash-chain payload + verifier.
 *
 * ONE derivation, three consumers:
 *   - src/modules/audit/routes.ts      (GET /api/v1/audit/verify, the windowed
 *                                       list check, and the append path's hash)
 *   - scripts/chain-check.ts            (the operator post-restore integrity gate)
 *   - tests/chain-check.contract.test.ts (the regression that keeps the gate
 *                                       fail-closed)
 *
 * Why a lib and not a copy inside the script: scripts/chain-check.ts used to
 * carry its OWN `chainPayload` and merely PRINTED a mismatch count. Two
 * implementations of the same integrity rule is the defect this file removes —
 * a script that verifies something subtly different from the server is worse
 * than no gate at all. The verifier lives here, dependency-free (node:crypto
 * only), so both the Express route and the standalone script import the exact
 * same code with no side effects.
 *
 * The verifier is strict about BOTH halves of the chain:
 *   1. content  — sha256 over the canonical payload must equal `hashChain`
 *   2. link     — the row's PERSISTED `prevHash` must equal the `hashChain` of
 *                 the row that precedes it in chain order
 * Half 2 is what a link-field-only edit (a rewrite of `prevHash` with the
 * content and the hash left alone) used to walk straight past: the recompute
 * feeds the *previous row's hash* into the payload, so editing the stored link
 * column changed nothing the recompute looked at.
 */
import crypto from 'node:crypto';

/** Chain version stamped on new appends (mirrored in PlatformSetting). */
export const AUDIT_CHAIN_VERSION = '2';

/** The link value the first row in the chain must carry. */
export const CHAIN_GENESIS = 'genesis';

/** Canonical payload used BOTH when appending and verifying. */
export function chainPayload(e: any, prev: string): string {
  return JSON.stringify({
    id: e.id, tenantId: e.tenantId, actorId: e.actorId, action: e.action,
    targetType: e.targetType, targetId: e.targetId,
    beforeJson: e.beforeJson ?? null, afterJson: e.afterJson ?? null,
    createdAt: e.createdAt, prevHash: prev,
  });
}

// Legacy payload shapes: pre-v2 appends hashed with undefined-vs-null
// inconsistencies (e.g. `targetId: event.targetId` with NO `|| null` —
// JSON.stringify DROPS undefined keys, so the stored hash covers a payload
// without the key, while the row reads back with targetId NULL). Trying the
// alternate shapes reproduces the original bytes without rewriting history.
// A genuine content tamper matches NO shape (content differs in all of them).
export function chainPayloadVariants(e: any, prev: string): string[] {
  const canonical = chainPayload(e, prev);
  const fill = (v: any) => (v ?? null);
  const filled = JSON.stringify({
    id: fill(e.id), tenantId: fill(e.tenantId), actorId: fill(e.actorId), action: fill(e.action),
    targetType: fill(e.targetType), targetId: fill(e.targetId),
    beforeJson: e.beforeJson ?? null, afterJson: e.afterJson ?? null,
    createdAt: e.createdAt, prevHash: prev,
  });
  // Drop-variant: omit null/undefined scalar IDENTITY keys (legacy
  // undefined-drop). beforeJson/afterJson stay as-is (null-included):
  // appends have always null-filled those, only targetId-style scalars were
  // historically unguarded — dropping a null beforeJson would reproduce a
  // shape no writer ever produced and risk false-accepting tamper-adjacent
  // rows, so it is deliberately NOT tried.
  const dropped: any = {
    id: e.id, tenantId: e.tenantId, actorId: e.actorId, action: e.action,
    targetType: e.targetType, targetId: e.targetId,
    beforeJson: e.beforeJson ?? null, afterJson: e.afterJson ?? null,
    createdAt: e.createdAt, prevHash: prev,
  };
  for (const k of ['id', 'tenantId', 'actorId', 'action', 'targetType', 'targetId']) {
    if (dropped[k] == null) delete dropped[k];
  }
  return [canonical, JSON.stringify(dropped), filled];
}

/**
 * 'canonical' | 'legacy' (intact, pre-v2 row) | null (tamper).
 *
 * Version-aware: v2-canonical payload first; on mismatch a legacy variant is
 * tried before declaring tamper. Returns null ONLY when no known payload shape
 * reproduces the stored hash.
 */
export function eventMatches(e: any, prev: string): 'canonical' | 'legacy' | null {
  const [canonical, ...alts] = chainPayloadVariants(e, prev);
  const h = crypto.createHash('sha256').update(canonical).digest('hex');
  if (h === e.hashChain) return 'canonical';
  for (const alt of alts) {
    const lh = crypto.createHash('sha256').update(alt).digest('hex');
    if (lh === e.hashChain) return 'legacy';
  }
  return null;
}

/** Chain order: createdAt asc with the id tie-break the append path uses. */
export function sortedChain<T>(events: T[]): T[] {
  return [...events].sort((a: any, b: any) => {
    const d = new Date(a.createdAt).getTime() - new Date(b.createdAt).getTime();
    return d !== 0 ? d : String(a.id).localeCompare(String(b.id));
  });
}

export type ChainFinding = {
  id: string;
  action: string;
  /** short hash the row stores */
  stored: string;
  /** short hash the verifier recomputed / link the row claims to follow */
  expected: string;
  detail: string;
};

export type ChainReport = {
  /** true only when there is no mismatch AND no link break */
  valid: boolean;
  /** rows that only reproduce a pre-v2 payload shape (intact, never a rewrite) */
  legacyTolerated: number;
  /** rows whose recomputed hash != stored hashChain */
  mismatches: ChainFinding[];
  /** rows whose PERSISTED prevHash != the preceding row's hashChain */
  linkBreaks: ChainFinding[];
};

/**
 * Full-chain verification with a report. `events` must already be in chain
 * shape: JSON columns PARSED (sqlite stores them as text — lib/db.ts
 * `parseJsonField`) and `createdAt` as the ISO string the append path hashed.
 * Callers that read rows straight from Prisma MUST map them first; the windowed
 * check in the audit route and both call sites here do exactly that.
 */
export function verifyChainReport(events: any[]): ChainReport {
  const sorted = sortedChain(events || []);
  const mismatches: ChainFinding[] = [];
  const linkBreaks: ChainFinding[] = [];
  let legacyTolerated = 0;
  let prev = CHAIN_GENESIS;
  for (const e of sorted) {
    // Link check FIRST and independent of the recompute: a stored `prevHash`
    // that does not name the row actually before this one is a broken chain
    // even when every hash still reproduces. A NULL link is a break too —
    // every writer stamps it and the one-time legacy migration fills the
    // historical NULLs, so a NULL here is an unfilled (or edited) row.
    const storedLink = e?.prevHash;
    if (storedLink == null || storedLink !== prev) {
      linkBreaks.push({
        id: String(e?.id ?? ''),
        action: String(e?.action ?? ''),
        stored: storedLink == null ? 'NULL' : String(storedLink).slice(0, 12),
        expected: String(prev).slice(0, 12),
        detail: storedLink == null
          ? 'stored prevHash is NULL (unfilled or removed link)'
          : 'stored prevHash does not name the preceding row',
      });
    }
    const m = eventMatches(e, prev);
    if (!m) {
      mismatches.push({
        id: String(e?.id ?? ''),
        action: String(e?.action ?? ''),
        stored: String(e?.hashChain ?? '').slice(0, 12),
        expected: '[recomputed]',
        detail: 'recomputed sha256 does not reproduce hashChain',
      });
    } else if (m === 'legacy') {
      legacyTolerated++;
    }
    prev = e.hashChain == null ? prev : e.hashChain;
  }
  return { valid: mismatches.length === 0 && linkBreaks.length === 0, legacyTolerated, mismatches, linkBreaks };
}

/**
 * Detailed verdict: valid + how many rows only matched the legacy shape.
 * legacyTolerated > 0 means "intact, but N pre-v2 rows" — never a rewrite,
 * never silent: the count is surfaced by GET /verify.
 */
export function verifyChainDetailed(events: any[]): { valid: boolean; legacyTolerated: number } {
  const r = verifyChainReport(events);
  return { valid: r.valid, legacyTolerated: r.legacyTolerated };
}

export function verifyChain(events: any[]): boolean {
  return verifyChainReport(events).valid;
}

/**
 * WINDOWED chain verification for paginated pages (audit fix 2b): recomputes
 * sha256 over ONLY the returned page in chronological order, anchoring at the
 * page's OLDEST event's stored prevHash (the link back to the preceding global
 * event is trusted, not recomputed — that row is outside the window).
 * Detects tampering within the window and any break in the sealed links
 * between page rows. This is NOT a full-chain check: tampering of events
 * before/after the page window is out of scope here, and the per-row link
 * check is deliberately NOT applied — a page is not a chain, its first row's
 * link points outside the window. Full-chain verification (with link checks)
 * is `verifyChainReport` / GET /api/v1/audit/verify / scripts/chain-check.ts.
 */
export function verifyChainWindow(events: any[]): boolean {
  if (!events.length) return true;
  const sorted = sortedChain(events);
  let prev: string = sorted[0].prevHash || CHAIN_GENESIS;
  for (const e of sorted) {
    // Tolerant like the full-chain verifier: pre-v2 rows match the legacy
    // shape instead of failing the window as false tamper.
    if (!eventMatches(e, prev)) return false;
    prev = e.hashChain;
  }
  return true;
}
