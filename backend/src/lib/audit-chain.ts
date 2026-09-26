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

/**
 * EXPLICIT performance budget for ONE full-chain verification (BE-001).
 *
 * The finding behind these two constants: `GET /api/v1/audit/verify`
 * recomputes the whole ledger on every request, and the only "budget" it had
 * was the 5 s Vitest default behind the two endpoint tests — so the cost
 * surfaced as an intermittent test timeout on a 106k-event ledger
 * (3,403 ms / 3,245 ms on the runs that passed) instead of as a measurable
 * number anyone could act on. A budget nobody reports is not a budget.
 *
 * `CHAIN_VERIFY_BUDGET_MS` is the hard ceiling for a single verification of
 * the whole table, whatever its size, and is reported by the endpoint as
 * `budgetMs` next to its own `durationMs`.
 *
 * `CHAIN_VERIFY_MAX_WORK_FACTOR` is the gate that actually bites, and it is
 * deliberately NOT expressed in milliseconds-per-event: a wall clock on a
 * shared CI runner says more about the runner than about the code, and the
 * improvement being protected is smaller than the spread between runners.
 * Instead it bounds the verification against the work an intact event REQUIRES
 * (one canonical payload serialization plus one sha256), measured in the same
 * process on the same fixture, so the machine's speed cancels out and only the
 * verifier's own choices remain.
 *
 * Measured with a real chained ledger in the exact shape the route hands the
 * verifier (parsed JSON columns, ISO-string createdAt, indexed chain order),
 * best of three:
 *
 *   events   pre-fix   post-fix   speedup   pre us/ev   post us/ev   serializations
 *    10,000     44 ms      22 ms    1.95x       4.37         2.24        3N -> N
 *    50,000    215 ms     108 ms    1.98x       4.29         2.16        3N -> N
 *   100,000    446 ms     219 ms    2.03x       4.46         2.19        3N -> N
 *   200,000    821 ms     439 ms    1.87x       4.11         2.19        3N -> N
 *
 * Per-event cost is flat across a 20x range of ledger sizes: the recomputation
 * is LINEAR. The "quadratic copy" in the original report is not reproducible
 * (see the scaling test in chain-budget.test.ts). What the pre-fix code did pay
 * was a constant 3x on serialization, because `eventMatches` built all three
 * payload shapes for every row and used one.
 *
 * Against the work the verifier owes the chain (one canonical payload + one
 * sha256 per event, measured in the same process on the same fixture, exactly
 * as the regression gate does), the same 50,000-event ledger measured:
 *   pre-fix  188 ms verification / 105 ms required = 1.79x
 *   reduced  116 ms verification / 107 ms required = 1.08x
 * A factor of 1.5 therefore fails the eager-variant implementation by ~1.19x
 * and leaves ~1.39x of headroom over the reduced one.
 */
export const CHAIN_VERIFY_BUDGET_MS = 15000;
export const CHAIN_VERIFY_MAX_WORK_FACTOR = 1.5;

/** Monotonic clock for the duration metadata (Node global, no import needed). */
function elapsedMsSince(startedAt: number): number {
  return performance.now() - startedAt;
}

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
//
// Split from `chainPayloadVariants` so the HOT path (`eventMatches`) can build
// them only after the canonical hash has missed. They used to be built for EVERY
// row, which cost three JSON serializations per event to use one of them:
// measured 10.3 us/event for all three shapes against 4.6 us/event for the
// canonical payload alone, i.e. the speculative work was ~2.3x the work the
// verifier actually needed, on every /audit/verify request and every chain-check.
function legacyPayloadVariants(e: any, prev: string): string[] {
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
  return [JSON.stringify(dropped), filled];
}

/** All known payload shapes, canonical first. Order is part of the contract. */
export function chainPayloadVariants(e: any, prev: string): string[] {
  return [chainPayload(e, prev), ...legacyPayloadVariants(e, prev)];
}

/**
 * 'canonical' | 'legacy' (intact, pre-v2 row) | null (tamper).
 *
 * Version-aware: v2-canonical payload first; on mismatch a legacy variant is
 * tried before declaring tamper. Returns null ONLY when no known payload shape
 * reproduces the stored hash.
 *
 * The legacy variants are built LAZILY (only after the canonical hash misses).
 * They are the tolerance mechanism, not a per-row tax: an intact v2 chain pays
 * exactly one serialization per event, and a chain that really does contain
 * pre-v2 rows still finds them.
 */
export function eventMatches(e: any, prev: string): 'canonical' | 'legacy' | null {
  const canonical = chainPayload(e, prev);
  if (crypto.createHash('sha256').update(canonical).digest('hex') === e.hashChain) return 'canonical';
  for (const alt of legacyPayloadVariants(e, prev)) {
    const lh = crypto.createHash('sha256').update(alt).digest('hex');
    if (lh === e.hashChain) return 'legacy';
  }
  return null;
}

/**
 * Chain order: createdAt asc with the id tie-break the append path uses.
 *
 * The timestamp is parsed ONCE per row (decorate) rather than twice per
 * comparison, and the decorated array is what the verifiers iterate — the old
 * `[...events].sort(compare)` re-parsed `new Date(createdAt)` on every
 * comparison, so ordering cost O(n log n) Date constructions instead of O(n),
 * and a caller that handed the verifier an unordered array paid all of them.
 * The comparator's semantics are unchanged: same createdAt comparison, same
 * `String(id).localeCompare` tie-break.
 */
function orderedChain<T>(events: T[]): Array<{ event: T; at: number }> {
  const decorated = (events || []).map((event: any) => ({
    event,
    at: event?.createdAt instanceof Date ? event.createdAt.getTime() : new Date(event?.createdAt).getTime(),
  }));
  decorated.sort((a, b) => (a.at !== b.at ? a.at - b.at : String(a.event?.id ?? '').localeCompare(String(b.event?.id ?? ''))));
  return decorated;
}

export function sortedChain<T>(events: T[]): T[] {
  return orderedChain(events).map((d) => d.event);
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
  /** rows this verification actually walked (the WHOLE chain, never a page) */
  events: number;
  /** wall clock of the verification itself, in ms */
  durationMs: number;
  /** the explicit budget this run is measured against (CHAIN_VERIFY_BUDGET_MS) */
  budgetMs: number;
  /** durationMs <= budgetMs — a false here is a reportable performance defect */
  withinBudget: boolean;
  /** durationMs / events; the machine-independent cost of the verification */
  msPerEvent: number;
};

/**
 * Full-chain verification with a report. `events` must already be in chain
 * shape: JSON columns PARSED (sqlite stores them as text — lib/db.ts
 * `parseJsonField`) and `createdAt` as the ISO string the append path hashed.
 * Callers that read rows straight from Prisma MUST map them first; the windowed
 * check in the audit route and both call sites here do exactly that.
 *
 * The verdict (`valid`/`mismatches`/`linkBreaks`/`legacyTolerated`) is the
 * AUTHORITATIVE one and always covers the complete array: nothing here
 * short-circuits, samples or checkpoints, because a partial scan that reports
 * `valid: true` is exactly the weakened tamper detection BE-001 forbids. The
 * measurement fields are additive metadata only.
 */
export function verifyChainReport(events: any[]): ChainReport {
  const startedAt = performance.now();
  const ordered = orderedChain(events || []);
  const mismatches: ChainFinding[] = [];
  const linkBreaks: ChainFinding[] = [];
  let legacyTolerated = 0;
  let prev = CHAIN_GENESIS;
  for (const { event: e } of ordered) {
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
    prev = e?.hashChain == null ? prev : e.hashChain;
  }
  const durationMs = elapsedMsSince(startedAt);
  return {
    valid: mismatches.length === 0 && linkBreaks.length === 0,
    legacyTolerated,
    mismatches,
    linkBreaks,
    events: ordered.length,
    durationMs,
    budgetMs: CHAIN_VERIFY_BUDGET_MS,
    withinBudget: durationMs <= CHAIN_VERIFY_BUDGET_MS,
    msPerEvent: ordered.length ? durationMs / ordered.length : 0,
  };
}

/**
 * Detailed verdict: valid + how many rows only matched the legacy shape.
 * legacyTolerated > 0 means "intact, but N pre-v2 rows" — never a rewrite,
 * never silent: the count is surfaced by GET /verify. The measurement fields
 * (`events`, `durationMs`, `budgetMs`, `withinBudget`, `msPerEvent`) are the
 * explicit budget BE-001 asked for; `valid`/`legacyTolerated` are unchanged.
 */
export function verifyChainDetailed(events: any[]): {
  valid: boolean;
  legacyTolerated: number;
  events: number;
  durationMs: number;
  budgetMs: number;
  withinBudget: boolean;
  msPerEvent: number;
} {
  const r = verifyChainReport(events);
  return {
    valid: r.valid,
    legacyTolerated: r.legacyTolerated,
    events: r.events,
    durationMs: r.durationMs,
    budgetMs: r.budgetMs,
    withinBudget: r.withinBudget,
    msPerEvent: r.msPerEvent,
  };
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
  // Walk the decorated order directly: `orderedChain` already materializes the
  // timestamps, so building a second array of the same rows would be a copy
  // whose only purpose is to be thrown away.
  const ordered = orderedChain(events);
  let prev: string = ordered[0].event.prevHash || CHAIN_GENESIS;
  for (const { event: e } of ordered) {
    // Tolerant like the full-chain verifier: pre-v2 rows match the legacy
    // shape instead of failing the window as false tamper.
    if (!eventMatches(e, prev)) return false;
    prev = e.hashChain;
  }
  return true;
}
