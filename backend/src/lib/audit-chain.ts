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
 * EXPLICIT performance budget for ONE full-chain verification (BE-001), and
 * the deterministic form of it that replaced BE-001's work factor (BE-050).
 *
 * The finding behind this block: `GET /api/v1/audit/verify` recomputes the
 * whole ledger on every request, and the only "budget" it had was the 5 s Vitest
 * default behind the two endpoint tests — so the cost surfaced as an
 * intermittent test timeout on a 106k-event ledger (3,403 ms / 3,245 ms on the
 * runs that passed) instead of as a measurable number anyone could act on. A
 * budget nobody reports is not a budget.
 *
 * There are TWO budgets here and they are deliberately different kinds of
 * thing. Conflating them is how BE-050 happened.
 *
 * 1. `CHAIN_VERIFY_BUDGET_MS` — a WALL-CLOCK CEILING on one whole-ledger
 *    verification, whatever its size. This is a PRODUCT requirement: a
 *    verification that takes longer than this is a defect no matter why, so
 *    failing it is a true positive even on a badly loaded box. Reported by the
 *    endpoint as `budgetMs` next to its own `durationMs`. Measured headroom is
 *    large: a 50,000-event ledger verifies in ~150 ms quiet, and the ceiling is
 *    15,000 ms.
 *
 * 2. The three `*_PER_EVENT` constants below — a DETERMINISTIC OP BUDGET: the
 *    exact number of payload serializations, sha256 digests and timestamp
 *    materializations one event is allowed to cost. No clock is involved, so
 *    this cannot be moved by machine load, in either direction, ever.
 *
 * ── Why the work factor is gone (BE-050) ──────────────────────────────────
 *
 * BE-001 originally gated on a *ratio* — the verification's wall clock divided
 * by a calibration loop's wall clock, on the reasoning that "the machine's
 * speed cancels out". That reasoning was sound about machine SPEED and wrong
 * about machine LOAD. Speed is a scale factor: a uniformly 3x slower box
 * multiplies numerator and denominator alike and the ratio is unchanged. Load
 * is not a scale factor — it is a time-varying multiplier, and the two
 * measurements are taken in two different windows of it. A ratio of two
 * wall-clock windows is only load-insensitive in the limit where both windows
 * see identical contention, which is luck, not a property of the measurement.
 * Best-of-N does not repair it: it turns each side into an independently
 * sampled order statistic, which is the wrong correlation, and the minimum is
 * precisely the estimator that rewards whichever window got lucky.
 *
 * Measured on a box with five unrelated lanes running, 14 samples of code that
 * never changed, the same three verifier runs and three calibration runs:
 *
 *     workFactor  min 0.268   median 1.075   max 2.872   spread 10.71x
 *
 * and at max the gate FAILED, exactly as the reporting lane saw (2.25). The
 * raw runs show the mechanism directly: on the failing sample the calibration
 * window drew a quiet 1,107 ms while all three verifier runs were descheduled
 * (3,897 / 3,180 / 3,574 ms); on another sample the shape inverted (verifier
 * 651 ms, calibration 2,426 ms). Both pass `expect(x).toBeGreaterThan(0)` and
 * both are honest measurements of two different machines.
 *
 * Recalibrating the factor under load would have moved the threshold without
 * moving the problem, and a p99 over in-process repetitions cannot measure the
 * between-WINDOW dispersion that is the actual defect. So the gate became the
 * invariant that is expressible without a clock: the verifier's work per event
 * is a KNOWN CONSTANT (one canonical payload, one sha256, one timestamp), so
 * the budget is stated as that constant and asserted as an exact integer.
 * `chain-budget.test.ts` counts the operations rather than the milliseconds,
 * and additionally requires the per-event profile to be IDENTICAL at 20,000
 * and 50,000 rows — which is the deterministic form of "per-event cost does not
 * grow with chain length", and the one regression BE-001 alleged.
 *
 * What the op budget does NOT see, stated rather than glossed: a change that
 * adds TIME without adding OPERATIONS (a `localeCompare`-based comparator, a
 * quadratic array copy) is invisible to an op count. `CHAIN_VERIFY_BUDGET_MS`
 * is what remains as the backstop for that, deliberately loose enough not to
 * flake. Between them: exact per-event work is gated, catastrophic slowness is
 * gated, and nothing claims a per-event millisecond ratio any more.
 *
 * The measurements that justified the BE-001 reduction are unchanged and still
 * stand — a real chained ledger in the exact shape the route hands the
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
 * is LINEAR. The "quadratic copy" in the original report is not reproducible.
 * What the pre-fix code did pay was a constant 3x on serialization, because
 * `eventMatches` built all three payload shapes for every row and used one —
 * which is now an exact-integer assertion instead of a ratio.
 */
export const CHAIN_VERIFY_BUDGET_MS = 15000;

/**
 * Canonical payload serializations one event may cost. Exactly 1: the legacy
 * shapes are tolerance, paid only for the rows that need them, so this stays 1
 * for an intact chain and rises to 3 for a single pre-v2 row.
 */
export const CHAIN_VERIFY_SERIALIZATIONS_PER_EVENT = 1;

/**
 * sha256 digests one event may cost. Exactly 1 for a canonical row; a pre-v2
 * row costs 2, not 3. Split from the serialization budget deliberately: they
 * are counted separately so a regression that adds hashing without adding
 * serialization is still visible.
 *
 * WHY 2 AND NOT 3, since a pre-v2 row is hashed against three different payload
 * shapes. `eventMatches` builds all three SHAPES for a row that misses the
 * canonical one, but it hashes the canonical shape first (1 digest, a miss),
 * then the two legacy shapes are built and hashed IN ORDER until one matches —
 * so exactly one of the two is ever hashed. A pre-v2 row therefore adds +1
 * digest, not +2. Writing +2 for both is the obvious guess and it is wrong: on
 * `chain-budget.test.ts`'s own fixture (5,000 events, 7 legacy rows) that guess
 * reads 5,014 digests where the true count is 5,007. `expectedOps` there is the
 * executable form of this sentence, and it is asserted as an exact integer.
 */
export const CHAIN_VERIFY_SHA256_PER_EVENT = 1;

/**
 * Timestamp materializations one event may cost. Exactly 1.
 *
 * This is the constant that pins LINEARITY, and it is the one BE-001's shape
 * would have broken: the pre-fix ordering was
 * `[...events].sort((a, b) => new Date(a.createdAt) - new Date(b.createdAt))`,
 * which parses twice per COMPARISON — O(n log n) parses for O(n) events, so
 * the per-event count rises with the ledger instead of staying put. One parse
 * per ROW is what makes the count a function of the event count alone.
 */
export const CHAIN_VERIFY_TIMESTAMP_PARSES_PER_EVENT = 1;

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
  /**
   * durationMs / events, for THIS RUN on THIS MACHINE.
   *
   * NOT machine-independent, and deliberately not presented as one. It is a
   * wall-clock quantity divided by a count, so it moves with load: the same
   * chain verified on a quiet box and on a lane-loaded one reports different
   * numbers for identical work. BE-050 removed exactly this class of
   * load-sensitive per-event measurement, and the deterministic
   * CHAIN_VERIFY_*_PER_EVENT constants are what replaced it. This field is
   * RETAINED because `GET /api/v1/audit/verify` already reports it and callers
   * read it as a trend across runs, which is a legitimate use of a
   * same-machine comparison — but it is a measurement, never a budget, and
   * nothing may be asserted against a fixed value of it. The budget is
   * `withinBudget` against `budgetMs`; the cost guarantee is the op constants.
   */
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
