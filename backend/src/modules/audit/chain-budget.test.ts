import { describe, it, expect } from 'vitest';
import crypto from 'node:crypto';
import {
  chainPayload, CHAIN_GENESIS, CHAIN_VERIFY_BUDGET_MS,
  CHAIN_VERIFY_SERIALIZATIONS_PER_EVENT, CHAIN_VERIFY_SHA256_PER_EVENT,
  CHAIN_VERIFY_TIMESTAMP_PARSES_PER_EVENT,
  verifyChainReport, verifyChainWindow,
} from '../../lib/audit-chain.js';
// Imported through the ROUTE, not the lib: the endpoint's re-exported verifier
// surface is part of the contract this file is here to hold, so the budget test
// must exercise the same entry point a consumer would.
import { verifyChainDetailed } from './routes.js';

type ChainRow = Record<string, any>;

/**
 * A REAL, fully chained ledger — NOT a literal and not a stub.
 *
 * Every row is hashed with the canonical `chainPayload` the append path uses and
 * a real sha256, each row's `prevHash` naming the previous row's `hashChain`
 * exactly as `appendAuditDurable` stamps it. The earlier revision of this test
 * (the plan's example) returned `{ id, hash }` pairs with a padded index and
 * never called the system under test, so it passed with the verifier entirely
 * absent; this builder cannot.
 *
 * Rows are returned in CHAIN SHAPE — JSON columns parsed, `createdAt` an ISO
 * string — which is precisely what `GET /api/v1/audit/verify` hands the verifier
 * after its `parseJsonField` pass, and what the verifier's contract requires. A
 * ledger stored verbatim in sqlite's TEXT form is NOT chain shape, and feeding
 * that to the verifier fails every row for a reason that has nothing to do with
 * tamper detection.
 *
 * `legacyTargetIdIndexes` marks rows hashed WITHOUT their `targetId` key (the
 * pre-v2 undefined-drop shape), so a ledger can carry the rows the verifier
 * must still tolerate.
 */
function buildLedger(count: number, legacyTargetIdIndexes: ReadonlySet<number> = new Set()): ChainRow[] {
  const rows: ChainRow[] = [];
  let prev = CHAIN_GENESIS;
  const base = Date.UTC(2026, 0, 1);
  for (let i = 0; i < count; i++) {
    const legacy = legacyTargetIdIndexes.has(i);
    const beforeJson: any = i % 3 === 0 ? { status: 'open' } : null;
    const afterJson: any = { i, host: 'WKS-' + (i % 64) };
    const id = 'a' + String(i).padStart(20, '0');
    const createdAt = new Date(base + i * 1000).toISOString();
    // `targetId: undefined` is what the pre-v2 appender produced: JSON.stringify
    // DROPS the key, so the stored hash covers a payload without it, while the
    // row reads back with targetId NULL. Reproduce that byte-for-byte.
    const targetId: any = legacy ? undefined : 'dev_' + (i % 128);
    const hashed = {
      id, tenantId: 't_default', actorId: 'u_operator', action: 'scan.completed',
      targetType: 'device', targetId, beforeJson, afterJson, createdAt, prevHash: prev,
    };
    const hashChain = crypto.createHash('sha256').update(chainPayload(hashed, prev)).digest('hex');
    rows.push({
      id, tenantId: 't_default', actorId: 'u_operator', action: 'scan.completed',
      targetType: 'device', targetId: targetId ?? null,
      beforeJson, afterJson, createdAt, prevHash: prev, hashChain,
    });
    prev = hashChain;
  }
  return rows;
}

/** The exact work one synchronous call performed, counted not timed. */
type OpCounts = { serializations: number; digests: number; timestampParses: number };

/**
 * Count the verifier's WORK instead of its duration.
 *
 * ── Why this replaced a wall-clock ratio (BE-050) ─────────────────────────
 *
 * The gate used to divide the verification's wall clock by a calibration loop's
 * wall clock, on the reasoning that "the machine's speed cancels out of the
 * ratio". That is true of machine SPEED, which is a scale factor, and false of
 * machine LOAD, which is a time-varying multiplier: the two numbers come from
 * two different windows of it, so a ratio of two windows is only
 * load-insensitive if both windows happen to see identical contention. Measured
 * on 14 samples of code that never changed, on a box with five unrelated lanes
 * running, the factor ranged 0.268 to 2.872 — a 10.71x spread, and the top of
 * it FAILED the 1.5 gate. On the failing sample the calibration window drew a
 * quiet 1,107 ms while all three verifier runs were descheduled; on another the
 * shape inverted. Both are honest measurements of two different machines.
 *
 * The thing being protected does not need a clock to be stated. An intact event
 * owes the chain a KNOWN amount of work — one canonical payload serialization,
 * one sha256, one timestamp materialization — so the budget is that constant,
 * asserted as an exact integer. Nothing here can be moved by machine load in
 * either direction, and best-of-N is not needed because there is no noise to
 * average: the same call always performs the same number of operations.
 *
 * ── Why these three operations, and why they are counted globally ─────────
 *
 * They are the three places the verifier's cost actually lives, and each one
 * is a globally-reachable primitive, so the count is an EXTERNAL observation
 * of internal work — the verifier is not modified, instrumented or told it is
 * being measured. `serializations` catches the pre-fix eager-variant cost (three
 * payload shapes built for every row, one used). `digests` is counted
 * separately so a regression that adds hashing WITHOUT adding serialization is
 * still visible rather than hiding behind the shared budget. `timestampParses`
 * is the one that pins LINEARITY: the pre-fix ordering parsed `createdAt` twice
 * per COMPARISON, so its per-event parse count climbed with the ledger instead
 * of staying flat, which is exactly the superlinear shape BE-001 alleged.
 *
 * The window is a single SYNCHRONOUS call, so nothing else in the process can
 * perform any of these operations inside it, and every global is restored in
 * the `finally` — a leaked `Date` would break every later test in the run.
 */
function countOps<T>(fn: () => T): { value: T; ops: OpCounts } {
  const ops: OpCounts = { serializations: 0, digests: 0, timestampParses: 0 };

  const realStringify = JSON.stringify;
  const realCreateHash = crypto.createHash;
  const RealDate = globalThis.Date;

  // A subclass, not a replacement function: every static (`Date.UTC`,
  // `Date.now`, `Date.parse`) and every instance method keeps working, and the
  // returned object IS a real Date. The only observable difference inside the
  // window is the increment, which is the point.
  class CountingDate extends RealDate {
    constructor(...args: any[]) {
      super(...(args as [any]));
      ops.timestampParses++;
    }
  }

  JSON.stringify = function (...args: any[]) {
    ops.serializations++;
    return (realStringify as any).apply(JSON, args);
  } as typeof JSON.stringify;

  crypto.createHash = ((algorithm: string, ...rest: any[]) => {
    ops.digests++;
    return (realCreateHash as any).call(crypto, algorithm, ...rest);
  }) as typeof crypto.createHash;

  globalThis.Date = CountingDate as unknown as DateConstructor;

  try {
    const value = fn();
    return { value, ops };
  } finally {
    JSON.stringify = realStringify;
    crypto.createHash = realCreateHash;
    globalThis.Date = RealDate;
  }
}

/**
 * Deterministically SHUFFLE the rows (fixed-seed LCG + Fisher-Yates).
 *
 * Not `Math.random`: a budget gate that reports different numbers on different
 * runs is not evidence, and the whole point of this file is that its numbers
 * are reproducible.
 *
 * A genuinely unordered permutation is required, and this is not a detail. V8's
 * TimSort detects a monotone run in either direction and short-circuits it, so
 * BOTH an already-chain-ordered ledger AND a `reverse()`d one (a strictly
 * descending run) sort in n-1 comparisons. A verifier that re-parses
 * `createdAt` once per COMPARISON is therefore completely invisible on both —
 * measured, it reports a flat 3.000 parses/event at 20,000 and at 50,000. Only a
 * shuffled array forces the sort to do its real ~n*log2(n) comparison work, and
 * only then does a per-comparison cost show up as per-event cost that GROWS.
 */
function shuffled<T>(rows: T[]): T[] {
  const out = rows.slice();
  let seed = 0x2f6e2b1;
  for (let i = out.length - 1; i > 0; i--) {
    seed = (Math.imul(seed, 1103515245) + 12345) & 0x7fffffff;
    const j = seed % (i + 1);
    const tmp = out[i]; out[i] = out[j]; out[j] = tmp;
  }
  return out;
}

/**
 * The exact operation count an intact ledger is owed, plus what each pre-v2
 * row adds on top.
 *
 * A canonical row owes 1 serialization and 1 digest. A pre-v2 row is hashed
 * against the canonical shape first (1 serialization + 1 digest, a MISS), then
 * the two legacy shapes are BUILT (2 more serializations) and hashed in order
 * until one matches — so exactly ONE of the two variants is ever hashed. It
 * therefore adds +2 serializations and +1 digest, not +2 and +2. (Writing +2
 * for both is the obvious guess and it is wrong: measured, it read 5014 where
 * the true count is 5007.)
 */
function expectedOps(events: number, legacyRows: number): OpCounts {
  return {
    serializations: events + legacyRows * 2,
    digests: events + legacyRows,
    timestampParses: events,
  };
}

/**
 * Exact integer equality of two per-event rates, cross-multiplied.
 *
 * `a / nA === b / nB` with no floating point anywhere: op counts are integers
 * up to 50,000 per event-kind, and a float division would be a place for a
 * deterministic comparison to acquire a tolerance. A tolerance here would be
 * the flake all over again, one level down.
 */
function sameRate(a: number, nA: number, b: number, nB: number): boolean {
  return a * nB === b * nA;
}

const LARGE_LEDGER = 50_000;
const SMALL_LEDGER = 20_000;

describe('audit full-chain verification op budget (BE-001, BE-050)', () => {
  // One large ledger, built once: it is the input every test below measures, and
  // rebuilding 50k chained rows per test would dominate the suite runtime.
  const large = buildLedger(LARGE_LEDGER);

  it('an intact ledger costs exactly one serialization, one digest and one parse per event', () => {
    const { value: report, ops } = countOps(() => verifyChainReport(large));
    // Positive control first: the ledger really is intact, so an op count of
    // "one per event" is a claim about an intact chain rather than a vacuous
    // pass over a chain the verifier rejected (a rejected row would take the
    // legacy path and inflate every count).
    expect(report.valid).toBe(true);
    expect(report.legacyTolerated).toBe(0);
    expect(report.mismatches).toEqual([]);
    expect(report.events).toBe(LARGE_LEDGER);
    // THE deterministic gate, asserted before anything else. The pre-v2 payload
    // shapes are TOLERANCE, not a per-row tax. Building all three shapes for
    // rows whose canonical hash already matches cost three serializations per
    // event (150,000 here) to use one of them, and that is what "the endpoint
    // got slow" actually was.
    //
    // Measured by mutation: reinstating the eager build reports
    // `stringify=3.000` at BOTH 20k and 50k. So the rate-invariance gate below
    // would NOT have caught it — a constant 3x is still a constant rate. It is
    // caught here, by an ABSOLUTE per-event count, which is why the two gates
    // exist side by side rather than one replacing the other. The same mutation
    // leaves `sha256=1.000`, because the eager loop still stops at the first
    // matching shape: the wasted work is serialization, not hashing, which is
    // why `digests` is counted and asserted separately rather than folded into
    // the same number.
    const budget = expectedOps(LARGE_LEDGER, 0);
    expect(ops.serializations).toBe(budget.serializations);
    expect(ops.digests).toBe(budget.digests);
    expect(ops.timestampParses).toBe(budget.timestampParses);
    // ...and the exact per-event budgets the lib publishes are the same
    // numbers, so the gate and the documented rule cannot drift apart.
    expect(ops.serializations / LARGE_LEDGER).toBe(CHAIN_VERIFY_SERIALIZATIONS_PER_EVENT);
    expect(ops.digests / LARGE_LEDGER).toBe(CHAIN_VERIFY_SHA256_PER_EVENT);
    expect(ops.timestampParses / LARGE_LEDGER).toBe(CHAIN_VERIFY_TIMESTAMP_PARSES_PER_EVENT);
  });

  it('builds the pre-v2 shapes only for the rows that actually need them', () => {
    // 7 legacy rows inside a 5,000-row ledger: 5,000 canonical + 7 x 2 legacy.
    const legacyIndexes = new Set([0, 1, 2, 999, 2500, 4998, 4999]);
    const ledger = buildLedger(5000, legacyIndexes);
    const { value: report, ops } = countOps(() => verifyChainReport(ledger));
    // Tolerance is intact: every pre-v2 row is recognized, not flagged tamper.
    expect(report.valid).toBe(true);
    expect(report.legacyTolerated).toBe(legacyIndexes.size);
    expect(report.mismatches).toEqual([]);
    // ...and it is only paid for where it is used: 5,000 + 14, not 3 x 5,000.
    // Digests are 5,000 + 7, not 3 x 5,000: the variant loop returns on the
    // first match, so the second legacy shape is BUILT but never hashed.
    const budget = expectedOps(5000, legacyIndexes.size);
    expect(ops.serializations).toBe(budget.serializations);
    expect(ops.digests).toBe(budget.digests);
    // A pre-v2 row is the only thing that costs a second timestamp parse, and
    // it does not: the parse count is the event count, whatever the payload
    // shape that turned out to match.
    expect(ops.timestampParses).toBe(5000);
  });

  it('the per-event op profile is IDENTICAL at 20k and 50k rows', { timeout: 300000 }, () => {
    // THE linearity gate, and the deterministic replacement for "per-event
    // cost stays flat as the ledger grows" (which was a wall clock, and so was
    // a statement about the machine).
    //
    // BE-001 alleged a per-event cost that grows with chain length; the
    // measurement showed the cost is linear, but the SHAPE is what matters and
    // a gate has to be able to fail on it. The pre-fix ordering parsed
    // `createdAt` twice per COMPARISON, i.e. ~2*log2(n) parses per event
    // instead of 1 — so its per-event parse count at 50,000 differs from its
    // count at 20,000, and this comparison is red on any machine, in
    // milliseconds, with no threshold to tune.
    //
    // MEASURED ON A SHUFFLED LEDGER, and that detail is load-bearing. TimSort
    // short-circuits a monotone run in EITHER direction, so neither a
    // chain-ordered ledger nor a `reverse()`d one exercises the comparator: a
    // verifier that re-parses `createdAt` once per COMPARISON sorts both in n-1
    // comparisons and reports a flat 3.000 parses/event at 20,000 and at 50,000,
    // so a growth bug is invisible and the test below could only ever catch a
    // flat multiple. `orderedChain` parses each timestamp once in its `map` and
    // then sorts on numbers, so a shuffled input costs the correct
    // implementation exactly the same one parse per row while forcing the sort
    // to do real comparison work — which is what makes the comparison below
    // mean "growth" rather than "more work".
    const small = shuffled(buildLedger(SMALL_LEDGER));
    const largeUnordered = shuffled(buildLedger(LARGE_LEDGER));
    const measure = (rows: ChainRow[]) => {
      const { value: report, ops } = countOps(() => verifyChainReport(rows));
      expect(report.valid).toBe(true);
      return ops;
    };
    const smallOps = measure(small);
    const largeOps = measure(largeUnordered);
    console.log(
      `[chain-op-budget] shuffled per-event @${SMALL_LEDGER} stringify=${(smallOps.serializations / SMALL_LEDGER).toFixed(3)} ` +
      `sha256=${(smallOps.digests / SMALL_LEDGER).toFixed(3)} parses=${(smallOps.timestampParses / SMALL_LEDGER).toFixed(3)} | ` +
      `@${LARGE_LEDGER} stringify=${(largeOps.serializations / LARGE_LEDGER).toFixed(3)} ` +
      `sha256=${(largeOps.digests / LARGE_LEDGER).toFixed(3)} parses=${(largeOps.timestampParses / LARGE_LEDGER).toFixed(3)}`,
    );
    // The absolute per-event numbers, first, so a failure says which one moved.
    expect(smallOps.serializations).toBe(SMALL_LEDGER);
    expect(smallOps.digests).toBe(SMALL_LEDGER);
    expect(smallOps.timestampParses).toBe(SMALL_LEDGER);
    expect(largeOps.serializations).toBe(LARGE_LEDGER);
    expect(largeOps.digests).toBe(LARGE_LEDGER);
    expect(largeOps.timestampParses).toBe(LARGE_LEDGER);
    // ...and then the claim under test: constant per-event work, cross-
    // multiplied so no float and no tolerance is involved.
    //
    // This assertion is load-bearing in its OWN right, not merely shadowed by
    // the absolute counts above. Proven by mutation with those six assertions
    // temporarily removed: the per-comparison implementation then fails HERE and
    // nowhere else in this test ("expected false to be true"), because its rate
    // is 26.985 parses/event at 20,000 and 29.582 at 50,000 — different rates,
    // not merely large ones. A constant 3x (the eager-variant mutation) does
    // NOT fail here, and is caught by the absolute counts instead. The two
    // assertions therefore cover different regressions and both are required.
    expect(sameRate(smallOps.timestampParses, SMALL_LEDGER, largeOps.timestampParses, LARGE_LEDGER)).toBe(true);
    expect(sameRate(smallOps.serializations, SMALL_LEDGER, largeOps.serializations, LARGE_LEDGER)).toBe(true);
    expect(sameRate(smallOps.digests, SMALL_LEDGER, largeOps.digests, LARGE_LEDGER)).toBe(true);
    // Negative control for the control: the comparison this replaces, on a
    // synthetic per-COMPARISON rate, DOES fail. Without it, `sameRate` could
    // be a function that always returns true and this test would prove
    // nothing — which is the defect class this file was rewritten to remove.
    const perComparisonParses = (n: number) => 2 * Math.ceil(Math.log2(n));
    expect(sameRate(perComparisonParses(SMALL_LEDGER), SMALL_LEDGER, perComparisonParses(LARGE_LEDGER), LARGE_LEDGER)).toBe(false);
  });

  it('verifies a 50,000-event ledger inside the explicit wall-clock ceiling', { timeout: 300000 }, () => {
    // A SEPARATE concern from the op budget above, and deliberately so: this
    // is a wall-clock ceiling on a product requirement ("one whole-ledger
    // verification completes inside CHAIN_VERIFY_BUDGET_MS"), not a
    // machine-independence check. It is load-sensitive by nature — but failing
    // it is a TRUE POSITIVE, because a verification that takes 15 s is a
    // defect whatever the machine was doing, so the gate is not guessing.
    //
    // Best of three for the measurement (the minimum is the standard robust
    // estimator and the only version of a clock that is not a statement about
    // the machine). The ratio against the required work is still COMPUTED and
    // PRINTED — the evidence BE-001 produced is worth keeping — and it is
    // deliberately NOT asserted, because it measured 0.268..2.872 across 14
    // samples of unchanged code. A printed number cannot fail a suite; an
    // asserted one did, for reasons that had nothing to do with the code.
    const runs: number[] = [];
    let report: ReturnType<typeof verifyChainReport> | null = null;
    for (let run = 0; run < 3; run++) {
      const startedAt = performance.now();
      report = verifyChainReport(large);
      runs.push(performance.now() - startedAt);
    }
    const best = Math.min(...runs);
    const calibration = Math.min(...[0, 1, 2].map(() => {
      const startedAt = performance.now();
      let prev = CHAIN_GENESIS;
      for (const e of large) prev = crypto.createHash('sha256').update(chainPayload(e, prev)).digest('hex');
      return performance.now() - startedAt;
    }));
    const usPerEvent = (best / LARGE_LEDGER) * 1000;
    console.log(
      `[chain-budget] events=${LARGE_LEDGER} runs=[${runs.map((r) => r.toFixed(0)).join(', ')}]ms ` +
      `best=${best.toFixed(0)}ms ${usPerEvent.toFixed(2)}us/event required-work=${calibration.toFixed(0)}ms ` +
      `ratio(diagnostic-only)=${(best / calibration).toFixed(2)} ceiling=${CHAIN_VERIFY_BUDGET_MS}ms ` +
      `valid=${report!.valid}`,
    );
    expect(report!.valid).toBe(true);
    expect(calibration).toBeGreaterThan(0);
    // THE wall-clock assertion: the absolute ceiling, and only the ceiling.
    // Headroom is ~60x quiet (150 ms against 15,000 ms) and still ~5x on a box
    // deliberately oversubscribed 20 CPU burners over 16 cores, so it does not
    // carry the load sensitivity the ratio did.
    expect(best).toBeLessThanOrEqual(CHAIN_VERIFY_BUDGET_MS);
    // The metadata the endpoint now reports is the same measurement.
    expect(report!.durationMs).toBeGreaterThan(0);
    expect(report!.budgetMs).toBe(CHAIN_VERIFY_BUDGET_MS);
    expect(report!.withinBudget).toBe(true);
  });

  it('verifyChainDetailed reports the same verdict and budget metadata', () => {
    const detailed = verifyChainDetailed(large);
    expect(detailed.valid).toBe(true);
    expect(detailed.legacyTolerated).toBe(0);
    expect(detailed.events).toBe(LARGE_LEDGER);
    expect(detailed.durationMs).toBeGreaterThan(0);
    expect(detailed.budgetMs).toBe(CHAIN_VERIFY_BUDGET_MS);
    expect(detailed.withinBudget).toBe(true);
    expect(detailed.msPerEvent).toBeGreaterThan(0);
  });
});

describe('audit full-chain tamper detection is unchanged by the budget work', () => {
  // The reduction removed SPECULATIVE work only. Every one of these verdicts
  // must be identical before and after it: a faster verifier that reports
  // `valid: true` on a tampered ledger is not a fix, it is a new defect.
  const base = buildLedger(4000);

  it('flags a content edit in the middle of the chain', () => {
    const rows = base.map((r) => ({ ...r }));
    rows[2000].afterJson = { i: 999999, host: 'ATTACKER' };
    const report = verifyChainReport(rows);
    expect(report.valid).toBe(false);
    expect(report.mismatches.map((m) => m.id)).toEqual([rows[2000].id]);
    // The stored link still names the preceding row, so this is a CONTENT
    // break, not a link break — the two signals stay independent.
    expect(report.linkBreaks).toEqual([]);
  });

  it('flags a content edit on the FIRST row of the chain', () => {
    const rows = base.map((r) => ({ ...r }));
    rows[0].action = 'tampered.first';
    const report = verifyChainReport(rows);
    expect(report.valid).toBe(false);
    expect(report.mismatches.map((m) => m.id)).toEqual([rows[0].id]);
  });

  it('flags a content edit on the LAST row of the chain', () => {
    const rows = base.map((r) => ({ ...r }));
    rows[rows.length - 1].afterJson = { i: -1 };
    const report = verifyChainReport(rows);
    expect(report.valid).toBe(false);
    expect(report.mismatches.map((m) => m.id)).toEqual([rows[rows.length - 1].id]);
  });

  it('flags a rewritten prevHash link without also reporting a content mismatch', () => {
    const rows = base.map((r) => ({ ...r }));
    rows[1500].prevHash = 'f'.repeat(64);
    const report = verifyChainReport(rows);
    expect(report.valid).toBe(false);
    // The recompute feeds the PREVIOUS ROW'S HASH into the payload, so editing
    // the stored link column changes nothing the content hash covers: exactly
    // one link break, and that distinction is the whole point of the link half.
    expect(report.linkBreaks.map((l) => l.id)).toEqual([rows[1500].id]);
    expect(report.mismatches).toEqual([]);
  });

  it('flags a NULL prevHash link on a row that was never filled', () => {
    const rows = base.map((r) => ({ ...r }));
    rows[10].prevHash = null;
    const report = verifyChainReport(rows);
    expect(report.valid).toBe(false);
    expect(report.linkBreaks).toHaveLength(1);
    expect(report.linkBreaks[0].id).toBe(rows[10].id);
    expect(report.linkBreaks[0].stored).toBe('NULL');
  });

  it('rejects a DELETED row as a broken chain, not as a shorter intact one', () => {
    const rows = base.filter((_, i) => i !== 2500);
    const report = verifyChainReport(rows);
    expect(report.valid).toBe(false);
    // Removing a row leaves its successor naming a hash that no longer exists.
    expect(report.linkBreaks.length).toBeGreaterThan(0);
  });

  it('re-derives chain order from createdAt instead of trusting the caller order', () => {
    // Chain order is a property of the DATA, not of the array it arrives in:
    // a reversed ledger is the same chain and must still verify. This is also
    // the worst case for ordering (n log n comparisons instead of one ascending
    // run), so it is where the per-row timestamp the sort now takes once —
    // rather than twice per comparison — actually pays.
    const reversed = base.slice().reverse();
    expect(verifyChainReport(reversed).valid).toBe(true);
    // Moving a row in chain order means rewriting its createdAt, and createdAt
    // is inside the hashed payload, so that IS tamper.
    const moved = base.map((r) => ({ ...r }));
    moved[2000].createdAt = new Date(Date.UTC(2026, 0, 1)).toISOString();
    expect(verifyChainReport(moved).valid).toBe(false);
  });

  it('still tolerates an intact pre-v2 row rather than calling it tamper', () => {
    // A ledger that genuinely contains one pre-v2 row: intact content, the
    // targetId key absent from the hashed payload. The reduction moved the
    // legacy shapes off the hot path, so this is the test that says the
    // tolerance survived that move — recognized, counted, never a mismatch.
    const legacyBase = buildLedger(4000, new Set([7]));
    const rows = legacyBase.map((r) => ({ ...r }));
    const report = verifyChainReport(rows);
    expect(report.valid).toBe(true);
    expect(report.legacyTolerated).toBe(1);
    expect(report.mismatches).toEqual([]);
    expect(report.linkBreaks).toEqual([]);
    // ...and the tolerance does not extend to a row whose CONTENT also changed.
    rows[7].afterJson = { i: 12345 };
    const tampered = verifyChainReport(rows);
    expect(tampered.valid).toBe(false);
    expect(tampered.mismatches.map((m) => m.id)).toEqual([rows[7].id]);
  });

  it('the paginated window check still rejects tampering inside the page', () => {
    // Bounded cost AND unchanged verdict on the list route's path: the windowed
    // checker is the same eventMatches, one serialization and one timestamp
    // parse per page row.
    const page = base.slice(0, 500).map((r) => ({ ...r }));
    const { value: intact, ops } = countOps(() => verifyChainWindow(page));
    expect(intact).toBe(true);
    expect(ops.serializations).toBe(page.length);
    expect(ops.digests).toBe(page.length);
    expect(ops.timestampParses).toBe(page.length);
    page[250].action = 'tampered.window';
    expect(verifyChainWindow(page)).toBe(false);
  });
});
