/**
 * Lifecycle-feed status derivation + durable status persistence.
 *
 * Split out of worker/lifecycle-feed.ts so the health contract is one pure,
 * unit-testable function and one atomic write. The defect this closes
 * (audit WK-020): aggregate success was treated as whole-feed health, so a run
 * that synced one product while fifteen failed still recorded status `ok` and
 * bumped the freshness stamp — the console then said "Lifecycle data as of
 * today" while most of the catalog was frozen. A partial failure must be
 * VISIBLE (`degraded`), and the failed product set must be durable so an
 * operator can see WHICH families are stale, not just that "something" failed.
 *
 * The three status keys are committed in ONE transaction together with the
 * per-product map and the run record, so a reader can never observe a torn
 * triple (e.g. status=degraded beside a detail string from a different run).
 * That local atomicity is the plan's stated alternative to the Task 18
 * cross-replica lease; it is deliberately NOT a second ownership mechanism —
 * who runs the feed is still Task 18's job (audit WK-021).
 *
 * Pure here, provider-neutral: PlatformSetting.value is a plain String column
 * on both the sqlite and postgres schemas, so the per-product map is stored as
 * a JSON string and needs no isSqliteUrl() guard.
 *
 * A status write that cannot land (the defect this file's caller could not see
 * — audit WK-020 follow-up): the write used to be one attempt inside a
 * try/catch whose only effect was a console.warn, so a contended SQLite write
 * left the console reading the PREVIOUS pass's `ok` over a feed that was not
 * running — and `console.warn` is not a signal an operator sees. The write is
 * now a bounded ladder, and every rung below "the verdict is durable" fails
 * CLOSED rather than serving a stale all-clear:
 *   1. the atomic transaction, retried a BOUNDED number of times
 *      (SQLITE_BUSY is transient; a fixed bound, never retry-until-green);
 *   2. on giving up, a single-row fail-closed marker (status+detail only, one
 *      statement at a time, no transaction) so the verdict at least lands when
 *      only the multi-statement write was contended;
 *   3. if even that fails, an in-process marker that getFeedStatus() folds into
 *      the view — the exact case where the DB is locked for writes but still
 *      serves reads, which is normal SQLite behaviour, and therefore the case
 *      that used to display a confident stale `ok`.
 * The freshness stamp is never written by rungs 2 or 3: rows did land, but a
 * pass we cannot describe must not refresh the console's "as of" clock. It
 * stays put and the 14-day staleness warning keeps counting from the last pass
 * that really landed — a false warning beats a false all-clear.
 */
import { randomUUID } from 'node:crypto';
import { prisma } from '../lib/prisma.js';

export const KEY_UPDATED_AT = 'lifecycle_feed_updated_at';
export const KEY_STATUS = 'lifecycle_feed_status';
export const KEY_DETAIL = 'lifecycle_feed_detail';
/** Run identity: which pass wrote the current status, and when it started. */
export const KEY_RUN = 'lifecycle_feed_run';
/** Per-product durability: ok/rows/lastError/lastSuccessAt for every product. */
export const KEY_PRODUCTS = 'lifecycle_feed_products';

export const FEED_SETTING_KEYS = [KEY_UPDATED_AT, KEY_STATUS, KEY_DETAIL, KEY_RUN, KEY_PRODUCTS] as const;

export const FEED_AGGREGATES = ['ok', 'degraded', 'error'] as const;
export type FeedAggregate = (typeof FEED_AGGREGATES)[number];

/** PlatformSetting rows are short strings; keep detail well inside that. */
export const DETAIL_MAX = 200;
const ERROR_MAX = 160;

/**
 * How many times the atomic status write is attempted before it degrades. A
 * FIXED bound, on purpose: a contended sqlite write is transient and a single
 * attempt loses the verdict, but an unbounded retry loop would turn a wedged
 * database into a worker that never returns. The bound is exported so the
 * contract (including the bound) is testable rather than folklore.
 */
export const STATUS_WRITE_ATTEMPTS = 3;
/**
 * Backoff between status-write attempts; short, and never the last entry twice.
 * Sized for the real shape of the failure: sqlite's busy timeout is per
 * statement, so a lock held by a neighbouring writer clears in milliseconds,
 * not seconds. A weekly worker can afford hundreds of milliseconds here; a
 * contended test lane only pays it on the failure path.
 */
const RETRY_DELAY_MS = [50, 200];
const RETRY_BACKOFF = (attempt: number): number =>
  RETRY_DELAY_MS[Math.min(Math.max(attempt, 1), RETRY_DELAY_MS.length) - 1];

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

export interface FeedCounts {
  added: number;
  updated: number;
  pinned: number;
  disagreements: number;
}

/** One product's outcome inside a single refresh pass. */
export interface ProductOutcome {
  product: string;
  /** rows written for this product (added + updated). */
  rows: number;
  /**
   * Cycle-level failures inside this product. A product that wrote 3 rows and
   * failed 2 cycle writes is NOT clean — the old code logged those and
   * continued, so a run whose every write failed could still read `ok`.
   */
  writeFailures: number;
  /** Last error text for this product, already bounded by the caller. */
  error?: string | null;
}

export interface FeedDecision {
  aggregate: FeedAggregate;
  /** Products that are not clean (fetch failure OR cycle-write failure). */
  failed: number;
  total: number;
  detail: string;
  added: number;
  updated: number;
  pinned: number;
  disagreements: number;
  failedProducts: string[];
  writeFailures: number;
  /** True when at least one row landed — gates the freshness stamp. */
  synced: boolean;
}

/** Durable per-product record (survives across runs to track staleness). */
export interface ProductState {
  ok: boolean;
  rows: number;
  writeFailures: number;
  error: string | null;
  /** ISO time of the most recent run that touched this product. */
  at: string;
  /** ISO time of the most recent run that fully succeeded for this product. */
  lastSuccessAt: string | null;
  runId: string;
}

export interface FeedRunState {
  runId: string;
  startedAt: string;
  finishedAt: string;
  status: FeedAggregate;
  failed: number;
  total: number;
}

export function newRunId(): string {
  return 'lf_' + randomUUID().replace(/-/g, '').slice(0, 16);
}

/**
 * A product is clean only when nothing failed inside it. Cycle-write failures
 * count: the audit finding was that they were logged and dropped, which let a
 * half-failed product look healthy.
 */
export function productClean(o: ProductOutcome): boolean {
  return o.writeFailures === 0 && !o.error;
}

export function productFailed(o: ProductOutcome): boolean {
  return !productClean(o);
}

function clip(s: string, max: number): string {
  return s.length <= max ? s : s.slice(0, max);
}

/**
 * Build the operator-facing detail string. On a partial success the failure
 * clause is what matters, so it is guaranteed to survive the DETAIL_MAX clip
 * and the product list is shortened to fit rather than the other way round:
 * "15/16 products failed: ubuntu, debian, +13 more" beats a truncated count
 * with the names cut off. The marker is ASCII and states HOW MANY were
 * omitted, so the string cannot imply a complete list when it is not one.
 *
 * The name list is shrunk by re-measuring the assembled string rather than by
 * reserving a hand-computed character budget: a fixed reservation is wrong the
 * moment the base or the count text changes width, and getting it wrong clips
 * the marker off the end — the exact failure this function exists to prevent.
 */
export function buildDetail(decision: Omit<FeedDecision, 'detail'>, firstError: string | null): string {
  if (!decision.synced) {
    const err = firstError ? `: ${clip(firstError, ERROR_MAX)}` : '';
    return clip(`0 synced, ${decision.failed} failed${err}`, DETAIL_MAX);
  }
  const base = `${decision.added} added, ${decision.updated} updated, ${decision.pinned} vendor-pinned, ${decision.disagreements} disagreements`;
  if (decision.failed === 0) return clip(base, DETAIL_MAX);

  const notes = decision.writeFailures > 0 ? ` (${decision.writeFailures} cycle writes failed)` : '';
  const head = `${base}; ${decision.failed}/${decision.total} products failed: `;
  const all = decision.failedProducts;
  const countsOnly = `${base}; ${decision.failed}/${decision.total} products failed${notes}`;

  let kept = all.slice();
  let out = `${head}${kept.join(', ')}${notes}`;
  while (out.length > DETAIL_MAX && kept.length > 1) {
    kept = kept.slice(0, kept.length - 1);
    const omitted = all.length - kept.length;
    out = `${head}${kept.join(', ')}, +${omitted} more${notes}`;
  }
  if (out.length > DETAIL_MAX) return clip(countsOnly, DETAIL_MAX);
  return out;
}

/**
 * THE health contract. Pure: per-product outcomes in, one aggregate out.
 *
 * - `error`   — the pass synced nothing. Preserves the pre-existing
 *               total-failure contract (freshness stamp deliberately not
 *               advanced, so the console's 14-day staleness warning keeps
 *               counting from the last real sync).
 * - `degraded`— something landed AND at least one product is not clean. The
 *               false all-clear this replaces.
 * - `ok`      — every product clean and something landed.
 */
export function deriveFeedStatus(outcomes: readonly ProductOutcome[], counts: FeedCounts, firstError: string | null = null): FeedDecision {
  const added = counts.added | 0;
  const updated = counts.updated | 0;
  const synced = added + updated > 0;
  const failedProducts = outcomes.filter(productFailed).map((o) => o.product);
  const writeFailures = outcomes.reduce((n, o) => n + (o.writeFailures | 0), 0);
  const aggregate: FeedAggregate = !synced ? 'error' : failedProducts.length > 0 ? 'degraded' : 'ok';
  const partial = {
    aggregate,
    failed: failedProducts.length,
    total: outcomes.length,
    added,
    updated,
    pinned: counts.pinned | 0,
    disagreements: counts.disagreements | 0,
    failedProducts,
    writeFailures,
    synced,
  } satisfies Omit<FeedDecision, 'detail'>;
  return { ...partial, detail: buildDetail(partial, firstError) };
}

function parseJson<T>(raw: unknown, fallback: T): T {
  if (typeof raw !== 'string' || !raw) return fallback;
  try {
    const v = JSON.parse(raw);
    return v && typeof v === 'object' ? (v as T) : fallback;
  } catch {
    return fallback;
  }
}

/**
 * Read-side guards. The status values are operator-visible, so a hand-edited or
 * truncated setting must degrade to an empty view rather than crash the EOL
 * page or — worse — report a shape that looks healthy.
 */
export function parseProductStates(raw: unknown): Record<string, ProductState> {
  const v = parseJson<Record<string, ProductState>>(raw, {});
  const out: Record<string, ProductState> = {};
  for (const [k, s] of Object.entries(v)) {
    if (!s || typeof s !== 'object' || typeof s.ok !== 'boolean') continue;
    out[k] = s;
  }
  return out;
}

export function parseRunState(raw: unknown): FeedRunState | null {
  const v = parseJson<FeedRunState | null>(raw, null);
  return v && typeof v === 'object' && typeof v.runId === 'string' ? v : null;
}

/**
 * Merge this run's outcomes into the previously persisted per-product map.
 * `lastSuccessAt` carries forward: a product that fails this week must not
 * forget when it last worked, otherwise the staleness view resets to "now"
 * every time the feed breaks. Pure — unit-tested directly.
 */
export function mergeProductStates(
  previous: Record<string, ProductState> | null | undefined,
  outcomes: readonly ProductOutcome[],
  run: { runId: string; at: string },
): Record<string, ProductState> {
  const prev = previous && typeof previous === 'object' ? previous : {};
  const out: Record<string, ProductState> = {};
  for (const o of outcomes) {
    const before = prev[o.product];
    const clean = productClean(o);
    out[o.product] = {
      ok: clean,
      rows: o.rows | 0,
      writeFailures: o.writeFailures | 0,
      error: o.error ? clip(String(o.error), ERROR_MAX) : null,
      at: run.at,
      lastSuccessAt: clean ? run.at : before?.lastSuccessAt ?? null,
      runId: run.runId,
    };
  }
  // Keep products this pass never looked at (e.g. a scoped refresh) so their
  // staleness is not silently forgotten.
  for (const [k, v] of Object.entries(prev)) if (!(k in out) && v && typeof v === 'object') out[k] = v;
  return out;
}

export interface PersistInput {
  decision: FeedDecision;
  run: FeedRunState;
  outcomes: readonly ProductOutcome[];
  /** ISO stamp for the freshness key; ignored when the pass synced nothing. */
  now: string;
}

export interface PersistResult {
  /**
   * True only when the FULL verdict (status + detail + run record + per-product
   * map) is durable. A caller that reads this as `true` may serve the persisted
   * view; `false` means the console's copy of this pass is incomplete and every
   * reader must be told so (see unrecordedFeedPass).
   */
  recorded: boolean;
  /** Attempts made, 1..STATUS_WRITE_ATTEMPTS. Bounded — never retry-until-green. */
  attempts: number;
  /** Bounded cause when `recorded` is false; null when it is true. */
  error: string | null;
}

/** The one aggregate an operator can be given when the real one is unwritable. */
export const UNRECORDED_AGGREGATE: FeedAggregate = 'error';
const UNRECORDED_DETAIL = 'last pass verdict could not be recorded';

export function unrecordedDetail(error: string): string {
  return clip(`${UNRECORDED_DETAIL}: ${error}`, DETAIL_MAX);
}

// In-process marker for "a pass happened and its verdict did NOT reach the
// database". Process-global on purpose: the operator's console is served by this
// same process, and a locked-but-readable sqlite file is the normal shape of
// this failure (reads succeed, writes do not), so this is the rung that actually
// stops the console reading a stale `ok`. Cleared by the next full record, so a
// recovered feed heals itself. It is not a durable claim — if the process dies
// while the marker is set, the persisted status reverts to whatever the last
// successful record was, and the 14-day staleness warning (which never advances
// for an unrecorded pass) is the backstop.
let unrecordedPass: { at: string; error: string } | null = null;

export function unrecordedFeedPass(): { at: string; error: string } | null {
  return unrecordedPass ? { ...unrecordedPass } : null;
}

/**
 * Drop the in-process marker. Called on every full record; exported because the
 * marker is process-global by design and a test lane must be able to reset module
 * state between cases the same way the next weekly pass does.
 */
export function clearUnrecordedFeedStatus(): void {
  unrecordedPass = null;
}

/**
 * Commit the status triple + run record + per-product map in ONE transaction.
 * The freshness key is written only when rows actually landed, so a failed
 * pass cannot reset the console's staleness clock.
 *
 * The whole read+transaction unit is retried a BOUNDED number of times: the
 * read has to be inside the retry, because without the previous per-product map
 * there is nothing coherent to write (the merge is last-writer-wins across
 * replicas, which stays Task 18's lease's job — audit WK-021).
 *
 * NEVER THROWS. The caller's contract is that a broken status write must not
 * lose the rows the pass just synced, and must not reject the caller (the abort
 * path calls this from inside refreshLifecycleFeed's own catch, so a throw here
 * would escape as an unhandled rejection — the BE-035 class). What it does
 * instead of throwing is refuse to let the failure look healthy: it returns
 * `recorded: false` and arms the fail-closed markers described above.
 */
export async function persistFeedStatus(input: PersistInput): Promise<PersistResult> {
  const { decision, run, outcomes, now } = input;
  let last: unknown = null;
  for (let attempt = 1; attempt <= STATUS_WRITE_ATTEMPTS; attempt++) {
    try {
      await writeVerdictAtomically(decision, run, outcomes, now);
      clearUnrecordedFeedStatus();
      return { recorded: true, attempts: attempt, error: null };
    } catch (e) {
      last = e;
      if (attempt < STATUS_WRITE_ATTEMPTS) await sleep(RETRY_BACKOFF(attempt));
    }
  }
  const error = clip(String(last ?? 'unknown error'), ERROR_MAX);
  // Rung 2: one statement at a time, no transaction, no freshness stamp. This
  // is the rung that survives "only the multi-statement write was contended".
  try {
    await writeUnrecordedMarker(error);
  } catch {
    // Rung 3 (the in-process marker) is armed below regardless; it is the one
    // rung that cannot itself need the database.
  }
  unrecordedPass = { at: now, error };
  console.warn(
    `[lifecycle-feed] failed to persist feed status after ${STATUS_WRITE_ATTEMPTS} attempts: ${error.slice(0, 120)}`
  );
  return { recorded: false, attempts: STATUS_WRITE_ATTEMPTS, error };
}

/** Rung 1: the read + the all-or-nothing write, retried by the caller. */
async function writeVerdictAtomically(
  decision: FeedDecision,
  run: FeedRunState,
  outcomes: readonly ProductOutcome[],
  now: string
): Promise<void> {
  // Read-before-write for lastSuccessAt carry-forward. This read is
  // deliberately OUTSIDE the transaction below: with two replicas refreshing
  // at once the merge is last-writer-wins. Serialising runs is the Task 18
  // lease's job (audit WK-021), and guessing at a second ownership mechanism
  // here would be worse than the honest, documented race.
  const prevRow: any = await prisma.platformSetting.findUnique({ where: { key: KEY_PRODUCTS } });
  const products = mergeProductStates(parseJson<Record<string, ProductState>>(prevRow?.value, {}), outcomes, {
    runId: run.runId,
    at: run.finishedAt,
  });
  const runRow: FeedRunState = { ...run, status: decision.aggregate, failed: decision.failed, total: decision.total };

  const writes: any[] = [
    { key: KEY_STATUS, value: decision.aggregate },
    { key: KEY_DETAIL, value: decision.detail },
    { key: KEY_RUN, value: JSON.stringify(runRow) },
    { key: KEY_PRODUCTS, value: JSON.stringify(products) },
  ];
  if (decision.synced) writes.push({ key: KEY_UPDATED_AT, value: now });

  // Array-form $transaction: all-or-nothing, so a reader never sees a torn
  // status/detail/product-map triple. (Prisma 5's array form takes no
  // options object — only isolationLevel — so no timeout is passed here.)
  await prisma.$transaction(
    writes.map((w) => prisma.platformSetting.upsert({ where: { key: w.key }, update: { value: w.value }, create: { key: w.key, value: w.value } }))
  );
}

/**
 * Rung 2. Deliberately NOT a transaction and deliberately NOT the freshness
 * stamp: rows really did land, but a pass we cannot describe must not move the
 * console's "as of" clock forward. Two single-row upserts, in order, so a reader
 * that lands between them sees the conservative value (error, not ok).
 */
async function writeUnrecordedMarker(error: string): Promise<void> {
  const detail = unrecordedDetail(error);
  await prisma.platformSetting.upsert({
    where: { key: KEY_STATUS },
    update: { value: UNRECORDED_AGGREGATE },
    create: { key: KEY_STATUS, value: UNRECORDED_AGGREGATE },
  });
  await prisma.platformSetting.upsert({
    where: { key: KEY_DETAIL },
    update: { value: detail },
    create: { key: KEY_DETAIL, value: detail },
  });
}
