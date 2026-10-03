/**
 * Weekly EOL-date refresh from endoflife.date (offline-safe, never throws).
 *
 * The LifecycleRelease catalog is otherwise a hand-seeded snapshot and goes
 * stale silently; this worker re-syncs dates per [product, cycle] from the
 * public feed and records freshness in platformSetting so the UI can show
 * "Lifecycle data as of …" (+ a staleness warning past 14 days).
 *
 * Writer contract (lib/lifecycle-sync.ts): this module writes ONLY
 * LifecycleRelease rows + lifecycle_feed_* platformSetting keys + audit
 * events — never Device columns. Feed rows only ever overwrite eolDate (a
 * null feed date means "still supported", matching lifecycleStateFor);
 * extendedDate is set only when the feed provides an extended-support date
 * and is never clobbered with nulls.
 *
 * Freshness/health contract (worker/lifecycle-feed-status.ts): a pass that
 * synced SOMETHING while other products failed is `degraded`, not `ok`, and
 * the per-product outcome (ok/rows/lastError/lastSuccessAt/runId) is persisted
 * under the lifecycle_feed_* platformSetting keys. Before this split, any pass
 * with added+updated > 0 recorded `ok` and advanced the freshness stamp, so a
 * 15-of-16 product outage rendered as "Lifecycle data as of today" (audit
 * WK-020). Cycle-write failures are counted as product failures instead of
 * being logged and dropped. The five status keys are committed in one
 * transaction; cross-replica run ownership (audit WK-021) is the lease below and
 * is deliberately NOT a second status mechanism — the lease decides WHO runs,
 * the transaction decides WHAT was recorded.
 *
 * WK-021. `refreshLifecycleFeed()` takes a `lifecycle_feed` `OperationRun` row
 * as a cross-replica lease before it makes a single network request, renews it
 * per product, and releases it only after its verdict is durable. A replica that
 * is refused returns `declined: true` with the holder's identity, writes NOTHING
 * (a pass that did not run must never overwrite the status its owner is still
 * producing), and is counted in `lifecycleFeedLeaseDeclines()`. Before this, two
 * replicas both ran the full walk: duplicate egress, interleaved freshness
 * stamps, repeated audits, and a pass that did nothing was indistinguishable
 * from a pass that synced sixteen products.
 *
 * When the status write cannot land, the pass reports `statusRecorded: false`
 * and getFeedStatus() serves a fail-closed view instead of the previous pass's
 * `ok` — a contended write must never read as a healthy feed. See
 * lifecycle-feed-status.ts for the bounded retry / marker / in-process ladder.
 *
 * 3-date mapping (docs/eol-detection-prompt.md appendix — the feed's `eol`
 * field is NOT standard-end for every product):
 * - debian: eolDate comes from the feed `support` field (standard end), NOT
 *   `eol` (which is the LTS end). Mapping `eol` straight through once
 *   corrupted every Debian row's standard/extended split — locked by test.
 * - everything else: eolDate comes from `eol` as before.
 * - extendedDate comes from `extendedSupport` (v0) + the v1-style names;
 *   `support`/`eoasFrom` never map (not extended support).
 * Vendor-pin protection: rows whose source is NOT 'endoflife.date'
 * (e.g. 'canonical-esm', 'canonical-announce') are NEVER date-written —
 * the vendor beats the aggregator (2026-09-16 precedent: feed said ubuntu
 * 25.04 EOL 01-17, vendor announcement said 01-15). Feed-vs-pin
 * disagreements are counted and audited so drift surfaces instead of
 * silently winning. Windows '10'/'11' aggregate rows never match a feed
 * cycle name and are therefore never touched (hand-maintained mirrors).
 *
 * Startup cron lives at the bottom of this file (report/routes.ts shape:
 * first run 60s after boot, then every 7d, skipped when NODE_ENV=test).
 * lifecycle/routes.ts imports this module for its side effects; the exported
 * refreshLifecycleFeed() itself never self-skips so tests can call it
 * directly under NODE_ENV=test.
 */
import { prisma, isDbAvailable } from '../lib/prisma.js';
import { registerWorker, scheduleWorkerTick } from './worker-registry.js';
import {
  FEED_SETTING_KEYS,
  KEY_DETAIL,
  KEY_PRODUCTS,
  KEY_RUN,
  KEY_STATUS,
  KEY_UPDATED_AT,
  UNRECORDED_AGGREGATE,
  deriveFeedStatus,
  newRunId,
  parseProductStates,
  parseRunState,
  persistFeedStatus,
  unrecordedDetail,
  unrecordedFeedPass,
  type FeedAggregate,
  type FeedRunState,
  type ProductOutcome,
  type ProductState,
} from './lifecycle-feed-status.js';

export { FEED_SETTING_KEYS } from './lifecycle-feed-status.js';
export type { FeedAggregate, ProductState } from './lifecycle-feed-status.js';

// Exact normalizeOs product vocabulary (lib/lifecycle.ts OS_TOKENS minus
// 'unknown') — the lifecycle join only matches these verbatim, so the feed
// syncs exactly these. Rolling products (opensuse-tumbleweed, arch) are
// included for vocabulary completeness; their feed rows are unknown-tolerant
// (missing slug or dateless cycles keep old rows, never throw).
export const FEED_PRODUCTS = [
  'ubuntu',
  'debian',
  'linuxmint',
  'rhel',
  'centos',
  'almalinux',
  'rocky-linux',
  'oracle-linux',
  'fedora',
  'opensuse-leap',
  'opensuse-tumbleweed',
  'sles',
  'arch',
  'alpine',
  'windows-server',
  'windows',
] as const;

// endoflife.date slug overrides when the feed slug differs from our product
// token. All other products fetch 1:1 under their own token.
export const FEED_SLUG: Record<string, string> = {
  // endoflife.date tracks Leap under the 'opensuse' product; our token keeps
  // the '-leap' suffix so Leap vs Tumbleweed never collide in the join.
  'opensuse-leap': 'opensuse',
};

function feedSlugFor(product: string): string {
  return FEED_SLUG[product] ?? product;
}

// The lifecycle_feed_* keys live in lifecycle-feed-status.ts (the status
// contract and its atomic write belong together); re-exported above so this
// module's public surface is unchanged for its existing importers.

const FETCH_TIMEOUT_MS = 15000;
const POLITE_GAP_MS = 500;
const STALE_AFTER_DAYS = 14;

export interface FeedRefreshResult {
  added: number;
  updated: number;
  failed: number;
  pinned: number;
  disagreements: Array<{ product: string; cycle: string; field: string; pinned: string | null; feed: string | null }>;
  /** Aggregate health of this pass; `ok` only when every product is clean. */
  aggregate: FeedAggregate;
  /** Products that fetched nothing or had a cycle-write failure. */
  failedProducts: string[];
  /** Cycle-level write failures across the pass (were logged-and-dropped). */
  writeFailures: number;
  /** Identifier of this pass, stamped into the persisted run record. */
  runId: string;
  detail: string;
  /**
   * Whether this pass's VERDICT reached the database. Separate from
   * `aggregate` on purpose: `aggregate` describes the sync (known, and returned
   * to the caller even if nothing could be written), this describes whether the
   * console's copy of it is real. A caller that needs to warn must check this.
   */
  statusRecorded: boolean;
  /** Bounded cause when the verdict could not be recorded; null otherwise. */
  statusError: string | null;
  /**
   * WK-021. This pass did NOT run because another owner holds the feed lease.
   *
   * It is a first-class outcome and not an error path, because "somebody else is
   * already doing the work" is the correct answer for a second replica — but it
   * is NOT reported as a success either. Before the lease existed every replica
   * ran the full walk, so the two were indistinguishable: a pass that did
   * nothing and a pass that synced sixteen products both returned
   * `{added, updated, …}` and both advanced the freshness stamp.
   */
  declined?: boolean;
  /** The `OperationRun.owner` that holds the lease, when `declined`. */
  declinedBy?: string | null;
  /** Why this pass declined, in one operator-readable phrase. */
  declinedReason?: string | null;
}

export interface FeedStatus {
  updatedAt: string | null;
  status: string | null;
  detail: string | null;
  rows: number;
  /** Per-product durability: which families are stale, and since when. */
  products: Record<string, ProductState>;
  /** Products whose last clean run is older than the staleness window. */
  staleProducts: string[];
  runId: string | null;
  /**
   * Set when a pass ran and its verdict could NOT be recorded, so the console
   * view below is the previous pass's data plus a fail-closed status rather than
   * that previous pass's `ok`. Null whenever the persisted status is the truth.
   */
  unrecordedSince: string | null;
}

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

// ── WK-021: the cross-replica feed lease ─────────────────────────────────────
//
// The timer below self-schedules on import, and a module-level flag is not an
// ownership mechanism: `run-windows.ps1` starts one backend and Docker Compose
// declares one `backend` service, so nothing this repository SHIPS runs two
// replicas — but the row is filed against exactly that gap, and a deployment
// that scales the backend (or a second instance started by hand beside the
// first) would have both replicas running the same weekly walk at the same
// time. The blast radius is duplicate endoflife.date egress, interleaved
// freshness/status stamps, and repeated audit events — the `upsert`s make the
// ordinary writes idempotent, so the damage is duplicate work and
// non-attributable records rather than corruption.
//
// WHY `OperationRun` AND NOT A NEW TABLE. It already carries exactly the four
// things a lease needs — `kind`, `state`, `owner`, `leaseExpiresAt` — and
// `lib/operation-run.ts` already uses it for the per-device `lifecycle_sync`.
// The lease is a few statements against that table, so there is no schema
// change and no second mechanism to keep in step with the first.
//
// A DISTINCT `kind`, deliberately. `lifecycle_sync` means "sync ONE device's
// lifecycle rows" and its run ids are `lifecycle_sync:<deviceId>:<who>`; a
// global feed pass is a different operation, and folding it into that kind
// would put weekly feed runs into every per-device run listing
// (`listRuns('lifecycle_sync')` is an operator view).
export const FEED_RUN_KIND = 'lifecycle_feed';
export const FEED_RUN_ID = 'lifecycle_feed:endoflife.date:weekly';

/**
 * Lease length. A full pass is one HTTP fetch per product (15s timeout each)
 * plus a 500ms polite gap, so 16 products is at most ~4 minutes of network
 * time plus writes. 30 minutes sits comfortably above that and two orders of
 * magnitude below the 7-day interval, so a crashed owner is retried long
 * before the next scheduled pass — the whole point of a lease rather than a
 * lock. It is RENEWED per product anyway, so a pass that genuinely runs long
 * keeps its claim instead of being declared abandoned mid-write.
 */
export const FEED_LEASE_MS = 30 * 60 * 1000;

/** One identity per PROCESS, not per pass, like worker/ingest-lease.ts. */
const FEED_OWNER = `feed-${typeof process === 'undefined' ? '?' : process.pid}-${Math.random().toString(36).slice(2, 10)}`;

/** Test-only reader of this process's lease identity. */
export function lifecycleFeedOwner(): string {
  return FEED_OWNER;
}

let feedLeaseDeclines = 0;
/**
 * How many passes this process was refused by the lease. Exported because a
 * refusal nobody can observe is not a safety property, and because "one replica
 * is silently doing nothing" is precisely the failure the lease is supposed to
 * make visible rather than hide.
 */
export function lifecycleFeedLeaseDeclines(): number {
  return feedLeaseDeclines;
}
/** Test-only: read-and-reset, so one case's decline is not the next case's. */
export function __resetFeedLeaseDeclinesForTests(): void {
  feedLeaseDeclines = 0;
}

export interface FeedLease {
  claimed: boolean;
  owner?: string;
  /** The owner holding a live lease, when `claimed` is false. */
  heldBy?: string | null;
  reason?: string;
}

/**
 * Take the feed lease, or refuse. The refusal rule is the one that makes this
 * safe and it is the same rule `lib/operation-run.ts` uses for every other
 * operation: a row that is `running` with a LIVE lease is another owner's work
 * in progress, and taking it would run the same weekly walk twice concurrently.
 * Everything else is claimable, which is what lets a crashed owner be retried.
 */
export async function claimFeedLease(now: number = Date.now()): Promise<FeedLease> {
  const at = new Date(now);
  const expiry = new Date(now + FEED_LEASE_MS);
  const existing: any = await prisma.operationRun.findUnique({ where: { id: FEED_RUN_ID } });
  if (!existing) {
    try {
      await prisma.operationRun.create({
        data: {
          id: FEED_RUN_ID,
          kind: FEED_RUN_KIND,
          targetId: 'endoflife.date',
          tenantId: null,
          state: 'running',
          attempt: 1,
          step: 'feed',
          owner: FEED_OWNER,
          leaseExpiresAt: expiry,
          startedAt: at,
        } as any,
      });
      return { claimed: true, owner: FEED_OWNER };
    } catch (e: any) {
      // Two replicas raced the create; the primary key settles it and the
      // loser falls through to the same busy check below.
      if (e?.code !== 'P2002') throw e;
    }
  }
  const current: any = await prisma.operationRun.findUnique({ where: { id: FEED_RUN_ID } });
  if (!current) return { claimed: false, reason: 'lease row vanished mid-claim' };
  const leaseLive = current.leaseExpiresAt ? new Date(current.leaseExpiresAt).getTime() > now : false;
  if (current.state === 'running' && leaseLive) {
    return { claimed: false, heldBy: current.owner || null, reason: 'another replica holds a live feed lease' };
  }
  // Take it over: a crashed owner's `running` row, or a finished/abandoned one.
  // The previous `step` is CLEARED rather than carried, for the reason
  // operation-run.ts gives: this attempt has not reached it yet, and a stale
  // checkpoint is how a run comes to read as further along than it is.
  const taken = await prisma.operationRun.updateMany({
    where: { id: FEED_RUN_ID, attempt: current.attempt, state: current.state },
    data: { state: 'running', attempt: (current.attempt || 0) + 1, owner: FEED_OWNER, leaseExpiresAt: expiry, startedAt: at, finishedAt: null, step: 'feed', errorCode: null, errorText: null } as any,
  });
  if (taken.count !== 1) {
    // Someone moved the row between our read and this write. Refusing is the
    // safe direction: a second pass is cheap to lose, a concurrent one is not.
    const winner: any = await prisma.operationRun.findUnique({ where: { id: FEED_RUN_ID }, select: { owner: true, state: true } });
    return { claimed: false, heldBy: winner?.owner || null, reason: 'lost the takeover race' };
  }
  return { claimed: true, owner: FEED_OWNER };
}

/**
 * Extend our own claim. Compare-and-set on `(id, owner, state)`, so a pass that
 * has genuinely been REPLACED (our lease expired and another replica took it)
 * learns that instead of believing it still owns the feed. Returns false when
 * the claim is gone; the caller then stops the walk rather than writing over
 * the new owner.
 */
export async function renewFeedLease(now: number = Date.now()): Promise<boolean> {
  const res = await prisma.operationRun.updateMany({
    where: { id: FEED_RUN_ID, owner: FEED_OWNER, state: 'running' },
    data: { leaseExpiresAt: new Date(now + FEED_LEASE_MS) } as any,
  });
  return res.count === 1;
}

/** Publish the pass's terminal state and drop the claim. */
export async function releaseFeedLease(state: 'succeeded' | 'failed', now: number = Date.now(), error?: string | null): Promise<void> {
  try {
    await prisma.operationRun.updateMany({
      where: { id: FEED_RUN_ID, owner: FEED_OWNER },
      data: { state, finishedAt: new Date(now), leaseExpiresAt: null, step: null, errorCode: state === 'failed' ? 'LIFECYCLE_FEED_FAILED' : null, errorText: state === 'failed' ? (error || null) : null } as any,
    });
  } catch { /* the lease expires on its own; never fail a pass over this */ }
}

// Accept "2027-06-01" (+ optional time suffix); anything else → null.
function parseFeedDate(v: unknown): Date | null {
  if (typeof v !== 'string') return null;
  const m = v.trim().match(/^(\d{4}-\d{2}-\d{2})/);
  if (!m) return null;
  const d = new Date(m[1] + 'T00:00:00.000Z');
  return Number.isNaN(d.getTime()) ? null : d;
}

// The feed has two shapes and both drift over time — normalize to a cycle
// array or return null (caller skips the product with a warn, never throws).
function extractCycles(payload: any): any[] | null {
  if (!payload || typeof payload !== 'object') return null;
  if (Array.isArray(payload)) return payload;
  if (Array.isArray(payload.result)) return payload.result;
  if (payload.result && typeof payload.result === 'object') {
    for (const k of ['releases', 'cycles', 'data']) {
      if (Array.isArray(payload.result[k])) return payload.result[k];
    }
  }
  for (const k of ['releases', 'cycles', 'data']) {
    if (Array.isArray(payload[k])) return payload[k];
  }
  return null;
}

function cycleName(c: any): string | null {
  for (const k of ['cycle', 'name', 'releaseCycle', 'release', 'version']) {
    const v = c?.[k];
    if (typeof v === 'string' && v.trim()) return v.trim();
    if (typeof v === 'number' && Number.isFinite(v)) return String(v);
  }
  return null;
}

// Returns the eolDate to store, or undefined when the cycle carries no usable
// EOL info (caller skips the cycle so a dateless feed row can never flip a
// known-EOL release back to "supported").
function eolDateFromCycle(c: any): Date | null | undefined {
  // v1 shape: explicit isEol flag + eolFrom date.
  if (typeof c?.isEol === 'boolean') {
    if (!c.isEol) return null; // still supported
    return parseFeedDate(c.eolFrom ?? c.eol) ?? undefined;
  }
  // v0 shape: eol is a date string, false (supported), or true (EOL, no date).
  const e = c?.eol ?? c?.eolFrom;
  if (e === false) return null;
  if (e === true) return undefined;
  if (typeof e === 'string') return parseFeedDate(e) ?? undefined;
  return undefined;
}

// Only genuine extended-support dates map here. eoasFrom (end of ACTIVE
// support), v0 `support` (standard end) deliberately do NOT map: they are
// not extended support and must not touch extendedDate. v0 `extendedSupport`
// IS the ELTS/ESM/ESU end and maps (without it, Debian ELTS revisions like
// the 2026-09-16 bullseye->2031 update would never arrive automatically).
function extendedDateFromCycle(c: any): Date | null {
  for (const k of ['eoesFrom', 'extendedSupport', 'extendedSupportUntil', 'esmUntil', 'esuUntil', 'extendedUntil']) {
    const d = parseFeedDate(c?.[k]);
    if (d) return d;
  }
  return null;
}

// Products whose feed `eol` field is NOT the standard-support end. Debian:
// `eol` = LTS end, `support` = standard end — and our eolDate column means
// standard end (docs/eol-detection-prompt.md appendix). Every other feed
// product's `eol` already is the standard end.
const STANDARD_END_VIA_SUPPORT = new Set(['debian']);

// Standard-end date for the row, or undefined when the cycle carries no
// usable info (caller skips the cycle). For STANDARD_END_VIA_SUPPORT
// products the `support` field wins when present; otherwise (incl. v1
// shape) falls back to the shared eol logic — never null-clobbers from a
// merely-absent field.
function standardDateFromCycle(product: string, c: any): Date | null | undefined {
  if (STANDARD_END_VIA_SUPPORT.has(product) && c?.support !== undefined) {
    if (c.support === false) return null; // still supported
    if (c.support === true) return undefined;
    if (typeof c.support === 'string') return parseFeedDate(c.support) ?? undefined;
    return undefined;
  }
  return eolDateFromCycle(c);
}

// Sources the feed is allowed to overwrite. Anything else (vendor pins like
// 'canonical-esm' / 'canonical-announce') is authoritative over the
// aggregator and must survive the refresh untouched.
function isFeedOwned(source: unknown): boolean {
  return !source || source === 'endoflife.date';
}

function isoDay(d: Date | string | null | undefined): string | null {
  if (!d) return null;
  const t = new Date(d).getTime();
  return Number.isNaN(t) ? null : new Date(t).toISOString().slice(0, 10);
}

async function fetchJson(url: string): Promise<{ ok: boolean; status: number; json: any }> {
  const res = await fetch(url, { signal: AbortSignal.timeout(FETCH_TIMEOUT_MS) });
  if (!res.ok) return { ok: false, status: res.status, json: null };
  try {
    return { ok: true, status: res.status, json: await res.json() };
  } catch {
    return { ok: false, status: res.status, json: null };
  }
}

// v1 first, v0 fallback on non-200/unparseable. Returns { cycles: null } when
// the product cannot be synced (caller counts it failed, keeps old rows).
// Unknown-tolerant: unknown slugs, network errors, and unparseable payloads all
// degrade to cycles: null and never throw.
//
// The `error` string is load-bearing, not decoration: before this change the
// caller had no way to learn WHY a product failed (the null path never set the
// run's firstError), so a persisted `error` detail read "0 synced, 16 failed"
// with no cause at all. A transport failure and an HTTP 500 were also
// indistinguishable, which is exactly the diagnosability the status contract
// exists to provide.
async function fetchProductCycles(product: string): Promise<{ cycles: any[] | null; error: string | null }> {
  const slug = feedSlugFor(product);
  try {
    const v1 = await fetchJson(`https://endoflife.date/api/v1/products/${slug}`);
    if (v1.ok) {
      const cycles = extractCycles(v1.json);
      if (cycles) return { cycles, error: null };
      console.warn(`[lifecycle-feed] v1 unparseable for ${product} (slug ${slug}), trying v0`);
    }
    const v0 = await fetchJson(`https://endoflife.date/api/${slug}.json`);
    if (v0.ok) {
      const cycles = extractCycles(v0.json);
      if (cycles) return { cycles, error: null };
    }
    const error = `v1 http ${v1.status}, v0 http ${v0.status}`;
    console.warn(`[lifecycle-feed] skipping ${product}: ${error}`);
    return { cycles: null, error };
  } catch (e) {
    const error = String(e).slice(0, 160);
    console.warn(`[lifecycle-feed] skipping ${product}: ${error}`);
    return { cycles: null, error };
  }
}

async function auditFeed(action: 'lifecycle.feed_updated' | 'lifecycle.feed_failed', afterJson: any): Promise<void> {
  try {
    const mod: any = await import('../modules/audit/routes.js');
    if (mod.appendAudit) await mod.appendAudit({ action, targetType: 'lifecycle_feed', targetId: 'endoflife.date', afterJson });
  } catch {}
}

export async function refreshLifecycleFeed(products: readonly string[] = FEED_PRODUCTS): Promise<FeedRefreshResult> {
  const runId = newRunId();
  const startedAt = new Date().toISOString();
  const out: FeedRefreshResult = {
    added: 0,
    updated: 0,
    failed: 0,
    pinned: 0,
    disagreements: [],
    aggregate: 'ok',
    failedProducts: [],
    writeFailures: 0,
    runId,
    detail: '',
    // Fail-closed default: a result that never reached finish() (impossible
    // today, and a lie if it happened) must read as "not recorded", not ok.
    statusRecorded: false,
    statusError: null,
    declined: false,
    declinedBy: null,
    declinedReason: null,
  };
  // One record per product, in feed order. A product counts as clean only when
  // it fetched AND every cycle write succeeded.
  const outcomes: ProductOutcome[] = [];
  const note = (product: string): ProductOutcome => {
    const rec: ProductOutcome = { product, rows: 0, writeFailures: 0, error: null };
    outcomes.push(rec);
    return rec;
  };
  // Awaited, never fire-and-forget: the caller (and the console) must never
  // see this pass's return value before its verdict is durable, or a reader
  // that calls getFeedStatus() straight after races the write.
  const finish = async (nowIso: string, abortError?: string): Promise<FeedRefreshResult> => {
    const derived = deriveFeedStatus(
      outcomes,
      { added: out.added, updated: out.updated, pinned: out.pinned, disagreements: out.disagreements.length },
      outcomes.find((o) => o.error)?.error ?? abortError ?? null
    );
    // An aborted pass keeps the pre-existing `error` contract, and the
    // persisted verdict is the SAME object the caller returns — a status and a
    // detail from different runs is exactly what this change exists to stop.
    const decision = abortError
      ? { ...derived, aggregate: 'error' as const, detail: `refresh aborted: ${abortError}`.slice(0, 200) }
      : derived;
    out.aggregate = decision.aggregate;
    out.failed = decision.failed;
    out.failedProducts = decision.failedProducts;
    out.writeFailures = decision.writeFailures;
    out.detail = decision.detail;
    const run: FeedRunState = {
      runId,
      startedAt,
      finishedAt: nowIso,
      status: decision.aggregate,
      failed: decision.failed,
      total: decision.total,
    };
    // persistFeedStatus never rejects, so this await is not a throw risk. It IS
    // awaited to the end: the caller must never see the verdict before it is
    // (or is known not to be) durable.
    const persisted = await persistFeedStatus({ decision, run, outcomes, now: nowIso });
    out.statusRecorded = persisted.recorded;
    out.statusError = persisted.error;
    return out;
  };

  try {
    if (shuttingDown) {
      // P2 Task 24. Refuse the pass outright rather than starting a
      // network-and-write walk that `$disconnect` will cut in half: a partial
      // pass that still calls finish() persists a run record and a
      // `lifecycle.feed_updated` audit describing writes that never landed.
      console.warn('[lifecycle-feed] shutdown in progress — skipping this run');
      for (const product of products) note(product).error = 'shutdown in progress';
      return await finish(startedAt, 'shutdown in progress');
    }
    if (!(await isDbAvailable())) {
      console.warn('[lifecycle-feed] DB unavailable — keeping old lifecycle data');
      for (const product of products) note(product).error = 'database unavailable';
      return await finish(startedAt);
    }
    // ── WK-021: take the cross-replica lease, or refuse the pass. ────────────
    // Placed AFTER the DB check (so demo mode is untouched) and BEFORE the
    // first network request, because the whole point is that a second replica
    // must not make a single endoflife.date request.
    //
    // A decline deliberately does NOT call `finish()`. `finish()` persists the
    // feed status, and a replica that did not run must never overwrite the
    // status its owner is in the middle of producing — that is the same
    // torn-truth defect WK-020's atomic write was built to prevent, reached from
    // the other direction.
    const lease: FeedLease = await claimFeedLease().catch((e: any): FeedLease => ({ claimed: false, reason: `lease unavailable: ${String(e?.message || e).slice(0, 120)}` }));
    if (!lease.claimed) {
      feedLeaseDeclines++;
      out.declined = true;
      out.declinedBy = lease.heldBy ?? null;
      out.declinedReason = lease.reason || 'lease held elsewhere';
      // `aggregate: 'error'` on purpose: this pass synced nothing, and a
      // declined pass must never be readable as a healthy one. Nothing is
      // persisted, so the console keeps showing the last pass that really
      // landed, and the run row (state/owner/leaseExpiresAt) is the durable
      // record of who is doing the work.
      out.aggregate = 'error';
      out.detail = `declined: ${out.declinedReason}${lease.heldBy ? ` (owner ${lease.heldBy})` : ''}`.slice(0, 200);
      console.warn(`[lifecycle-feed] pass DECLINED — ${out.detail}`);
      return out;
    }
    const list = [...products];
    for (let i = 0; i < list.length; i++) {
      const product = list[i];
      const rec = note(product);
      const before = { added: out.added, updated: out.updated };
      // Renew per product, not once per pass. The lease is 30 minutes and a
      // slow 16-product walk with a 15s timeout each can approach that, and an
      // owner that has been REPLACED must stop writing rather than interleave
      // with the replica that took over.
      if (i > 0 && !(await renewFeedLease().catch(() => false))) {
        feedLeaseDeclines++;
        out.declined = true;
        out.declinedBy = null;
        out.declinedReason = 'lease lost mid-pass (expired and taken over)';
        out.aggregate = 'error';
        out.detail = `stopped mid-pass: ${out.declinedReason}`.slice(0, 200);
        console.warn(`[lifecycle-feed] ${out.detail} after ${i}/${list.length} products`);
        await releaseFeedLease('failed', Date.now(), out.declinedReason);
        return out;
      }
      // Checked per product, not once per pass: this is a multi-minute walk
      // with a polite gap, and a shutdown that lands halfway must stop it at
      // the next product boundary rather than at the end.
      if (shuttingDown) {
        rec.error = 'shutdown in progress';
        break;
      }
      try {
        const { cycles, error } = await fetchProductCycles(product);
        if (!cycles) {
          rec.error = error;
          continue;
        }
        for (const c of cycles) {
          try {
            const cycle = cycleName(c);
            if (!cycle) continue;
            const eolDate = standardDateFromCycle(product, c);
            if (eolDate === undefined) continue; // no usable EOL info — never clobber
            const existing: any = await prisma.lifecycleRelease.findUnique({
              where: { product_cycle: { product, cycle } },
            });
            if (existing && !isFeedOwned(existing.source)) {
              // Vendor-pinned row: the vendor beats the aggregator. Never
              // write; record a disagreement when the feed says otherwise so
              // drift surfaces in the audit instead of silently winning.
              out.pinned++;
              const extDate = extendedDateFromCycle(c);
              for (const [field, pin, feed] of [
                ['eolDate', isoDay(existing.eolDate), eolDate ? isoDay(eolDate) : null],
                ['extendedDate', isoDay(existing.extendedDate), extDate ? isoDay(extDate) : null],
              ] as Array<[string, string | null, string | null]>) {
                if (feed !== null && pin !== feed && out.disagreements.length < 25) {
                  out.disagreements.push({ product, cycle, field, pinned: pin, feed });
                }
              }
              continue;
            }
            const data: any = { eolDate, source: 'endoflife.date' };
            const extDate = extendedDateFromCycle(c);
            if (extDate) data.extendedDate = extDate; // only when provided — never null
            // estimated: projections clear once the feed fills a previously
            // dateless field; otherwise the human-owned flag is preserved.
            if (!existing) data.estimated = false;
            else if ((existing.eolDate == null && eolDate !== null) || (existing.extendedDate == null && extDate)) data.estimated = false;
            // extendedKind untouched: the feed carries no kind token in our vocabulary
            await prisma.lifecycleRelease.upsert({
              where: { product_cycle: { product, cycle } },
              update: data,
              create: { product, cycle, ...data },
            });
            if (existing) out.updated++;
            else out.added++;
          } catch (e) {
            // Was warn-and-continue with NO accounting, so a product whose
            // every cycle write failed still read clean. It is a failure now.
            rec.writeFailures++;
            rec.error = `cycle write: ${String(e).slice(0, 120)}`;
            console.warn(`[lifecycle-feed] skipping cycle for ${product}: ${String(e).slice(0, 120)}`);
          }
        }
      } catch (e) {
        rec.error = String(e).slice(0, 160);
        console.warn(`[lifecycle-feed] product ${product} failed: ${String(e).slice(0, 120)}`);
      }
      rec.rows = out.added - before.added + (out.updated - before.updated);
      if (i < list.length - 1) await sleep(POLITE_GAP_MS);
    }

    const result = await finish(new Date().toISOString());
    // WK-021: the claim is released only AFTER the verdict is durable, so a
    // second replica can never start on a pass whose status write has not
    // landed. `succeeded` is the only state `runIsComplete` accepts, and this
    // is the same table per-device lifecycle syncs use.
    await releaseFeedLease(result.aggregate === 'error' ? 'failed' : 'succeeded', Date.now(), result.detail);
    // Both audit payloads carry whether the verdict was RECORDED. A pass that
    // synced everything but could not write its own status is the case a
    // console.warn used to swallow, and the audit trail is where an operator
    // looks for it weeks later.
    if (result.aggregate === 'error') {
      await auditFeed('lifecycle.feed_failed', {
        failed: result.failed,
        failedProducts: result.failedProducts,
        error: outcomes.find((o) => o.error)?.error ?? null,
        runId,
        statusRecorded: result.statusRecorded,
        statusError: result.statusError,
      });
    } else {
      await auditFeed('lifecycle.feed_updated', {
        added: result.added,
        updated: result.updated,
        failed: result.failed,
        failedProducts: result.failedProducts,
        pinned: result.pinned,
        disagreements: result.disagreements,
        aggregate: result.aggregate,
        runId,
        statusRecorded: result.statusRecorded,
        statusError: result.statusError,
      });
    }
    return result;
  } catch (e) {
    // NEVER break the caller: total failure keeps old data, status error.
    console.warn(`[lifecycle-feed] refresh aborted: ${String(e).slice(0, 200)}`);
    const result = await finish(new Date().toISOString(), String(e).slice(0, 160));
    await auditFeed('lifecycle.feed_failed', { error: String(e).slice(0, 200), runId });
    // WK-021: an aborted pass still held the lease at this point (or never took
    // it, in which case this is a no-op — `releaseFeedLease` is scoped to OUR
    // owner). Dropping it here is what stops one crashed pass from blocking the
    // feed until the 30-minute lease expires.
    await releaseFeedLease('failed', Date.now(), String(e).slice(0, 160));
    return result;
  }
}

export async function getFeedStatus(): Promise<FeedStatus> {
  const rows = await prisma.lifecycleRelease.count();
  const settings = await prisma.platformSetting.findMany({ where: { key: { in: [...FEED_SETTING_KEYS] } } });
  const byKey = new Map(settings.map((s: any) => [s.key, s.value]));
  const products = parseProductStates(byKey.get(KEY_PRODUCTS));
  const run = parseRunState(byKey.get(KEY_RUN));
  // Per-product staleness, so a partially-broken feed shows WHICH families are
  // behind instead of one global "as of" date that hides them.
  const now = Date.now();
  const staleProducts = Object.entries(products)
    .filter(([, s]) => !s.lastSuccessAt || now - new Date(s.lastSuccessAt).getTime() > LIFECYCLE_FEED_STALE_AFTER_MS)
    .map(([p]) => p)
    .sort();
  // A pass whose verdict never reached the database leaves the persisted status
  // describing the PREVIOUS pass. Reporting that verbatim is the defect: the
  // console said `ok` over a feed that was not running, and `updatedAt` only
  // trips the 14-day warning weeks later. So the view fails closed — the
  // persisted verdict is replaced by the one thing that is certainly true
  // (this pass is unrecorded) until a full record lands. `updatedAt`,
  // `products` and `staleProducts` are deliberately NOT rewritten: they still
  // describe the last pass that really landed, and blanking them would destroy
  // the last-known-good data the console is using to show staleness at all.
  const unrecorded = unrecordedFeedPass();
  return {
    updatedAt: byKey.get(KEY_UPDATED_AT) ?? null,
    status: unrecorded ? UNRECORDED_AGGREGATE : (byKey.get(KEY_STATUS) ?? null),
    detail: unrecorded ? unrecordedDetail(unrecorded.error) : (byKey.get(KEY_DETAIL) ?? null),
    rows,
    products,
    staleProducts,
    runId: run?.runId ?? null,
    unrecordedSince: unrecorded?.at ?? null,
  };
}

export const LIFECYCLE_FEED_STALE_AFTER_MS = STALE_AFTER_DAYS * 86400000;

// Weekly cron - refresh EOL dates, also on startup after 60s (skip in test)
//
// P2 Task 24: armed through the worker registry, and latched by its stop hook.
// This is the longest-running tick in the process (it makes live egress per
// product with a polite gap between them), so it is the one most likely to be
// mid-flight when the drain window closes. Its `finish()` writes a run record
// and an audit event; a run that keeps going after `prisma.$disconnect` can
// publish a `lifecycle.feed_updated` audit for a partial write set, which is a
// claim about durable state that does not exist.
let shuttingDown = false;
/** Test-only reader; production has no way to clear the latch. */
export function lifecycleFeedShuttingDown(): boolean { return shuttingDown; }

if (process.env.NODE_ENV !== 'test') {
  const intervalMs = 7 * 24 * 60 * 60 * 1000;
  registerWorker({
    name: 'lifecycle-feed',
    stop: () => { shuttingDown = true; },
    timers: scheduleWorkerTick('lifecycle-feed', () => refreshLifecycleFeed(), {
      firstDelayMs: 60 * 1000,
      intervalMs,
    }),
  });
}
