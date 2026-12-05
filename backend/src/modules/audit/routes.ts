import { Router } from 'express';
import type { RequestHandler } from 'express';
import crypto from 'node:crypto';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { withDb, parseJsonField, isSqliteUrl, hasConfiguredDatabase } from '../../lib/db.js';
import { capArray } from '../../lib/cap.js';
import { VmrError } from '../../lib/errors.js';
import { requireRole } from '../../middleware/auth.js';
// THE canonical chain payload + verifier lives in lib/audit-chain.ts so the
// operator gate (scripts/chain-check.ts) verifies with the SAME code as this
// route instead of a weaker local copy. Re-exported here because the append
// path below, the report module and the suites all import them from the route.
import {
  AUDIT_CHAIN_VERSION, CHAIN_GENESIS, CHAIN_VERIFY_BUDGET_MS,
  CHAIN_VERIFY_SERIALIZATIONS_PER_EVENT, CHAIN_VERIFY_SHA256_PER_EVENT,
  CHAIN_VERIFY_TIMESTAMP_PARSES_PER_EVENT,
  chainPayload, eventMatches,
  sortedChain, verifyChainReport, verifyChainDetailed, verifyChain, verifyChainWindow,
} from '../../lib/audit-chain.js';
import { asyncHandler } from '../../middleware/async-handler.js';
import { verifyAuditCheckpoints } from '../../lib/audit-checkpoint-verify.js';
import { auditCheckpointReader, listAuditCheckpoints } from '../../lib/audit-checkpoint-store.js';
import {
  auditCheckpointTrustDir,
  loadAuditCheckpointKeyring,
  verifyAuditCheckpointBytes,
} from '../../lib/pki.js';
import { runAuditCheckpointPass } from '../../worker/audit-checkpoint.js';
import {
  AuditArchiveError,
  anchorAuditArchiveSegment,
  downloadAuditArchiveSegment,
  listAuditArchiveSegments,
  verifyIncrementalAuditChain,
} from '../../lib/audit-archive.js';
import type {
  AuditArchiveAnchor,
  AuditArchiveArtifact,
  AuditArchiveDownload,
  AuditArchiveSegmentRecord,
} from '../../lib/audit-archive.js';
import type { AuditIncrementalVerification } from '../../lib/audit-archive-verify.js';
import { AUDIT_ARCHIVE_MAX_PER_PASS, runAuditArchivePass } from '../../worker/audit-archive.js';
import type { AuditArchiveRunOptions, AuditArchiveRunOutcome } from '../../worker/audit-archive.js';
export {
  AUDIT_CHAIN_VERSION, CHAIN_VERIFY_BUDGET_MS,
  CHAIN_VERIFY_SERIALIZATIONS_PER_EVENT, CHAIN_VERIFY_SHA256_PER_EVENT,
  CHAIN_VERIFY_TIMESTAMP_PARSES_PER_EVENT,
  verifyChainDetailed, verifyChain,
} from '../../lib/audit-chain.js';
export const auditRouter = Router();

// Tenant scope for audit reads. Data reality: appendAudit stamps the LITERAL
// 't_default' on every row whose caller passes no tenantId (today: virtually
// all rows), so a naive `where: { tenantId: <real-id> }` would return NOTHING.
// Legacy platform rows ('t_default') belong to the `default` tenant's scope:
// default-tenant callers see [own-id + 't_default'], foreign callers see only
// their own id. `tenantFiltered` tells list endpoints whether the page can be
// chain-consecutive: foreign slices never are (window check must be nulled,
// not misreported), and default slices are only consecutive when no
// out-of-scope rows exist anywhere in the table.
// Exported for the report module (its auditEvents section needs the same
// legacy mapping; findings/devices/tasks use real tenantIds).
//
// READ THE SIGN OF `tenantFiltered` BEFORE CHANGING EITHER CATCH IN HERE,
// because the name reads backwards and both arms are correct in the direction
// they run. `chainVerdict` (below) reads `tenantFiltered: true` as
// `{chainValid: null, chainValidOf: 'none', chainScope: 'tenant-filtered'}` -
// NO verdict at all. `tenantFiltered: false` is the arm that lets
// `verifyChainWindow(page)` publish a `chainValid`. So:
//
//   - a foreign tenant, and a default tenant whose OUT-OF-SCOPE count could not
//     be performed, BOTH answer `true` = "this slice is filtered, I refuse to
//     certify a contiguous chain over it". A failed count is the CONSERVATIVE
//     arm, not a certificate of continuity it never verified, and a case in
//     src/modules/be066.test.ts pins that direction by injecting the failure.
//   - only `outside === 0` - a count that was actually performed and says there
//     is nothing outside the scope - answers `false`.
//
// BE-066, THE ARM THAT WAS NOT CONSERVATIVE: the default-tenant LOOKUP, five
// lines below. It read `.catch(() => null)`, so a failed read produced
// `isDefault === false`, which NARROWS the predicate from `[own-id,
// 't_default']` to `[own-id]` alone. Legacy rows are stamped with the literal
// 't_default', so a locked tenant table made the default tenant's audit page
// answer 200 with `events: []` and `total: 0` - "this tenant has no history",
// which is the statement BE-063 removed from `GET /audit/verify`. It is also
// the WRITE/READ ASYMPTOMY INVERTED: `appendAudit` is fail-closed by design (a
// configured database that cannot take the append throws
// `VmrError('DB_UNAVAILABLE')` and counts into `durableFailures`, which
// `GET /audit/verify` publishes as `durability`), so the read side of the same
// ledger was the only one that would publish a number it had not derived.
export async function auditScope(req: any): Promise<{ where: any; tenantFiltered: boolean }> {
  const { currentTenantId } = await import('../../lib/tenant.js');
  const tenantId = await currentTenantId(req);
  // Fail closed: an unresolvable tenant matches nothing (never the full
  // chain), and the slice is definitionally non-consecutive.
  if (!tenantId) return { where: { tenantId: { in: [] } }, tenantFiltered: true };
  // On the READ BOUNDARY, for the reason above. `withDb` answers three ways:
  // no DATABASE_URL runs the demo arm (`null` - there is no tenant table to ask,
  // and the memory chain carries literal 't_default' rows, so the caller's own
  // single-id scope is the demo answer); a CONFIGURED primary that is
  // unreachable, or whose query throws, answers 503 DB_UNAVAILABLE; a query
  // that RESOLVES with no default tenant answers `null` and nothing else. The
  // caller of this function is already inside `asyncHandler` (both audit routes)
  // or inside a try that answers 503 (modules/report/routes.ts), so a throw is
  // a shape every consumer already knows.
  const dflt: any = await withDb(
    () => prisma.tenant.findFirst({ where: { name: 'default' }, select: { id: true } }),
    () => null,
  );
  const isDefault = !!dflt && String(dflt.id) === String(tenantId);
  const scopeIds = isDefault ? [String(tenantId), 't_default'] : [String(tenantId)];
  const where: any = { tenantId: scopeIds.length === 1 ? scopeIds[0] : { in: scopeIds } };
  if (!isDefault) return { where, tenantFiltered: true };
  try {
    const outside = await prisma.auditEvent.count({ where: { tenantId: { notIn: scopeIds } } });
    return { where, tenantFiltered: outside > 0 };
  } catch {
    // BE-066: FAIL CLOSED, and this arm was already correct - `true` means
    // "this slice is tenant-filtered", which `chainVerdict` turns into
    // `chainValid: null, chainScope: 'tenant-filtered'`. A count that could not
    // be performed must NOT be read as `outside === 0`, which is the only value
    // that lets a window be certified. Changed on purpose? No: pinned on
    // purpose, by a case that injects exactly this failure and requires the
    // refusal. The route's OWN count and page read sit inside `withDb`, so a
    // store that is entirely unreadable answers 503 at the boundary rather than
    // reaching here at all.
    return { where, tenantFiltered: true };
  }
}

// Fallback in-memory chain when DB not available — real chain is in Prisma (sqlite file:./dev.db or postgres)
let chain: any[] = [];
let prevHash = CHAIN_GENESIS;
// Drop counter: capArray evicts oldest rows in memory-only mode; the count is
// surfaced via verify responses (chainScope 'fallback-truncated') so callers
// never mistake a truncated window for a full chain.
let fallbackDropped = 0;
export function getAuditFallbackDropped(): number { return fallbackDropped; }
export function __resetAuditFallbackForTests(): void { chain = []; prevHash = CHAIN_GENESIS; fallbackDropped = 0; }

// Append-only chain (v2): stored rows are NEVER rewritten. Legacy rows hashed
// with undefined-vs-null inconsistencies stay byte-identical on disk; the
// verifier tolerates them via the legacy payload variants (see
// chainPayloadVariants/eventMatches — a legacy match counts toward the
// `legacyTolerated` total surfaced by GET /verify, never silent), and the
// one-time migration below ONLY fills rows whose hash columns are NULL/'temp'
// (never updates an existing hash/prevHash). Chain version is tracked out-of-band in
// PlatformSetting `audit_chain_version` (= '2' after migration); new appends
// are v2-canonical by construction (see chainPayload). This keeps history
// tamper-evident: a rewrite would break every downstream link.
// One-time guard: a PlatformSetting marker row ensures history is never re-rewritten
// on every boot — after the first successful pass the flag short-circuits.
const LEGACY_MIGRATION_FLAG = 'audit_legacy_migration_done';
const CHAIN_VERSION_KEY = 'audit_chain_version';
async function migrateLegacyChain(): Promise<void> {
  try {
    const flag: any = await (prisma as any).platformSetting.findUnique({ where: { key: LEGACY_MIGRATION_FLAG } }).catch(() => null);
    if (flag) return;
  } catch {}
  let rows: any[] = [];
  try {
    rows = await prisma.auditEvent.findMany({ orderBy: [{ createdAt: 'asc' }, { id: 'asc' }] });
  } catch { return; }
  let prev = CHAIN_GENESIS;
  let filled = 0;
  for (const e of rows) {
    const needsFill = e.hashChain == null || e.hashChain === 'temp' || e.prevHash == null;
    const createdAt = e.createdAt?.toISOString ? e.createdAt.toISOString() : String(e.createdAt);
    if (!needsFill) {
      // Preserve original: advance the link using the STORED hash (do not
      // recompute/compare, never update). A legacy mismatch stays as-is;
      // verification reports it honestly instead of rewriting history.
      prev = e.hashChain || prev;
      continue;
    }
    const hashEvent = {
      id: e.id, tenantId: e.tenantId, actorId: e.actorId, action: e.action,
      targetType: e.targetType, targetId: e.targetId || null,
      beforeJson: parseJsonField(e.beforeJson), afterJson: parseJsonField(e.afterJson),
      createdAt, prevHash: prev,
    };
    const expected = crypto.createHash('sha256').update(chainPayload(hashEvent, prev)).digest('hex');
    await prisma.auditEvent.update({ where: { id: e.id }, data: { hashChain: expected, prevHash: prev } }).catch(() => {});
    filled++;
    prev = expected;
  }
  if (filled > 0) console.log(`[audit] filled ${filled} NULL-hash chain row(s) (existing hashes preserved, append-only v${AUDIT_CHAIN_VERSION})`);
  try {
    await (prisma as any).platformSetting.upsert({
      where: { key: LEGACY_MIGRATION_FLAG },
      update: { value: 'true' },
      create: { key: LEGACY_MIGRATION_FLAG, value: 'true' },
    }).catch(() => {});
    await (prisma as any).platformSetting.upsert({
      where: { key: CHAIN_VERSION_KEY },
      update: { value: AUDIT_CHAIN_VERSION },
      create: { key: CHAIN_VERSION_KEY, value: AUDIT_CHAIN_VERSION },
    }).catch(() => {});
  } catch {}
}

// In-process mutex for the memory fallback: parallel ingest batches
// (Promise.all across devices) can otherwise interleave appendMemory's
// read-prev/compute/push and fork prevHash during a DB outage. DB appends
// are already serialized (appendDb queue + transaction); this closes the
// same hole for outage-mode memory appends. FIFO chain, uncontended cost is
// one microtask; callers already await appendAudit.
let memQueue: Promise<void> = Promise.resolve();
function appendMemory(event: any): Promise<any> {
  const run = memQueue.then(() => appendMemoryInner(event));
  memQueue = run.then(() => undefined, () => undefined);
  return run;
}

function appendMemoryInner(event: any) {
  const hash = crypto.createHash('sha256').update(chainPayload(event, prevHash)).digest('hex');
  const entry = { ...event, prevHash, hashChain: hash, chainVersion: AUDIT_CHAIN_VERSION };
  prevHash = hash;
  chain.push(entry);
  // Cap the fallback chain (oldest dropped) — memory-only mode must stay bounded
  // on long DB outages; the DB hash chain remains the authoritative record.
  const before = chain.length;
  capArray(chain);
  if (chain.length < before) fallbackDropped += (before - chain.length);
  return entry;
}
// Serialize DB appends: read-prev + insert happens inside a transaction so SQLite's
// write lock prevents prevHash forks even across multiple processes.
// Postgres has no whole-DB write lock, so appendDbOnce takes a
// transaction-scoped advisory lock first (see below) for the same guarantee.
// Bounded queue (1000 chained ops): overflow throws 429+retry-after instead of
// unbounded promise-chain growth. Depth counts queued+running (incremented
// synchronously per caller, decremented when that caller's turn completes),
// so concurrent bursts correctly observe depth == burst size.
let appendQueue: Promise<any> = Promise.resolve();
let appendQueueDepth = 0;
const APPEND_QUEUE_MAX = 1000;
let migrationDone: Promise<void> | null = null;
export function getAuditQueueDepth(): number { return appendQueueDepth; }

// Degraded-audit counters (P1 Task 8). Appends that did not reach the durable
// hash chain are COUNTED here rather than being redirected into the memory chain
// and reported as success.
let memoryAppends = 0;
let durableFailures = 0;
let lastDegradedReason: string | null = null;

export interface AuditEventInput {
  action: string;
  targetType: string;
  targetId?: string;
  /** `null` is the system actor; omitted and the legacy pseudo id normalize to null. */
  actorId?: string | null;
  beforeJson?: any;
  afterJson?: any;
  tenantId?: string;
}

/** The one actor normalization rule for memory, single and batch appends. */
export function normalizeAuditActorId(actorId: string | null | undefined): string | null {
  return actorId === undefined || actorId === null || actorId === 'system' ? null : String(actorId);
}

/**
 * THE durable audit append, on a caller-supplied Prisma client.
 *
 * `client` is an interactive-transaction client when the caller must commit the
 * audit row in the SAME transaction as the state it describes — P1 Task 4 /
 * BE-007 does exactly that for enrollment, where a device identity without its
 * `device.enrolled` event (or the reverse) is an unbacked claim. Everything
 * else goes through `appendAudit`, which supplies its own transaction.
 *
 * Extracted from the previous `appendDbOnce` body so there is still exactly ONE
 * chain writer: the same prev-hash read, the same canonical hash, the same
 * strictly-increasing createdAt, the same advisory lock on PostgreSQL. Nothing
 * about the appended row or the chain shape changes for existing callers.
 */
export async function appendAuditDurable(client: any, event: AuditEventInput): Promise<any> {
  const e: any = { ...event, actorId: normalizeAuditActorId(event.actorId) };
  // BE-013: normalise the OPTIONAL field to an explicit `null` before it is
  // hashed, and for the same reason `targetId` and the JSON columns already are.
  //
  // THE DEFECT THIS FIXES, found by the suite this lane added and not by reading.
  // A caller that OMITS `actorId` left `e.actorId === undefined`. The hash is
  // taken over the in-memory object, and `JSON.stringify` DROPS a key whose value
  // is `undefined`; the INSERT omits the column too, so the STORED row has
  // `actorId: NULL`. The verifier then reads `null`, `chainPayload` emits
  // `"actorId":null`, and the recomputed hash does not match the stored one. So
  // every event written without an explicit actorId — which is most of them:
  // `user.created`/`user.updated`/`user.deleted`, `device.created`, the whole
  // system/telemetry vocabulary — made `GET /audit/verify` report
  // `chainValid: false` on a platform nobody had tampered with. The chain was
  // not forked and nothing was forged; the hash simply covered a payload shape
  // the row did not have. Stale `device.created` rows in a reused test database
  // reproduced it, and `write-durability.test.ts` now pins it: 20 interleaved
  // appends with no actorId, 10 of them through the durable boundary, and the
  // gate must report the chain intact.
  //
  // WHAT THIS IS NOT, because the first theory was wrong and the wrong theory
  // nearly shipped a locking change to the core boundary. It looked like a chain
  // FORK: `withDurableWrite` calls `appendAuditDurable` on its own transaction
  // client rather than through `appendQueue`, so a durable-write transaction and
  // a standalone append could in principle both read one head. Serializing the
  // two paths (in `withDurableWrite`, outside the transaction, so it cannot
  // deadlock on the write lock) changed the measurement by ZERO rows, and the
  // "forks" that first appeared were an artifact of the test walking a whole
  // table from a mid-chain seed. 20 interleaved appends produce 20 distinct
  // prevHash values. That change was therefore REVERTED and `lib/db.ts` is
  // untouched by this lane. The cross-process guarantee remains what it always
  // was: the transaction-scoped advisory lock above, for Postgres.
  if (!isSqliteUrl()) {
    // W3: two backend processes on Postgres could read the same chain head
    // and commit two rows with identical prevHash (fork). Serialize
    // cross-process appends with a transaction-scoped advisory lock —
    // released automatically at commit/rollback. SQLite skips this (its
    // write lock already serializes). Touches no JSON columns (pg-parity
    // clean); the key is a fixed literal, never user input.
    await client.$executeRaw`SELECT pg_advisory_xact_lock(hashtext('vmr_audit_chain'))`;
  }
  const id = e.id || ('a' + crypto.randomUUID().replace(/-/g, '').slice(0, 20));
  const prevRow: any = await client.auditEvent.findFirst({ orderBy: [{ createdAt: 'desc' }, { id: 'desc' }] });
  const prev = prevRow?.hashChain || CHAIN_GENESIS;
  // Ensure strictly-increasing createdAt so verifyChain's createdAt ordering is unambiguous
  let createdAt = new Date();
  if (prevRow && new Date(createdAt).getTime() <= new Date(prevRow.createdAt).getTime()) {
    createdAt = new Date(new Date(prevRow.createdAt).getTime() + 1);
  }
  const beforeJson = e.beforeJson == null ? null : (isSqliteUrl() ? JSON.stringify(e.beforeJson) : e.beforeJson);
  const afterJson = e.afterJson == null ? null : (isSqliteUrl() ? JSON.stringify(e.afterJson) : e.afterJson);
  // Hash over the EXACT row that will be stored (real id + real createdAt) — single INSERT, no placeholder
  const hashEvent = {
    id, tenantId: e.tenantId || 't_default', actorId: e.actorId, action: e.action,
    targetType: e.targetType, targetId: e.targetId || null,
    beforeJson: e.beforeJson ?? null, afterJson: e.afterJson ?? null,
    createdAt: createdAt.toISOString(), prevHash: prev,
  };
  const hash = crypto.createHash('sha256').update(chainPayload(hashEvent, prev)).digest('hex');
  await client.auditEvent.create({
    data: {
      id,
      tenantId: e.tenantId || 't_default',
      actorId: e.actorId,
      action: e.action,
      targetType: e.targetType,
      targetId: e.targetId || null,
      beforeJson,
      afterJson,
      createdAt,
      hashChain: hash,
      prevHash: prev,
    },
  });
  return { ...hashEvent, hashChain: hash, prevHash: prev };
}

async function appendDbOnce(event: any): Promise<any> {
  return prisma.$transaction(async (tx: any) => appendAuditDurable(tx, event), { timeout: 15000 });
}

async function appendDb(event: any): Promise<any> {
  // In-process mutex keeps per-process ordering; the transaction handles cross-process safety
  // Retry on SQLite lock contention (P2024 / "database is locked") so a busy-writer
  // spike doesn't push audit events into the in-memory fallback — that would drop
  // them from the durable DB hash chain. 3 attempts, 500ms/1500ms backoff; any
  // non-lock error (or exhausted retries) still returns the failure to appendAudit,
  // which falls back to memory exactly as before.
  // Bounded: if queue depth exceeds APPEND_QUEUE_MAX, throw immediately (caller maps to 429+retry-after).
  if (appendQueueDepth >= APPEND_QUEUE_MAX) {
    throw Object.assign(new Error('audit queue full — retry after 1s'), { status: 429, code: 'RATE_LIMITED', retryAfter: 1 });
  }
  const isLockError = (e: any): boolean => {
    const msg = String(e?.message ?? e ?? '');
    const code = String(e?.code ?? '');
    return code === 'P2024' || /database is locked|database table is locked/i.test(msg);
  };
  const maxAttempts = 3;
  const backoffMs = [500, 1500]; // delay before retry 2 and 3
  let lastErr: any;
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    appendQueueDepth++;
    const run = appendQueue.then(() => appendDbOnce(event)).finally(() => { appendQueueDepth = Math.max(0, appendQueueDepth - 1); });
    appendQueue = run.catch(() => {}); // keep the queue alive on errors
    try {
      return await run;
    } catch (e) {
      lastErr = e;
      if ((e as any)?.status === 429) throw e;
      if (!isLockError(e) || attempt === maxAttempts) throw e;
      console.warn(`[audit] SQLite lock contention, retry ${attempt}/${maxAttempts - 1}`, String(e).slice(0, 120));
      await new Promise((r) => setTimeout(r, backoffMs[attempt - 1]));
    }
  }
  throw lastErr; // unreachable (loop either returns or throws)
}
/**
 * Append an audit event.
 *
 * P1 Task 8 — DURABLE APPENDS. The memory chain is now reachable ONLY in
 * explicit demo mode (no DATABASE_URL). Previously ANY append failure quietly
 * landed the event in the in-memory chain and the caller saw a normal return
 * value, so:
 *
 *  - the event was absent from the durable hash chain the operator gate
 *    verifies (`GET /audit/verify` stays `chainValid: true` because the gap is
 *    invisible), and
 *  - every security-relevant mutation whose audit was best-effort (`try {} catch
 *    {}` at the call site) committed anyway, leaving an unbacked claim.
 *
 * A caller that needs the event committed WITH its mutation must not use this
 * function at all: use `withDurableWrite` (lib/db.ts), which puts the append in
 * the same transaction as the state and rolls the state back if the append
 * fails. This function is for the non-transactional, best-effort telemetry
 * writers, and it now fails loudly rather than lying.
 *
 * The returned receipt keeps every field of the appended event (callers read
 * `.id`) and ADDS `durable` / `degraded` / `degradedReason`, so a consumer can
 * see that a demo-mode append is not in the durable chain.
 */
export async function appendAudit(event: AuditEventInput) {
  // Explicit demo mode and nothing else may use the memory chain.
  if (!hasConfiguredDatabase()) {
    const entry: any = await appendMemory({
      id: 'a_' + Math.random().toString(36).slice(2, 6),
      tenantId: event.tenantId || 't_default',
      actorId: normalizeAuditActorId(event.actorId),
      action: event.action,
      targetType: event.targetType,
      targetId: event.targetId,
      beforeJson: event.beforeJson ?? null,
      afterJson: event.afterJson ?? null,
      createdAt: new Date().toISOString(),
    });
    memoryAppends++;
    return { ...entry, durable: false, degraded: true, degradedReason: 'demo-mode-no-database' };
  }
  // A configured database is the only durable chain. If it cannot be reached the
  // append is a retryable failure, never a memory event masquerading as one.
  const dbOk = await isDbAvailable();
  if (!dbOk) {
    durableFailures++;
    lastDegradedReason = 'database-unavailable';
    throw new VmrError('DB_UNAVAILABLE', 'Audit append could not be made durable - retry the request');
  }
  try {
    // id/createdAt are minted inside appendDbOnce (uuid + monotonic timestamp)
    const appended: any = await appendDb({
      tenantId: event.tenantId || 't_default',
      // The shared normalizer maps only omitted and the legacy pseudo id to
      // null; every other id is persisted so the User FK can reject a bad
      // attribution instead of silently erasing it.
      actorId: normalizeAuditActorId(event.actorId),
      action: event.action,
      targetType: event.targetType,
      targetId: event.targetId,
      beforeJson: event.beforeJson ?? null,
      afterJson: event.afterJson ?? null,
    });
    return { ...appended, durable: true, degraded: false };
  } catch (e) {
    // 429 (queue full) is a back-pressure refusal with its own retry-after and
    // must reach the caller as itself, not be flattened into a 503.
    if ((e as any)?.status === 429) {
      durableFailures++;
      lastDegradedReason = 'queue-full';
      throw e;
    }
    durableFailures++;
    lastDegradedReason = 'append-failed';
    console.warn('[audit] durable append failed; NOT falling back to memory', String(e).slice(0, 150));
    throw new VmrError('DB_UNAVAILABLE', 'Audit append could not be made durable - retry the request', String(e).slice(0, 200));
  }
}

/**
 * Append MANY audit events as ONE chained transaction.
 *
 * The per-finding audit rows F-03 added to the inventory resolvers would
 * otherwise cost ~3N serial transactions on the highest-N ingest path (a
 * 4,074-finding purge is on record). The chain semantics are identical to
 * `appendAudit`: one head read, one advisory lock, createdAt strictly
 * increasing, each row's prevHash the previous row's hash. The queue and the
 * retry-on-lock behaviour are shared with the single-append path.
 *
 * Returns the number appended. Throws (never falls back to memory) when a
 * configured database cannot take the batch, exactly like `appendAudit`.
 */
export async function appendAuditBatch(events: AuditEventInput[]): Promise<{ count: number; durable: boolean }> {
  const list = Array.isArray(events) ? events.filter(Boolean) : [];
  if (!list.length) return { count: 0, durable: hasConfiguredDatabase() };
  if (!hasConfiguredDatabase()) {
    for (const e of list) await appendAudit(e);
    return { count: list.length, durable: false };
  }
  if (!(await isDbAvailable())) {
    durableFailures++;
    lastDegradedReason = 'database-unavailable';
    throw new VmrError('DB_UNAVAILABLE', 'Audit batch could not be made durable - retry the request');
  }
  try {
    const count = await appendDbBatch(list);
    return { count, durable: true };
  } catch (e) {
    if ((e as any)?.status === 429) {
      durableFailures++;
      lastDegradedReason = 'queue-full';
      throw e;
    }
    durableFailures++;
    lastDegradedReason = 'append-failed';
    console.warn('[audit] durable batch append failed; NOT falling back to memory', String(e).slice(0, 150));
    throw new VmrError('DB_UNAVAILABLE', 'Audit batch could not be made durable - retry the request', String(e).slice(0, 200));
  }
}

/**
 * Append MANY audit events on a caller-supplied transaction client.
 *
 * This is the batch twin of `appendAuditDurable`: callers that change a chunk
 * of findings can commit those changes and every required per-finding event in
 * ONE transaction. It deliberately performs no transaction of its own and no
 * availability/fallback handling; the caller owns commit/rollback.
 */
export async function appendAuditBatchDurable(client: any, events: AuditEventInput[]): Promise<number> {
  const list = Array.isArray(events) ? events.filter(Boolean) : [];
  if (!list.length) return 0;
  if (!isSqliteUrl()) {
    await client.$executeRaw`SELECT pg_advisory_xact_lock(hashtext('vmr_audit_chain'))`;
  }
  const prevRow: any = await client.auditEvent.findFirst({ orderBy: [{ createdAt: 'desc' }, { id: 'desc' }] });
  let prev = prevRow?.hashChain || CHAIN_GENESIS;
  let lastAt = prevRow ? new Date(prevRow.createdAt).getTime() : 0;
  const sqlite = isSqliteUrl();
  const rows: any[] = [];
  for (const event of list) {
    const id = 'a' + crypto.randomUUID().replace(/-/g, '').slice(0, 20);
    let ms = Date.now();
    if (ms <= lastAt) ms = lastAt + 1;
    const createdAt = new Date(ms);
    lastAt = ms;
    const actorId = normalizeAuditActorId(event.actorId);
    const beforeStored = event.beforeJson == null ? null : (sqlite ? JSON.stringify(event.beforeJson) : event.beforeJson);
    const afterStored = event.afterJson == null ? null : (sqlite ? JSON.stringify(event.afterJson) : event.afterJson);
    const hashEvent = {
      id,
      tenantId: event.tenantId || 't_default',
      actorId,
      action: event.action,
      targetType: event.targetType,
      targetId: event.targetId || null,
      beforeJson: event.beforeJson ?? null,
      afterJson: event.afterJson ?? null,
      createdAt: createdAt.toISOString(),
      prevHash: prev,
    };
    const hash = crypto.createHash('sha256').update(chainPayload(hashEvent, prev)).digest('hex');
    rows.push({
      id,
      tenantId: event.tenantId || 't_default',
      actorId,
      action: event.action,
      targetType: event.targetType,
      targetId: event.targetId || null,
      beforeJson: beforeStored,
      afterJson: afterStored,
      createdAt,
      hashChain: hash,
      prevHash: prev,
    });
    prev = hash;
  }
  await client.auditEvent.createMany({ data: rows });
  return rows.length;
}

async function appendDbBatchOnce(events: AuditEventInput[]): Promise<number> {
  return prisma.$transaction((tx: any) => appendAuditBatchDurable(tx, events), { timeout: 30000 });
}

async function appendDbBatch(events: AuditEventInput[]): Promise<number> {
  if (appendQueueDepth >= APPEND_QUEUE_MAX) {
    throw Object.assign(new Error('audit queue full — retry after 1s'), { status: 429, code: 'RATE_LIMITED', retryAfter: 1 });
  }
  const isLockError = (e: any): boolean => {
    const msg = String(e?.message ?? e ?? '');
    const code = String(e?.code ?? '');
    return code === 'P2024' || /database is locked|database table is locked/i.test(msg);
  };
  const maxAttempts = 3;
  const backoffMs = [500, 1500];
  let lastErr: any;
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    appendQueueDepth++;
    const run = appendQueue.then(() => appendDbBatchOnce(events)).finally(() => { appendQueueDepth = Math.max(0, appendQueueDepth - 1); });
    appendQueue = run.catch(() => {});
    try {
      return await run;
    } catch (e) {
      lastErr = e;
      if ((e as any)?.status === 429) throw e;
      if (!isLockError(e) || attempt === maxAttempts) throw e;
      console.warn(`[audit] SQLite lock contention (batch), retry ${attempt}/${maxAttempts - 1}`, String(e).slice(0, 120));
      await new Promise((r) => setTimeout(r, backoffMs[attempt - 1]));
    }
  }
  throw lastErr;
}

/**
 * Degraded-audit state, exposed for the demo-mode receipt and for an operator
 * probe. `degraded` is true whenever events have landed somewhere other than the
 * durable hash chain, which in a configured deployment means the appends FAILED
 * (they are counted, not silently redirected) and in demo mode means the memory
 * chain is the only chain there is.
 */
export function auditDegradedState(): { degraded: boolean; reason: string | null; memoryAppends: number; durableFailures: number; fallbackDropped: number } {
  return {
    degraded: memoryAppends > 0 || durableFailures > 0,
    reason: lastDegradedReason,
    memoryAppends,
    durableFailures,
    fallbackDropped,
  };
}

export function __resetAuditDegradedForTests(): void {
  memoryAppends = 0;
  durableFailures = 0;
  lastDegradedReason = null;
}
export async function getAuditChain() {
  const dbOk = await isDbAvailable();
  if (dbOk) {
    try {
      await ensureMigration();
      const dbChainDesc: any[] = await prisma.auditEvent.findMany({ orderBy: [{ createdAt: 'desc' }, { id: 'desc' }] });
      return dbChainDesc.map((e: any) => ({ ...e, beforeJson: parseJsonField(e.beforeJson), afterJson: parseJsonField(e.afterJson), createdAt: e.createdAt.toISOString() }));
    } catch {}
  }
  return chain;
}

// Run the legacy-chain migration at most once per process (and serialize concurrent callers)
function ensureMigration(): Promise<void> {
  if (!migrationDone) migrationDone = migrateLegacyChain().catch((e) => { console.warn('[audit] migration failed', String(e).slice(0, 150)); });
  return migrationDone;
}

// Kick off migration on module load (startup-only, never during request handling)
ensureMigration();

// seed fallback only if DB not seeded (real seed is via prisma seed.ts and DB).
// Never seed fake events in production — the memory fallback stays empty there.
if (process.env.NODE_ENV !== 'production' && chain.length === 0) {
  appendMemory({ id: 'a_001', tenantId: 't_default', actorId: 'u_admin', action: 'device.enrolled', targetType: 'device', targetId: 'dev_001', beforeJson: null, afterJson: { hostname: 'WKS-012' }, createdAt: new Date(Date.now()-86400000).toISOString() });
  appendMemory({ id: 'a_002', tenantId: 't_default', actorId: 'u_analyst', action: 'finding.triaged', targetType: 'finding', targetId: 'f_002', beforeJson: { status: 'open' }, afterJson: { status: 'triaged' }, createdAt: new Date().toISOString() });
  appendMemory({ id: 'a_003', tenantId: 't_default', actorId: 'u_operator', action: 'remediation.approved', targetType: 'remediation', targetId: 't_001', beforeJson: { status: 'pending_approval' }, afterJson: { status: 'scheduled' }, createdAt: new Date().toISOString() });
}

// Full-chain verification: recomputes the ENTIRE hash chain with verifyChain
// (not the windowed check). Read-only; same RBAC as the other audit GET
// routes (any authenticated role via the global GET guard, no extra gate).
// Returns { chainValid, valid (alias), events, checkedAt } plus the explicit
// BE-001 budget metadata (verifiedEvents, durationMs, budgetMs, withinBudget,
// msPerEvent) — a verification that cannot say what it cost cannot be held to
// a cost, and the pre-fix route had no number at all.
async function fullAuditVerification(req: any): Promise<any> {
  return withDb<any>(async () => {
    // The hash chain is append-only and links across tenants, so validity is
    // a GLOBAL structural property (a per-tenant slice cannot be verified
    // honestly). Bodies never leave this endpoint - only the verdict plus a
    // tenant-scoped event count, so no foreign content is disclosed.
    const scope = await auditScope(req);
    // MERGE RESOLUTION (P1-T8 onto P1-T1). Both lanes rewrote this handler. T1's
    // side is kept wholesale because it is strictly the better implementation -
    // the scoped COUNT runs concurrently with the ledger read instead of after the
    // recompute, rows are normalised IN PLACE rather than copied into a second
    // array (the map used to double the peak object graph of a 100k-event
    // ledger, measured 348 MB rss at 50k rows), and the response carries the
    // verifier's own budget metadata. T8's contribution to this handler was a
    // single field, `durability: auditDegradedState()`, which is added to BOTH
    // arms below so a degraded audit chain is visible on the same endpoint that
    // reports its validity. T8's version of the same code path - spread-copy plus
    // a sequential count plus `verifyChain` - is discarded, not merged.
    //
    // The scoped count is a cheap indexed COUNT and does not depend on the
    // rows, so it runs CONCURRENTLY with the ledger read instead of after the
    // recompute (same pairing the list route below already uses).
    const [rows, scoped] = await Promise.all([
      prisma.auditEvent.findMany({ orderBy: [{ createdAt: 'asc' }, { id: 'asc' }] }) as Promise<any[]>,
      prisma.auditEvent.count({ where: scope.where }).catch(() => -1),
    ]);
    // Normalize the rows IN PLACE rather than mapping them into a second array
    // of spread copies: this is the whole table, so the map used to double the
    // peak object graph of a 100k-event ledger (measured 348 MB rss at 50k
    // rows) for data only the verifier reads. `rows` is a fresh result of this
    // query and is used nowhere else, and the response carries no row bodies,
    // so nothing observable depends on leaving it untouched.
    for (const e of rows) {
      e.beforeJson = parseJsonField(e.beforeJson);
      e.afterJson = parseJsonField(e.afterJson);
      if (e.createdAt && typeof e.createdAt.toISOString === 'function') e.createdAt = e.createdAt.toISOString();
    }
    const chainReport = verifyChainReport(rows);
    return {
      chainValid: chainReport.valid, valid: chainReport.valid, legacyTolerated: chainReport.legacyTolerated,
      events: scoped < 0 ? rows.length : scoped,
      verifiedEvents: chainReport.events,
      checkedAt: new Date().toISOString(),
      durationMs: chainReport.durationMs,
      budgetMs: chainReport.budgetMs,
      withinBudget: chainReport.withinBudget,
      msPerEvent: chainReport.msPerEvent,
      chainVersion: AUDIT_CHAIN_VERSION, chainScope: 'db',
      // P1-T8: a failed DURABLE audit append is counted here, so the endpoint
      // that reports whether the chain is valid also reports whether the audit
      // trail behind it is complete.
      durability: auditDegradedState(),
    };
  }, async () => {
    // Truncated fallback: the in-memory chain is not the ledger, so it is not
    // verified at all (the pre-existing contract) — but the metadata keys stay
    // present so a caller can read one shape.
    const truncated = fallbackDropped > 0;
    const report = truncated ? null : verifyChainReport(chain);
    const chainValid = truncated ? null : report!.valid;
    return {
      chainValid, valid: chainValid, events: chain.length,
      verifiedEvents: report ? report.events : 0,
      checkedAt: new Date().toISOString(),
      durationMs: report ? report.durationMs : 0,
      budgetMs: CHAIN_VERIFY_BUDGET_MS,
      withinBudget: report ? report.withinBudget : null,
      msPerEvent: report ? report.msPerEvent : 0,
      chainVersion: AUDIT_CHAIN_VERSION, chainScope: truncated ? 'fallback-truncated' : 'fallback',
      fallbackDropped,
      // P1-T8: same field on the fallback arm, so the shape is one shape.
      durability: auditDegradedState(),
    };
  });
}

export interface AuditVerifyRouteDependencies {
  /** A configured primary that can be asked; demo mode answers false here. */
  databaseAvailable(): Promise<boolean>;
  scopedEventCount(req: any): Promise<number>;
  verifyIncremental(req: any): Promise<AuditIncrementalVerification>;
}

/**
 * `GET /audit/verify` dispatch.
 *
 * Default (no `mode`, or `mode=full`) is the unchanged full-chain contract.
 * `mode=incremental` reads the archive-anchored checkpoint prefix and the
 * unsealed tail only. It reports `sealedPrefixContentVerified: true` only when
 * the archive verifier actually returned success AND named no fallback; a
 * missing/invalid/tampered archive is a non-success result, never a silent full
 * scan and never a false content claim.
 */
export function createAuditVerifyHandler(deps: AuditVerifyRouteDependencies): RequestHandler {
  return asyncHandler(async (req, res) => {
    const rawMode = req.query?.mode;
    const mode = rawMode === undefined || rawMode === '' ? 'full' : String(rawMode);
    if (mode !== 'full' && mode !== 'incremental') {
      return res.status(400).json({ error: 'mode must be full or incremental', code: 'VALIDATION' });
    }
    if (mode === 'full') {
      return res.json(await fullAuditVerification(req));
    }
    if (!(await deps.databaseAvailable())) {
      return res.status(503).json({ error: 'Incremental audit verification requires the database', code: 'DB_UNAVAILABLE' });
    }
    let scoped = -1;
    try { scoped = await deps.scopedEventCount(req); } catch { scoped = -1; }
    let result: AuditIncrementalVerification;
    try {
      result = await deps.verifyIncremental(req);
    } catch (error) {
      if (error instanceof AuditArchiveError && error.statusCode === 503) {
        return res.status(503).json({ error: error.message, code: 'DB_UNAVAILABLE' });
      }
      throw error;
    }
    const tailEvents = Array.isArray(result.tailEvents) ? result.tailEvents.length : 0;
    const sealedPrefixContentVerified = result.valid === true
      && result.sealedPrefixContentVerified === true
      && result.fallback === null;
    res.json({
      mode: 'incremental',
      chainValid: result.valid,
      valid: result.valid,
      checkpointValid: result.checkpointValid,
      sealedPrefixContentVerified,
      verificationScope: result.verificationScope,
      archiveSegmentsVerified: result.archiveSegmentsVerified,
      attestedEvents: result.attestedEvents,
      verifiedEvents: result.attestedEvents,
      events: scoped >= 0 ? scoped : result.attestedEvents + tailEvents,
      tailEvents,
      newestCheckpointSeq: result.newest?.seq ?? null,
      chainVersion: AUDIT_CHAIN_VERSION,
      chainScope: 'db',
      failures: result.failures,
      limitations: result.limitations,
      fallback: result.fallback,
      checkedAt: new Date().toISOString(),
      durability: auditDegradedState(),
    });
  });
}

auditRouter.get('/verify', createAuditVerifyHandler({
  databaseAvailable: () => isDbAvailable(),
  scopedEventCount: async (req) => {
    try {
      const scope = await auditScope(req);
      return await prisma.auditEvent.count({ where: scope.where });
    } catch {
      return -1;
    }
  },
  verifyIncremental: () => verifyIncrementalAuditChain(),
}));

/* ------------------------------------------------------------------ *
 * F-10: signed audit checkpoints
 *
 * These routes expose the scale-preserving prefix attestation. The sealed
 * prefix count/continuity check is supplemental: /audit/verify remains the
 * authoritative full-chain content verdict. Tail event BODIES are counted here,
 * never returned, because this is a read-role route and the tail spans tenants.
 * ------------------------------------------------------------------ */
function checkpointKeyringConfigured(): boolean {
  try {
    loadAuditCheckpointKeyring(auditCheckpointTrustDir());
    return true;
  } catch {
    return false;
  }
}

auditRouter.get('/checkpoints', asyncHandler(async (_req, res) => {
  if (!(await isDbAvailable())) return res.status(503).json({ error: 'Audit checkpoints require DB', code: 'DB_UNAVAILABLE' });
  const checkpoints = await listAuditCheckpoints();
  res.json({
    checkpoints,
    keyringConfigured: checkpointKeyringConfigured(),
    verificationScope: 'CHECKPOINT_CONTINUITY_AND_UNSEALED_TAIL_CONTENT',
    sealedPrefixContentVerified: false,
    limitations: [{
      code: 'SEALED_PREFIX_CONTENT_NOT_VERIFIED',
      message: 'Sealed event bodies are not read or re-hashed; checkpointValid does not verify sealed-prefix content.',
    }],
  });
}));

auditRouter.get('/checkpoints/verify', asyncHandler(async (_req, res) => {
  if (!(await isDbAvailable())) return res.status(503).json({ error: 'Audit checkpoints require DB', code: 'DB_UNAVAILABLE' });
  const verification = await verifyAuditCheckpoints(
    auditCheckpointReader(),
    (input) => verifyAuditCheckpointBytes(input.bytes, input.signature, input.keyId, input.keyFingerprint),
  );
  const { tailEvents, ...safe } = verification;
  res.json({
    ...safe,
    tailEvents: tailEvents.length,
    keyringConfigured: checkpointKeyringConfigured(),
  });
}));

auditRouter.post('/checkpoints/run', requireRole('SuperAdmin'), asyncHandler(async (req, res) => {
  // A manual run may explicitly close the grace window (0) for an operator who
  // wants the current prefix sealed now. It is bounded here; the scheduled
  // worker keeps the default one-hour grace.
  const rawGrace = req.query?.graceMs ?? req.body?.graceMs;
  const graceMs = rawGrace === undefined ? undefined : Number(rawGrace);
  if (graceMs !== undefined && (!Number.isSafeInteger(graceMs) || graceMs < 0)) {
    return res.status(400).json({ error: 'graceMs must be a non-negative safe integer', code: 'VALIDATION' });
  }
  const outcome = await runAuditCheckpointPass(new Date(), { graceMs });
  if (!outcome.ran) {
    const status = outcome.declined === 'database-unavailable' ? 503 : 409;
    return res.status(status).json({ ok: false, ...outcome });
  }
  res.json({ ok: true, ...outcome });
}));

/* ------------------------------------------------------------------ *
 * F-10 copy-on-write audit archives
 *
 * These routes list, seal, download and anchor the global archive stream. The
 * audit chain crosses tenants, so the archive stream is NOT tenant-filtered.
 * Downloading returns the exact signed bytes; the anchor carries no event
 * bodies. Nothing here deletes or rewrites an AuditEvent row.
 * ------------------------------------------------------------------ */
export interface AuditArchiveRouteDependencies {
  databaseAvailable(): Promise<boolean>;
  list(): Promise<AuditArchiveSegmentRecord[]>;
  run(options?: AuditArchiveRunOptions): Promise<AuditArchiveRunOutcome>;
  download(checkpointSeq: number, artifact: AuditArchiveArtifact): Promise<AuditArchiveDownload>;
  anchor(checkpointSeq: number): Promise<AuditArchiveAnchor>;
}

function archiveSeq(raw: unknown): number | null {
  const value = typeof raw === 'string' ? raw.trim() : '';
  if (!/^[1-9]\d{0,15}$/.test(value)) return null;
  const seq = Number(value);
  return Number.isSafeInteger(seq) ? seq : null;
}

/** Map a service refusal without inventing a verdict; unexpected throws funnel. */
function archiveFailure(res: any, error: unknown): boolean {
  if (error instanceof AuditArchiveError) {
    res.status(error.statusCode).json({ error: error.message, code: error.code });
    return true;
  }
  return false;
}

export function registerAuditArchiveRoutes(router: Router, deps: AuditArchiveRouteDependencies): void {
  router.get('/archives', asyncHandler(async (_req, res) => {
    if (!(await deps.databaseAvailable())) {
      return res.status(503).json({ error: 'Audit archives require the database', code: 'DB_UNAVAILABLE' });
    }
    const archives = await deps.list();
    res.json({
      archives,
      chainScope: 'global',
      copyOnWrite: true,
      verificationScope: 'ARCHIVED_PREFIX_AND_UNSEALED_TAIL_CONTENT',
      externalWormRetention: 'operator-responsibility',
    });
  }));

  router.post('/archives/run', requireRole('SuperAdmin'), asyncHandler(async (req, res) => {
    // Explicit manual work is bounded at the same ceiling as the worker. A
    // scheduled pass has its own default; this route never accepts "all".
    const raw = req.body?.maxPerPass ?? req.query?.maxPerPass;
    let maxPerPass: number | undefined;
    if (raw !== undefined && raw !== null && String(raw).trim() !== '') {
      const parsed = Number(raw);
      if (!Number.isSafeInteger(parsed) || parsed < 1 || parsed > AUDIT_ARCHIVE_MAX_PER_PASS) {
        return res.status(400).json({
          error: `maxPerPass must be an integer between 1 and ${AUDIT_ARCHIVE_MAX_PER_PASS}`,
          code: 'VALIDATION',
        });
      }
      maxPerPass = parsed;
    }
    if (!(await deps.databaseAvailable())) {
      return res.status(503).json({ error: 'Audit archives require the database', code: 'DB_UNAVAILABLE' });
    }
    const outcome = await deps.run(maxPerPass === undefined ? undefined : { maxPerPass });
    if (!outcome.ran) {
      const status = outcome.declined === 'database-unavailable' ? 503 : 409;
      return res.status(status).json({ ok: false, ...outcome });
    }
    res.json({ ok: true, ...outcome });
  }));

  router.get('/archives/:checkpointSeq/download', asyncHandler(async (req, res) => {
    const seq = archiveSeq(req.params.checkpointSeq);
    if (seq === null) return res.status(400).json({ error: 'checkpointSeq must be a positive integer', code: 'VALIDATION' });
    const artifact = String(req.query?.artifact ?? 'archive');
    if (artifact !== 'archive' && artifact !== 'manifest') {
      return res.status(400).json({ error: 'artifact must be archive or manifest', code: 'VALIDATION' });
    }
    if (!(await deps.databaseAvailable())) {
      return res.status(503).json({ error: 'Audit archives require the database', code: 'DB_UNAVAILABLE' });
    }
    let result: AuditArchiveDownload;
    try {
      result = await deps.download(seq, artifact);
    } catch (error) {
      if (archiveFailure(res, error)) return;
      throw error;
    }
    const padded = String(seq).padStart(20, '0');
    const filename = artifact === 'manifest'
      ? `vmr-audit-archive-${padded}.manifest.json`
      : `vmr-audit-archive-${padded}.jsonl`;
    res.setHeader('Content-Type', artifact === 'manifest' ? 'application/json; charset=utf-8' : 'application/x-ndjson; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
    res.setHeader('Content-Length', String(result.bytes.byteLength));
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-VMR-Checkpoint-Seq', String(seq));
    res.setHeader('X-VMR-Archive-Sha256', result.record.archiveSha256);
    res.setHeader('X-VMR-Manifest-Sha256', result.record.manifestSha256);
    res.status(200).end(result.bytes);
  }));

  router.get('/archives/:checkpointSeq/anchor', asyncHandler(async (req, res) => {
    const seq = archiveSeq(req.params.checkpointSeq);
    if (seq === null) return res.status(400).json({ error: 'checkpointSeq must be a positive integer', code: 'VALIDATION' });
    if (!(await deps.databaseAvailable())) {
      return res.status(503).json({ error: 'Audit archives require the database', code: 'DB_UNAVAILABLE' });
    }
    let anchor: AuditArchiveAnchor;
    try {
      anchor = await deps.anchor(seq);
    } catch (error) {
      if (archiveFailure(res, error)) return;
      throw error;
    }
    // Event bodies stay out of this read-role response. The signed checkpoint,
    // signed manifest and archive metadata are the anchor.
    res.json({
      valid: anchor.valid,
      checkpoint: anchor.checkpoint,
      archive: anchor.archive,
      manifest: anchor.manifest,
      verification: anchor.verification,
    });
  }));
}

registerAuditArchiveRoutes(auditRouter, {
  databaseAvailable: () => isDbAvailable(),
  list: () => listAuditArchiveSegments(),
  run: (options) => runAuditArchivePass(options),
  download: (checkpointSeq, artifact) => downloadAuditArchiveSegment(checkpointSeq, artifact),
  anchor: (checkpointSeq) => anchorAuditArchiveSegment(checkpointSeq),
});

/* ------------------------------------------------------------------ *
 * GET /api/v1/audit - the page/filter contract
 *
 * P2 Task 9 (FE-014). The console used to fetch `?limit=500` once, throw the
 * rest away, and search/page that window on the client, so an auditor looking
 * for an actor, host or CVE whose events were older than the newest 500 got
 * "No events match the current search" - a false negative on the
 * tamper-evident record, rendered next to a CHAIN VALID badge. Every filter
 * the console offers is therefore a SERVER filter here, over the whole
 * ledger, and `total` is the exact count of the filter.
 *
 * THE PAGE POSITION IS A POSITION, NOT A KEY, AND THAT MATTERS ON THIS TABLE.
 * Two independent facts have to hold for `?offset` to be a stable address:
 *
 *   1. THE ORDER IS TOTAL. `orderBy: [{ createdAt: desc }, { id: desc }]` with
 *      a unique `id` tie-break has no ties at all, so a page is fully
 *      determined by its position. (The auto-dispatch bug this campaign fixed
 *      in worker/auto-dispatch.ts was the opposite: a MUTABLE candidate set
 *      paged with `skip` over a NON-UNIQUE sort key, which stranded tied rows.
 *      This query has no such key.)
 *   2. THE ORDERED SET DOES NOT MOVE. Nothing deletes or re-orders an audit row
 *      in production - but the list is served NEWEST FIRST, so every append
 *      pushes every existing position down by one. A page-2 read taken after an
 *      append therefore repeats page 1's last row.
 *
 * So the walk is PINNED: the response carries `asOf`, the instant of the
 * newest row in scope, and the read is restricted to rows at or before it.
 * `createdAt` is immutable (the one-time legacy migration only ever fills
 * hashChain/prevHash, never a timestamp) and every append takes a strictly
 * greater one, so a pinned set cannot grow and `?offset` is an address that
 * keeps pointing at the same event while the operator reads the page. The pin
 * is what makes `?offset` sound here; without it, the honest answer would be
 * "positions are best-effort", which is not something an audit trail should
 * say out loud.
 * ------------------------------------------------------------------ */

/** Page cap. One page of payload AND of per-request hash recomputation. */
const AUDIT_MAX_LIMIT = 500;
const AUDIT_DEFAULT_LIMIT = 100;

/**
 * The columns `?q` searches - all dialect-neutral scalars.
 *
 * The `beforeJson`/`afterJson` payload columns are deliberately NOT searched:
 * `contains` on them compiles to JSONB containment on the postgres profile and
 * matches nothing there (that is why `lib/pg-parity.test.ts` fails the build on
 * a JSON-substring filter), so a search box over the payloads would answer
 * "no match" on one provider and "match" on the other. The response reports
 * `searchFields` so a caller can never assume the payloads were searched.
 */
export const AUDIT_SEARCH_FIELDS = ['action', 'targetType', 'targetId', 'actorId'] as const;

/**
 * The `OR` fragment for `?q`, per provider.
 *
 * Case-insensitivity is EXPLICIT per dialect rather than inherited from
 * accident: sqlite's `contains` is a case-insensitive LIKE, while PostgreSQL
 * needs `mode: 'insensitive'` or a case-sensitive `contains` silently matches
 * nothing for a differently-cased term. The dialect is a parameter so the
 * branch is testable from a suite that only ever runs sqlite.
 */
export function auditSearchWhere(q: string, dialect: 'sqlite' | 'postgres'): any[] {
  const term = String(q ?? '').trim();
  if (!term) return [];
  const filter = (column: string): any => (dialect === 'sqlite' ? { contains: term } : { contains: term, mode: 'insensitive' });
  return AUDIT_SEARCH_FIELDS.map((column) => ({ [column]: filter(column) }));
}

/** An integer query parameter clamped into [min, max], with a default. */
function auditIntParam(raw: unknown, fallback: number, min: number, max: number): number {
  const n = parseInt(String(raw ?? ''), 10);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(Math.max(n, min), max);
}

/**
 * A `?from`/`?to`/`?asOf` instant.
 *
 * A bare `YYYY-MM-DD` is that UTC day (start inclusive for `from`, end
 * inclusive for `to`), which is the form a human writes; anything else must be
 * a parseable instant. The console sends the ISO instant of its LOCAL day
 * bounds, so a console date filter keeps the exact window it had when it was a
 * client-side comparison. An unparseable value is a 400, never a silently
 * dropped filter: a filter the caller believes is applied and the server
 * ignored is a false negative on the audit record.
 */
function auditInstant(raw: unknown, name: string, edge: 'start' | 'end' | 'point'): Date | null {
  const text = String(raw ?? '').trim();
  if (!text) return null;
  const day = /^(\d{4}-\d{2}-\d{2})$/.exec(text);
  if (day) {
    if (edge === 'point') throw new VmrError('VALIDATION', `${name} must be a full instant, not a bare day`, { name, value: text });
    return new Date(`${text}T${edge === 'start' ? '00:00:00.000' : '23:59:59.999'}Z`);
  }
  const ms = Date.parse(text);
  if (Number.isNaN(ms)) throw new VmrError('VALIDATION', `${name} is not a valid date`, { name, value: text });
  return new Date(ms);
}

/**
 * GET /audit/export?format=jsonl|csv - the whole filtered ledger, streamed.
 *
 * The page footer used to say "Export via /api/v1/audit for SIEM" with no
 * control behind it. A client-side export of the visible page would silently
 * export 20 of ~115k events, so this route streams the FULL scoped set:
 *
 *  - the same filters as GET / (`action`, `target`, `q`, `from`, `to`), the
 *    same tenant scope (`auditScope`), and the same `asOf` pin, so the set
 *    cannot grow while it is read;
 *  - keyset pagination on `(createdAt, id)` ascending, 1,000 rows per batch,
 *    honouring backpressure - no `skip` walk over a moving set;
 *  - the STORED record (id/seq/createdAt/action/target/actor/hashChain/
 *    prevHash/before/after), deliberately NOT the list's presentation
 *    enrichment, so an external verifier can recompute the chain;
 *  - a count and the pin in headers, and from/to in the filename context.
 *
 * Demo mode (no configured database) refuses: an export of the in-memory
 * chain would look like the ledger while the configured primary was simply
 * unreachable, which is the "two stores, one answer" defect this module
 * already removed from the read path.
 */
auditRouter.get('/export', asyncHandler(async (req, res) => {
  const action = String(req.query.action ?? '').trim() || undefined;
  const targetType = String(req.query.targetType ?? req.query.target ?? '').trim() || undefined;
  const q = String(req.query.q ?? '').trim();
  const from = auditInstant(req.query.from, 'from', 'start');
  const to = auditInstant(req.query.to, 'to', 'end');
  const asOfParam = auditInstant(req.query.asOf, 'asOf', 'point');
  const format = String(req.query.format ?? 'jsonl').trim().toLowerCase();
  if (format !== 'jsonl' && format !== 'csv') {
    return res.status(400).json({ error: 'format must be jsonl or csv', code: 'VALIDATION' });
  }
  if (!(await isDbAvailable())) {
    return res.status(503).json({ error: 'Audit export requires the database (the in-memory chain is not the ledger)', code: 'DB_UNAVAILABLE' });
  }
  const scope = await auditScope(req);
  const base: any = { ...scope.where };
  if (action) base.action = action;
  if (targetType) base.targetType = targetType;
  if (q) base.AND = [{ OR: auditSearchWhere(q, isSqliteUrl() ? 'sqlite' : 'postgres') }];
  if (from || to) base.createdAt = { ...(from ? { gte: from } : {}), ...(to ? { lte: to } : {}) };
  const pinned: Date | null = asOfParam ?? (
    await prisma.auditEvent.findFirst({ where: base, orderBy: [{ createdAt: 'desc' }, { id: 'desc' }], select: { createdAt: true } })
  )?.createdAt ?? null;
  const where: any = pinned ? { AND: [base, { createdAt: { lte: pinned } }] } : base;
  const total = await prisma.auditEvent.count({ where });
  const stamp = new Date().toISOString().replace(/[-:]/g, '').replace(/\..*$/, '').replace('T', '-');
  res.setHeader('Content-Type', format === 'csv' ? 'text/csv; charset=utf-8' : 'application/x-ndjson; charset=utf-8');
  res.setHeader('Content-Disposition', `attachment; filename="vmr-audit-${stamp}.${format}"`);
  res.setHeader('X-VMR-Audit-Count', String(total));
  res.setHeader('X-VMR-Audit-AsOf', pinned ? pinned.toISOString() : '');

  const csvCell = (v: unknown) => `"${String(v ?? '').replace(/"/g, '""')}"`;
  if (format === 'csv') {
    res.write('id,createdAt,action,targetType,targetId,actorId,hashChain,prevHash,beforeJson,afterJson\n');
  }
  const write = (chunk: string) => new Promise<void>((resolve, reject) => {
    if (res.write(chunk)) return resolve();
    const onDrain = () => { res.off('error', onError); resolve(); };
    const onError = (err: Error) => { res.off('drain', onDrain); reject(err); };
    res.once('drain', onDrain);
    res.once('error', onError);
  });
  const BATCH = 1000;
  let cursor: { createdAt: Date; id: string } | null = null;
  try {
    for (;;) {
      const pageWhere: any = cursor
        ? {
            AND: [where, {
              OR: [
                { createdAt: { gt: cursor.createdAt } },
                { AND: [{ createdAt: cursor.createdAt }, { id: { gt: cursor.id } }] },
              ],
            }],
          }
        : where;
      const rows: any[] = await prisma.auditEvent.findMany({
        where: pageWhere,
        orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
        take: BATCH,
      });
      if (!rows.length) break;
      const chunk = rows.map((e) => {
        const record = {
          id: e.id,
          createdAt: e.createdAt.toISOString(),
          action: e.action,
          targetType: e.targetType,
          targetId: e.targetId,
          actorId: e.actorId,
          hashChain: e.hashChain,
          prevHash: e.prevHash,
          beforeJson: parseJsonField(e.beforeJson),
          afterJson: parseJsonField(e.afterJson),
        };
        if (format === 'csv') {
          return [record.id, record.createdAt, record.action, record.targetType, record.targetId, record.actorId, record.hashChain, record.prevHash, JSON.stringify(record.beforeJson), JSON.stringify(record.afterJson)].map(csvCell).join(',');
        }
        return JSON.stringify(record);
      }).join('\n');
      await write(chunk + '\n');
      if (rows.length < BATCH) break;
      const last = rows[rows.length - 1];
      cursor = { createdAt: last.createdAt, id: String(last.id) };
    }
    res.end();
  } catch (e) {
    // Headers are already sent by the first row; destroying the socket is the
    // only honest signal left, rather than a truncated file that looks whole.
    try { res.destroy(e as Error); } catch { /* socket already gone */ }
  }
}));

auditRouter.get('/', asyncHandler(async (req, res) => {
  const action = String(req.query.action ?? '').trim() || undefined;
  // `?target` is the name the shared console contract uses; `?targetType` is the
  // name this route has always accepted. Both are the same filter.
  const targetType = String(req.query.targetType ?? req.query.target ?? '').trim() || undefined;
  const q = String(req.query.q ?? '').trim();
  const from = auditInstant(req.query.from, 'from', 'start');
  const to = auditInstant(req.query.to, 'to', 'end');
  const asOfParam = auditInstant(req.query.asOf, 'asOf', 'point');
  const limit = auditIntParam(req.query.limit, AUDIT_DEFAULT_LIMIT, 1, AUDIT_MAX_LIMIT);
  const offset = auditIntParam(req.query.offset, 0, 0, Number.MAX_SAFE_INTEGER);
  const searched = q ? AUDIT_SEARCH_FIELDS.slice() as unknown as string[] : null;
  // Filtered queries return NON-consecutive rows, so the windowed check cannot
  // verify them: a structurally-false `false` would read as tamper. Those
  // answer `null` + a scope that says why (see chainVerdict below); the
  // full-chain verdict is GET /audit/verify and scripts/chain-check.ts.
  const filtered = !!(action || targetType || q || from || to);
  // Enrichment (backward-compatible additions, never removes fields):
  // - remediation.needs_attention events always carry the reason + owning
  //   task link (afterJson.reason + afterJson.taskId, derived from
  //   retriesExhausted/classification + targetId for legacy rows).
  // - remediation.auto_scan_requested events carry the resulting scan id
  //   where available (afterJson.scanId, stored at creation time).
  // The stored chain is never mutated here — enrichment is presentation-only
  // on the list payloads.
  const enrichAuditEvent = (e: any): any => {
    if (!e || typeof e !== 'object') return e;
    if (e.action === 'remediation.needs_attention') {
      const after = (e.afterJson && typeof e.afterJson === 'object') ? { ...e.afterJson } : {};
      if (!after.reason) {
        if (after.retriesExhausted != null) after.reason = 'retries exhausted';
        else if (after.classification) after.reason = String(after.classification);
        else after.reason = 'needs review';
      }
      if (!after.taskId && e.targetId) after.taskId = String(e.targetId);
      return { ...e, afterJson: after };
    }
    return e;
  };
  /**
   * The page's chain verdict, with the scope it actually covers.
   *
   * `chainValidOf: 'page'` says the boolean covers the returned page and
   * nothing else; `'none'` says there is no verdict. An EMPTY page is the case
   * that made the old answer a lie: `verifyChainWindow([])` is vacuously
   * true, so a page past the end of the ledger reported `chainValid: true` -
   * a CHAIN VALID badge on a page containing no events at all.
   *
   * `chainAnchor` names the row the window TRUSTED rather than verified: the
   * page's oldest row, whose stored prevHash is the link to the row outside the
   * window. It is reported so a reader can see where the window starts instead
   * of having to assume it starts at a chain boundary.
   */
  const chainVerdict = (page: any[], opts: { filtered: boolean; tenantFiltered: boolean; forced?: string | null }) => {
    const forced = opts.forced ?? null;
    if (forced) return { chainValid: null, chainValidOf: 'none', chainScope: forced, chainAnchor: null };
    if (opts.filtered) return { chainValid: null, chainValidOf: 'none', chainScope: 'filtered', chainAnchor: null };
    if (opts.tenantFiltered) return { chainValid: null, chainValidOf: 'none', chainScope: 'tenant-filtered', chainAnchor: null };
    if (!page.length) return { chainValid: null, chainValidOf: 'none', chainScope: 'empty-window', chainAnchor: null };
    // The list is newest-first, so the OLDEST row of the page is the one whose
    // link points outside the window.
    const oldest = page[page.length - 1];
    return {
      chainValid: verifyChainWindow(page),
      chainValidOf: 'page',
      chainScope: 'window',
      chainAnchor: { rowId: String(oldest.id), prevHash: oldest.prevHash ?? null },
    };
  };
  // Hoisted so the DB and fallback closures share one scope computation.
  const scope = await auditScope(req);
  const data = await withDb(async () => {
    // Tenant scoping via auditScope (legacy 't_default' rows read as default
    // scope — see helper).
    const where: any = { ...scope.where };
    if (action) where.action = action;
    if (targetType) where.targetType = targetType;
    if (q) where.AND = [{ OR: auditSearchWhere(q, isSqliteUrl() ? 'sqlite' : 'postgres') }];
    if (from || to) where.createdAt = { ...(from ? { gte: from } : {}), ...(to ? { lte: to } : {}) };
    // The pin. `asOf` supplied = a continuation of a walk already in progress;
    // absent = start a new walk pinned to the newest row currently in scope.
    // Both resolve to the same one-sided bound, so `offset` addresses an
    // immutable set and the count `total` reports is the count of that set.
    const pinned: Date | null = asOfParam ?? (
      await prisma.auditEvent.findFirst({ where, orderBy: [{ createdAt: 'desc' }, { id: 'desc' }], select: { createdAt: true } })
    )?.createdAt ?? null;
    const scoped: any = pinned ? { AND: [where, { createdAt: { lte: pinned } }] } : where;
    const [total, dbPage] = await Promise.all([
      prisma.auditEvent.count({ where: scoped }),
      // migration runs at startup — the read path must never mutate (audit immutability)
      prisma.auditEvent.findMany({ where: scoped, orderBy: [{ createdAt: 'desc' }, { id: 'desc' }], take: limit, skip: offset }),
    ]);
    // chainValid is computed over the STORED payloads (pre-enrichment) so the
    // presentation-only reason/taskId additions never break the hash check.
    const raw = dbPage.map((e: any) => ({ ...e, beforeJson: parseJsonField(e.beforeJson), afterJson: parseJsonField(e.afterJson), createdAt: e.createdAt.toISOString() }));
    const verdict = chainVerdict(raw, { filtered, tenantFiltered: scope.tenantFiltered });
    return {
      events: raw.map(enrichAuditEvent), total, limit, offset,
      asOf: pinned ? pinned.toISOString() : null,
      ...(searched ? { searchFields: searched } : {}),
      ...verdict, source: 'db',
    };
  }, async () => {
    let filteredRows = [...chain];
    // Same tenant scope as the DB path (memory rows carry tenantId too).
    const tCond: any = (scope.where as any)?.tenantId;
    if (typeof tCond === 'string') filteredRows = filteredRows.filter((e: any) => String(e.tenantId) === tCond);
    else if (tCond?.in) filteredRows = filteredRows.filter((e: any) => (tCond.in as string[]).map(String).includes(String(e.tenantId)));
    if (action) filteredRows = filteredRows.filter(e => e.action === action);
    if (targetType) filteredRows = filteredRows.filter(e => e.targetType === targetType);
    if (q) {
      const needle = q.toLowerCase();
      filteredRows = filteredRows.filter((e: any) => [e.action, e.targetType, e.targetId, e.actorId]
        .some((v: any) => String(v ?? '').toLowerCase().includes(needle)));
    }
    const at = (e: any) => new Date(e.createdAt).getTime();
    if (from) filteredRows = filteredRows.filter((e: any) => at(e) >= from.getTime());
    if (to) filteredRows = filteredRows.filter((e: any) => at(e) <= to.getTime());
    // Newest first, `id` descending as the tie-break, so this arm orders
    // identically to the query above.
    filteredRows.sort((a, b) => (at(a) !== at(b) ? at(b) - at(a) : String(b.id).localeCompare(String(a.id))));
    // Same pin as the DB arm: bound the walk at the newest in-scope row.
    const pinnedMs = asOfParam ? asOfParam.getTime() : (filteredRows.length ? at(filteredRows[0]) : null);
    if (pinnedMs != null) filteredRows = filteredRows.filter((e: any) => at(e) <= pinnedMs);
    const total = filteredRows.length;
    const rawPage = filteredRows.slice(offset, offset + limit);
    const truncated = fallbackDropped > 0;
    const verdict = chainVerdict(rawPage, { filtered, tenantFiltered: scope.tenantFiltered, forced: truncated ? 'fallback-truncated' : null });
    return {
      events: rawPage.map(enrichAuditEvent), total, limit, offset,
      asOf: pinnedMs != null ? new Date(pinnedMs).toISOString() : null,
      ...(searched ? { searchFields: searched } : {}),
      ...verdict, source: 'fallback', ...(truncated ? { fallbackDropped } : {}),
    };
  });
  res.json(data);
}));

// The verifier itself — chainPayload / eventMatches / chainPayloadVariants /
// sortedChain / verifyChainDetailed / verifyChain / verifyChainWindow — now
// lives in src/lib/audit-chain.ts and is re-exported above, so this route and
// the operator gate (scripts/chain-check.ts) can never drift apart. The
// pre-v2 legacy payload shapes it still tolerates are documented there.

// Direct appends are SuperAdmin-only AND gated behind ALLOW_AUDIT_WRITE (default off):
// no frontend UI calls POST /api/v1/audit (audit page only GETs; server code uses
// appendAudit via import). Grep-verified 2026-09-03: only backend e2e GETs matched.
auditRouter.post('/', requireRole('SuperAdmin'), asyncHandler(async (req, res) => {
  if (process.env.ALLOW_AUDIT_WRITE !== 'true') return res.status(403).json({ error: 'Audit writes disabled (set ALLOW_AUDIT_WRITE=true to enable)' });
  const { actorId, action, targetType, targetId, beforeJson, afterJson } = req.body;
  if (!action || !targetType) return res.status(400).json({ error: 'action and targetType required' });
  const entry = await appendAudit({ actorId, action, targetType, targetId, beforeJson, afterJson });
  res.status(201).json({ event: entry });
}));
