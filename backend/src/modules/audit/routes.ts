import { Router } from 'express';
import crypto from 'node:crypto';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { withDb, parseJsonField, isSqliteUrl } from '../../lib/db.js';
import { capArray } from '../../lib/cap.js';
import { requireRole } from '../../middleware/auth.js';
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
export async function auditScope(req: any): Promise<{ where: any; tenantFiltered: boolean }> {
  const { currentTenantId } = await import('../../lib/tenant.js');
  const tenantId = await currentTenantId(req);
  // Fail closed: an unresolvable tenant matches nothing (never the full
  // chain), and the slice is definitionally non-consecutive.
  if (!tenantId) return { where: { tenantId: { in: [] } }, tenantFiltered: true };
  const dflt: any = await prisma.tenant.findFirst({ where: { name: 'default' }, select: { id: true } }).catch(() => null);
  const isDefault = !!dflt && String(dflt.id) === String(tenantId);
  const scopeIds = isDefault ? [String(tenantId), 't_default'] : [String(tenantId)];
  const where: any = { tenantId: scopeIds.length === 1 ? scopeIds[0] : { in: scopeIds } };
  if (!isDefault) return { where, tenantFiltered: true };
  try {
    const outside = await prisma.auditEvent.count({ where: { tenantId: { notIn: scopeIds } } });
    return { where, tenantFiltered: outside > 0 };
  } catch {
    return { where, tenantFiltered: true };
  }
}

// Fallback in-memory chain when DB not available — real chain is in Prisma (sqlite file:./dev.db or postgres)
let chain: any[] = [];
let prevHash = 'genesis';
// Drop counter: capArray evicts oldest rows in memory-only mode; the count is
// surfaced via verify responses (chainScope 'fallback-truncated') so callers
// never mistake a truncated window for a full chain.
let fallbackDropped = 0;
export function getAuditFallbackDropped(): number { return fallbackDropped; }
export function __resetAuditFallbackForTests(): void { chain = []; prevHash = 'genesis'; fallbackDropped = 0; }

// Canonical payload used BOTH when appending and verifying — any mismatch = tamper
function chainPayload(e: any, prev: string): string {
  return JSON.stringify({
    id: e.id, tenantId: e.tenantId, actorId: e.actorId, action: e.action,
    targetType: e.targetType, targetId: e.targetId,
    beforeJson: e.beforeJson ?? null, afterJson: e.afterJson ?? null,
    createdAt: e.createdAt, prevHash: prev,
  });
}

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
export const AUDIT_CHAIN_VERSION = '2';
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
  let prev = 'genesis';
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

async function appendDbOnce(event: any): Promise<any> {
  // actorId has FK to User — only real cuid user ids stored (else null)
  if (event.actorId && !String(event.actorId).startsWith('cmt')) event.actorId = null;
  return prisma.$transaction(async (tx: any) => {
    if (!isSqliteUrl()) {
      // W3: two backend processes on Postgres could read the same chain head
      // and commit two rows with identical prevHash (fork). Serialize
      // cross-process appends with a transaction-scoped advisory lock —
      // released automatically at commit/rollback. SQLite skips this (its
      // write lock already serializes). Touches no JSON columns (pg-parity
      // clean); the key is a fixed literal, never user input.
      await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext('vmr_audit_chain'))`;
    }
    const id = event.id || ('a' + crypto.randomUUID().replace(/-/g, '').slice(0, 20));
    const prevRow: any = await tx.auditEvent.findFirst({ orderBy: [{ createdAt: 'desc' }, { id: 'desc' }] });
    const prev = prevRow?.hashChain || 'genesis';
    // Ensure strictly-increasing createdAt so verifyChain's createdAt ordering is unambiguous
    let createdAt = new Date();
    if (prevRow && new Date(createdAt).getTime() <= new Date(prevRow.createdAt).getTime()) {
      createdAt = new Date(new Date(prevRow.createdAt).getTime() + 1);
    }
    const beforeJson = event.beforeJson == null ? null : (isSqliteUrl() ? JSON.stringify(event.beforeJson) : event.beforeJson);
    const afterJson = event.afterJson == null ? null : (isSqliteUrl() ? JSON.stringify(event.afterJson) : event.afterJson);
    // Hash over the EXACT row that will be stored (real id + real createdAt) — single INSERT, no placeholder
    const hashEvent = {
      id, tenantId: event.tenantId || 't_default', actorId: event.actorId, action: event.action,
      targetType: event.targetType, targetId: event.targetId || null,
      beforeJson: event.beforeJson ?? null, afterJson: event.afterJson ?? null,
      createdAt: createdAt.toISOString(), prevHash: prev,
    };
    const hash = crypto.createHash('sha256').update(chainPayload(hashEvent, prev)).digest('hex');
    await tx.auditEvent.create({
      data: {
        id,
        tenantId: event.tenantId || 't_default',
        actorId: event.actorId,
        action: event.action,
        targetType: event.targetType,
        targetId: event.targetId || null,
        beforeJson,
        afterJson,
        createdAt,
        hashChain: hash,
        prevHash: prev,
      },
    });
    return { ...hashEvent, hashChain: hash, prevHash: prev };
  }, { timeout: 15000 });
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
    throw Object.assign(new Error('audit queue full — retry after 1s'), { status: 429, retryAfter: 1 });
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
export async function appendAudit(event: { action: string; targetType: string; targetId?: string; actorId?: string; beforeJson?: any; afterJson?: any; tenantId?: string }) {
  const dbOk = await isDbAvailable();
  if (dbOk) {
    try {
      // id/createdAt are minted inside appendDbOnce (uuid + monotonic timestamp)
      return await appendDb({
        tenantId: event.tenantId || 't_default',
        actorId: event.actorId || 'system',
        action: event.action,
        targetType: event.targetType,
        targetId: event.targetId,
        beforeJson: event.beforeJson ?? null,
        afterJson: event.afterJson ?? null,
      });
    } catch (e) {
      // Audit writes must never be silently dropped — surface and fall back to memory
      console.warn('[audit] appendDb failed, using memory fallback', String(e).slice(0, 150));
    }
  }
  return appendMemory({
    id: 'a_' + Math.random().toString(36).slice(2, 6),
    tenantId: event.tenantId || 't_default',
    actorId: event.actorId || 'system',
    action: event.action,
    targetType: event.targetType,
    targetId: event.targetId,
    beforeJson: event.beforeJson ?? null,
    afterJson: event.afterJson ?? null,
    createdAt: new Date().toISOString(),
  });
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
// Returns { chainValid, valid (alias), events, checkedAt }.
auditRouter.get('/verify', async (req, res) => {
  const data = await withDb<any>(async () => {
    // The hash chain is append-only and links across tenants, so validity is
    // a GLOBAL structural property (a per-tenant slice cannot be verified
    // honestly). Bodies never leave this endpoint — only the verdict plus a
    // tenant-scoped event count, so no foreign content is disclosed.
    const scope = await auditScope(req);
    const rows: any[] = await prisma.auditEvent.findMany({ orderBy: [{ createdAt: 'asc' }, { id: 'asc' }] });
    const mapped = rows.map((e: any) => ({
      ...e,
      beforeJson: parseJsonField(e.beforeJson),
      afterJson: parseJsonField(e.afterJson),
      createdAt: e.createdAt.toISOString ? e.createdAt.toISOString() : String(e.createdAt),
    }));
    const chainValid = verifyChainDetailed(mapped);
    const scoped = await prisma.auditEvent.count({ where: scope.where }).catch(() => mapped.length);
    return { chainValid: chainValid.valid, valid: chainValid.valid, legacyTolerated: chainValid.legacyTolerated, events: scoped, checkedAt: new Date().toISOString(), chainVersion: AUDIT_CHAIN_VERSION, chainScope: 'db' };
  }, async () => {
    const chainValid = fallbackDropped > 0 ? null : verifyChain(chain);
    return { chainValid, valid: chainValid, events: chain.length, checkedAt: new Date().toISOString(), chainVersion: AUDIT_CHAIN_VERSION, chainScope: fallbackDropped > 0 ? 'fallback-truncated' : 'fallback', fallbackDropped };
  });
  res.json(data);
});

auditRouter.get('/', async (req, res) => {
  const action = req.query.action as string | undefined;
  const targetType = req.query.targetType as string | undefined;
  // --- Pagination (audit fix 2b: append-only table + full-chain SHA-256 per request) ---
  // ?limit (default 100, max 500) + ?offset page the findMany so both the
  // payload AND the per-request hash recomputation stay bounded. `chainValid`
  // is a WINDOWED check over the returned page only (see verifyChainWindow) —
  // not a full-chain check; full-chain verification is scripts/chain-check3.ts
  // / a future dedicated endpoint (documented follow-up). `total` is the
  // filtered count BEFORE pagination.
  const DEFAULT_LIMIT = 100;
  const MAX_LIMIT = 500;
  const limitRaw = parseInt(String(req.query.limit ?? ''), 10);
  const offsetRaw = parseInt(String(req.query.offset ?? ''), 10);
  const limit = Number.isFinite(limitRaw) ? Math.min(Math.max(limitRaw, 1), MAX_LIMIT) : DEFAULT_LIMIT;
  const offset = Number.isFinite(offsetRaw) ? Math.max(offsetRaw, 0) : 0;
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
  // Hoisted so the DB and fallback closures share one scope computation.
  const scope = await auditScope(req);
  const data = await withDb(async () => {
    // Tenant scoping via auditScope (legacy 't_default' rows read as default
    // scope — see helper). Non-consecutive slices null the window check.
    const where: any = { ...scope.where };
    if (action) where.action = action;
    if (targetType) where.targetType = targetType;
    const [total, dbPage] = await Promise.all([
      prisma.auditEvent.count({ where }),
      // migration runs at startup — the read path must never mutate (audit immutability)
      prisma.auditEvent.findMany({ where, orderBy: [{ createdAt: 'desc' }, { id: 'desc' }], take: limit, skip: offset }),
    ]);
    const raw = dbPage.map((e: any) => ({ ...e, beforeJson: parseJsonField(e.beforeJson), afterJson: parseJsonField(e.afterJson), createdAt: e.createdAt.toISOString() }));
    // Filtered queries return non-consecutive rows, so the windowed check
    // cannot verify them — a structurally-false `false` would read as
    // tamper. Return null + scope 'filtered' instead (R8); the full-chain
    // verdict lives at GET /audit/verify. A tenant slice that excludes rows
    // (scope.tenantFiltered) is likewise non-consecutive → null with scope
    // 'tenant-filtered' rather than a false tamper alarm.
    const filtered = !!(action || targetType);
    const tenantFiltered = scope.tenantFiltered && !filtered;
    // chainValid is computed over the STORED payloads (pre-enrichment) so the
    // presentation-only reason/taskId additions never break the hash check.
    const chainValid = (filtered || tenantFiltered) ? null : verifyChainWindow(raw);
    const mapped = raw.map(enrichAuditEvent);
    return { events: mapped, total, limit, offset, chainValid, chainScope: filtered ? 'filtered' : tenantFiltered ? 'tenant-filtered' : 'window', source: 'db' };
  }, async () => {
    let filtered = [...chain];
    // Same tenant scope as the DB path (memory rows carry tenantId too).
    const tCond: any = (scope.where as any)?.tenantId;
    if (typeof tCond === 'string') filtered = filtered.filter((e: any) => String(e.tenantId) === tCond);
    else if (tCond?.in) filtered = filtered.filter((e: any) => (tCond.in as string[]).map(String).includes(String(e.tenantId)));
    if (action) filtered = filtered.filter(e => e.action === action);
    if (targetType) filtered = filtered.filter(e => e.targetType === targetType);
    filtered.sort((a,b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());
    const total = filtered.length;
    const rawPage = filtered.slice(offset, offset + limit);
    const isFiltered = !!(action || targetType);
    const truncated = fallbackDropped > 0;
    const chainValid = (isFiltered || scope.tenantFiltered || truncated) ? null : verifyChainWindow(rawPage);
    const page = rawPage.map(enrichAuditEvent);
    return { events: page, total, limit, offset, chainValid, chainScope: truncated ? 'fallback-truncated' : isFiltered ? 'filtered' : scope.tenantFiltered ? 'tenant-filtered' : 'window', source: 'fallback', ...(truncated ? { fallbackDropped } : {}) };
  });
  res.json(data);
});

/**
 * Real hash-chain verification: recomputes sha256(prevHash || event-json) for every
 * event in chronological order and compares against stored hashChain.
 * Version-aware: v2-canonical payload first; on mismatch, a legacy variant
 * (explicit null-fill for scalar fields — pre-v2 appends hashed with
 * undefined-vs-null inconsistencies) is tried before declaring tamper. Returns
 * false ONLY when no known payload shape reproduces the stored hash (genuine
 * content tamper or link break).
 */
function eventMatches(e: any, prev: string): 'canonical' | 'legacy' | null {
  const [canonical, ...alts] = chainPayloadVariants(e, prev);
  const h = crypto.createHash('sha256').update(canonical).digest('hex');
  if (h === e.hashChain) return 'canonical';
  for (const alt of alts) {
    const lh = crypto.createHash('sha256').update(alt).digest('hex');
    if (lh === e.hashChain) return 'legacy';
  }
  return null;
}

// Legacy payload shapes: pre-v2 appends hashed with undefined-vs-null
// inconsistencies (e.g. `targetId: event.targetId` with NO `|| null` —
// JSON.stringify DROPS undefined keys, so the stored hash covers a payload
// without the key, while the row reads back with targetId NULL). Trying the
// alternate shapes reproduces the original bytes without rewriting history.
// A genuine content tamper matches NO shape (content differs in all of them).
function chainPayloadVariants(e: any, prev: string): string[] {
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

function sortedChain(events: any[]): any[] {
  // Same deterministic order as the append path: createdAt asc, id asc tie-break
  return [...events].sort((a, b) => {
    const d = new Date(a.createdAt).getTime() - new Date(b.createdAt).getTime();
    return d !== 0 ? d : String(a.id).localeCompare(String(b.id));
  });
}

// Detailed verdict: valid + how many rows only matched the legacy shape.
// legacyTolerated > 0 means "intact, but N pre-v2 rows" — never a rewrite,
// never silent: the count is surfaced by GET /verify.
export function verifyChainDetailed(events: any[]): { valid: boolean; legacyTolerated: number } {
  if (!events.length) return { valid: true, legacyTolerated: 0 };
  const sorted = sortedChain(events);
  let prev = 'genesis';
  let legacyTolerated = 0;
  for (const e of sorted) {
    const m = eventMatches(e, prev);
    if (!m) return { valid: false, legacyTolerated };
    if (m === 'legacy') legacyTolerated++;
    prev = e.hashChain;
  }
  return { valid: true, legacyTolerated };
}

export function verifyChain(events: any[]): boolean {
  return verifyChainDetailed(events).valid;
}

/**
 * WINDOWED chain verification for paginated pages (audit fix 2b): recomputes
 * sha256 over ONLY the returned page in chronological order, anchoring at the
 * page's OLDEST event's stored prevHash (the link back to the preceding global
 * event is trusted, not recomputed — that row is outside the window).
 * Detects tampering within the window and any break in the sealed links
 * between page rows. This is NOT a full-chain check: tampering of events
 * before/after the page window is out of scope here. Full-chain verification
 * exists as a script (scripts/chain-check3.ts); a dedicated full-chain API
 * endpoint is a documented follow-up.
 */
function verifyChainWindow(events: any[]): boolean {
  if (!events.length) return true;
  const sorted = [...events].sort((a, b) => {
    const d = new Date(a.createdAt).getTime() - new Date(b.createdAt).getTime();
    return d !== 0 ? d : String(a.id).localeCompare(String(b.id));
  });
  let prev: string = sorted[0].prevHash || 'genesis';
  for (const e of sorted) {
    // Tolerant like the full-chain verifier: pre-v2 rows match the legacy
    // shape instead of failing the window as false tamper.
    if (!eventMatches(e, prev)) return false;
    prev = e.hashChain;
  }
  return true;
}

// Direct appends are SuperAdmin-only AND gated behind ALLOW_AUDIT_WRITE (default off):
// no frontend UI calls POST /api/v1/audit (audit page only GETs; server code uses
// appendAudit via import). Grep-verified 2026-09-03: only backend e2e GETs matched.
auditRouter.post('/', requireRole('SuperAdmin'), async (req, res) => {
  if (process.env.ALLOW_AUDIT_WRITE !== 'true') return res.status(403).json({ error: 'Audit writes disabled (set ALLOW_AUDIT_WRITE=true to enable)' });
  const { actorId, action, targetType, targetId, beforeJson, afterJson } = req.body;
  if (!action || !targetType) return res.status(400).json({ error: 'action and targetType required' });
  const entry = await appendAudit({ actorId, action, targetType, targetId, beforeJson, afterJson });
  res.status(201).json({ event: entry });
});
