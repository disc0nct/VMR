// Tenant scoping helpers (field-test round 3 TN2 finding: console reads/writes
// resolved devices by raw id with no tenant check, so a tenant-A admin could
// open a tenant-B device detail and even schedule tasks onto a tenant-B host).
import { prisma } from './prisma.js';
import { hasConfiguredDatabase } from './db.js';
import { VmrError } from './errors.js';

const CACHE_TTL_MS = 60_000;
// Bounded claim->tenant cache: entries expire by TTL and the map is swept
// when it grows past CAP (unbounded growth = slow memory leak on tenants
// with many distinct claims).
const CACHE_CAP = 5000;
/** `error` is load-bearing for the typed scope: a lookup that THREW must never
 *  be reported as "the claim simply names no tenant", because only the latter
 *  is eligible for an authorized platform view. */
type CacheEntry = { id: string | null; at: number; error?: string | null };
const cache = new Map<string, CacheEntry>();

/** Invalidate the claim→tenant cache (call after any tenant create/update/delete).
 * Currently wired in seed.ts — the ONLY production tenant writer (no tenant
 * CRUD API exists; enroll is resolve-only since the hardening campaign), so
 * every other mutation site is a test fixture. Worst case without a call is a
 * ≤60s stale read, bounded by CACHE_TTL_MS. If a tenant API is ever added,
 * it MUST call this (grep for callers when adding one). */
export function invalidateTenantCache(key?: string): void {
  if (key) cache.delete(key);
  else cache.clear();
}

/** The ONE claim→tenant derivation, reporting WHY it came back empty.
 *
 *  - `id`     the resolved tenant id, or null when nothing matched
 *  - `error`  set only when the lookup itself failed. A failure is a different
 *             state from "no such tenant": it is an infrastructure fault, and
 *             the typed scope must refuse on it rather than let an authorized
 *             platform caller fall through to the platform view.
 */
async function resolveClaim(req: any): Promise<{ id: string | null; error: string | null }> {
  const claimed = String(req?.user?.tenantId || '').trim();
  const key = claimed || '__default__';
  const hit = cache.get(key) as CacheEntry | undefined;
  if (hit && Date.now() - hit.at < CACHE_TTL_MS) return { id: hit.id, error: hit.error ?? null };
  let id: string | null = null;
  let error: string | null = null;
  try {
    if (claimed && claimed !== 't_default') {
      const t: any = await prisma.tenant.findFirst({ where: { OR: [{ id: claimed }, { name: claimed }] }, select: { id: true } });
      id = t?.id || null;
    } else {
      const dflt: any = await prisma.tenant.findFirst({ where: { name: 'default' }, select: { id: true } });
      id = dflt?.id || null;
    }
  } catch (e: any) {
    id = null;
    error = `tenant lookup failed (${String(e?.message || e).slice(0, 120)})`;
  }
  if (cache.size >= CACHE_CAP) {
    const cutoff = Date.now() - CACHE_TTL_MS;
    for (const [k, v] of cache) if (v.at < cutoff) cache.delete(k);
    if (cache.size >= CACHE_CAP) cache.clear(); // pathological churn: drop all, TTL rebuilds
  }
  cache.set(key, { id, at: Date.now(), error });
  return { id, error };
}

/** Resolve the CURRENT request's tenant id: JWT tenantId (id or legacy name)
 *  first, then the 'default' tenant (single-tenant deployments). null = unresolved.
 *  P3: the default fallback applies ONLY to empty claims and the legacy
 *  't_default' sentinel — a garbage/non-existent claim resolves to null (fail
 *  closed) instead of silently degrading to the default tenant. Strict device
 *  paths should prefer resolveJwtTenantStrict below.
 *
 *  P1 Task 5: this is the LOSSY view of `resolveTenantScope` (below), kept for
 *  the consumers that still ask a yes/no question. It cannot say WHY a scope is
 *  absent, which is exactly the information every list/aggregate/export boundary
 *  needs in order to refuse instead of quietly widening. New boundaries must
 *  use `resolveTenantScope`. */
export async function currentTenantId(req: any): Promise<string | null> {
  return (await resolveClaim(req)).id;
}

// ─── Typed scope (P1 Task 5) ───────────────────────────────────────────────
//
// WHY THIS EXISTS. `currentTenantId` returns `string | null`, and every
// consumer that read it as `if (tenantId) where.tenantId = tenantId` made the
// SAME mistake: `null` means TWO completely different things —
//
//   (a) "this caller is SuperAdmin and has deliberately asked for the platform
//        view" (legitimately unscoped), and
//   (b) "this caller's tenant claim names a tenant that does not exist, or the
//        tenant lookup failed" (must serve nothing).
//
// One null, two meanings, and every list/aggregate/export/count endpoint
// resolved (b) as (a): a garbage or absent tenant claim silently removed the
// tenant predicate and returned the whole platform. `null` as a *predicate
// value* is unrepresentable in the type, so the compiler could never catch it.
//
// The fix is to make the three answers three different TYPES. A boundary can
// only omit its tenant predicate after destructuring a `platform` scope, and
// `platform` is only produced by an explicit `allowPlatform` decision on a
// SuperAdmin call — never by a failed lookup.
export type TenantScope =
  /** An explicit, authorized platform view: no tenant predicate, by decision. */
  | { kind: 'platform'; tenantId: null; reason: string }
  /** A resolved tenant: the tenant predicate is mandatory. */
  | { kind: 'tenant'; tenantId: string; reason: string }
  /** No tenant and no authorized platform view: fail closed, serve nothing. */
  | { kind: 'unresolved'; tenantId: null; reason: string };

export interface TenantScopeOptions {
  /**
   * May this route answer a caller with an unscoped (platform-wide) view when
   * the claim does not resolve? Opt-in and SuperAdmin-only, so "I forgot the
   * tenant check" and "a lookup failed" can never collapse into a global read.
   * Default false: the fail-closed answer.
   */
  allowPlatform?: boolean;
}

/** The one role allowed to deliberately drop a tenant predicate. */
export function isPlatformCaller(req: any): boolean {
  return String(req?.user?.role || '') === 'SuperAdmin';
}

/**
 * Resolve the request's tenant scope as a discriminated result.
 *
 * The claim derivation is `currentTenantId` verbatim (claim id-or-name, the
 * 'default' fallback for an empty claim and the legacy 't_default' sentinel,
 * fail-closed null for anything else) — this adds the missing distinction, not
 * a second lookup.
 */
export async function resolveTenantScope(req: any, options: TenantScopeOptions = {}): Promise<TenantScope> {
  const claimed = String(req?.user?.tenantId || '').trim();
  const { id: resolved, error } = await resolveClaim(req);
  if (resolved) {
    return {
      kind: 'tenant',
      tenantId: resolved,
      reason: claimed && claimed !== 't_default'
        ? `tenant claim "${claimed}" resolved to ${resolved}`
        : `platform default tenant ${resolved}`,
    };
  }
  // A FAILED lookup is never eligible for the platform view: an authorized
  // platform caller asking for everything is a decision, and a broken tenant
  // table is not one.
  if (options.allowPlatform === true && isPlatformCaller(req) && !error) {
    return { kind: 'platform', tenantId: null, reason: 'SuperAdmin platform view (no resolvable tenant claim)' };
  }
  return {
    kind: 'unresolved',
    tenantId: null,
    reason: error || (claimed
      ? `tenant claim "${claimed}" does not resolve to a tenant`
      : 'no tenant claim and no default tenant is configured'),
  };
}

/**
 * The single controlled answer for an unresolved scope. 503 (not 404): the
 * request is well-formed and the caller is authenticated — the platform simply
 * cannot say WHICH tenant it is, and "Not found" would blame the resource.
 * The `reason` is machine-readable so an operator can tell a bad claim from a
 * broken tenant table.
 */
export function unresolvedScopeResponse(scope: TenantScope, res: any): void {
  res.status(503).json({
    error: 'Tenant scope could not be resolved for this request',
    code: 'TENANT_SCOPE_UNRESOLVED',
    reason: scope.reason,
  });
}

/** Convenience: resolve for a route and answer 503 on `unresolved`. */
export async function requireTenantScope(
  req: any,
  res: any,
  options: TenantScopeOptions = {},
): Promise<TenantScope | null> {
  const scope = await resolveTenantScope(req, options);
  if (scope.kind === 'unresolved') {
    unresolvedScopeResponse(scope, res);
    return null;
  }
  return scope;
}

/** Returns the device row iff it exists AND belongs to the caller's tenant;
 *  null otherwise (callers answer 404 - do not disclose existence).
 *  Deliberately claim-strict with NO SuperAdmin bypass: several device-facing
 *  routes (posture, tenant-window enforcement) scope even platform callers by
 *  claim, and their lock tests pin that contract. SuperAdmin platform-view
 *  needs are served per-route (taskTenantAllowed, findingInTenant, and the
 *  remediation-create guard below), never by loosening this helper.
 *
 *  A FAILED READ IS NOT A MISSING ROW (wave 15). This used to end
 *  `catch { return null }`, so a busy or locked database was reported to the
 *  operator as *a device that does not exist* — a 404, which is the most
 *  confident and most cacheable lie available and points at the wrong thing
 *  entirely (the operator goes looking for a bad device id). The distinction
 *  the file already makes one line above (`if (!tenantId) return null`, an
 *  unresolvable tenant granting no access) is now made here too: a read that
 *  could not be performed is a THROWN, retryable 503, and only a read that ran
 *  and found nothing is a `null` a caller may turn into a 404.
 *
 *  The throw is a `VmrError('DB_UNAVAILABLE')` — 503 and retryable, by
 *  `VmrError.CODE_STATUS` — so a caller that lets it reach the funnel gets the
 *  answer BE-060 established, and a caller that catches it can still see the
 *  code. It is thrown ONLY when a database is CONFIGURED: with no
 *  `DATABASE_URL` this is demo mode, where "no database" genuinely does mean
 *  "no devices", and the memory arm is the source of truth. That is the same
 *  rule `withDbWrite` uses, and it is the reason the fix does not turn demo
 *  mode into a wall of 503s. */
export async function deviceInTenant(deviceId: string, req: any): Promise<any | null> {
  const tenantId = await currentTenantId(req);
  if (!tenantId) return null; // fail-closed: unresolvable tenant grants no access
  try {
    const d: any = await prisma.device.findUnique({ where: { id: deviceId } });
    if (!d) return null;
    return String(d.tenantId) === String(tenantId) ? d : null;
  } catch (e) {
    if (!hasConfiguredDatabase()) return null; // demo mode: no store, so no devices
    throw new VmrError(
      'DB_UNAVAILABLE',
      'Database temporarily unavailable - retry the request',
      `device ownership read failed for ${deviceId}: ${String(e).slice(0, 160)}`,
    );
  }
}

/** Strict tenant-claim resolution for the device-identity gate (S3 finding).
 *  Maps '' / legacy 't_default' to the platform default tenant (same
 *  convention as est.ts), resolves other claims by id-or-name, and returns
 *  null for garbage — deliberately NO silent default fallback (the gate
 *  denies those instead of degrading tenancy to default, which previously
 *  let any tenant's Operator JWT drive any device).
 *
 *  A FAILED READ IS NOT AN UNRESOLVABLE CLAIM (wave 15). `null` from this
 *  function is a refusal the gate is entitled to make: the claim names no
 *  tenant, or names one that does not exist. A tenant table that could not be
 *  read is not that — it is the same "we could not look" the write boundary
 *  answers 503 for, and a gate that turns it into a 404 sends the operator to
 *  hunt a device id that was never the problem. So a throw from the lookup is
 *  re-raised as a retryable `DB_UNAVAILABLE` whenever a database is
 *  CONFIGURED, and stays a plain `null` in demo mode (where there is no tenant
 *  table and `null` is the true answer).
 *
 *  KNOWN INCOMPLETE, reported not hidden: the one caller
 *  (`src/main.ts` agent-path JWT fallback) wraps this in
 *  `catch { jwtTenantId = null }` and then answers 404, so on that path the
 *  throw is still converted back into a 404. Closing that needs the
 *  `main.ts` catch to forward the error to the funnel, which is outside this
 *  file. The change here is still required — it is what makes the failure
 *  visible to that caller at all — but the 404 on the agent path is NOT yet
 *  closed. */
export async function resolveJwtTenantStrict(claim: unknown): Promise<string | null> {
  const c = String(claim || '').trim();
  try {
    if (!c || c === 't_default') {
      const dflt = await prisma.tenant.findFirst({ where: { name: 'default' }, select: { id: true } });
      return dflt?.id || null;
    }
    const t = await prisma.tenant.findFirst({ where: { OR: [{ id: c }, { name: c }] }, select: { id: true } });
    return t?.id || null;
  } catch (e) {
    if (!hasConfiguredDatabase()) return null; // demo mode: no tenant table exists
    throw new VmrError(
      'DB_UNAVAILABLE',
      'Database temporarily unavailable - retry the request',
      `JWT tenant-claim read failed: ${String(e).slice(0, 160)}`,
    );
  }
}
