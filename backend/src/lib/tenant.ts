// Tenant scoping helpers (field-test round 3 TN2 finding: console reads/writes
// resolved devices by raw id with no tenant check, so a tenant-A admin could
// open a tenant-B device detail and even schedule tasks onto a tenant-B host).
import { prisma } from './prisma.js';

const CACHE_TTL_MS = 60_000;
// Bounded claim->tenant cache: entries expire by TTL and the map is swept
// when it grows past CAP (unbounded growth = slow memory leak on tenants
// with many distinct claims).
const CACHE_CAP = 5000;
type CacheEntry = { id: string | null; at: number };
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

/** Resolve the CURRENT request's tenant id: JWT tenantId (id or legacy name)
 *  first, then the 'default' tenant (single-tenant deployments). null = unresolved.
 *  P3: the default fallback applies ONLY to empty claims and the legacy
 *  't_default' sentinel — a garbage/non-existent claim resolves to null (fail
 *  closed) instead of silently degrading to the default tenant. Strict device
 *  paths should prefer resolveJwtTenantStrict below. */
export async function currentTenantId(req: any): Promise<string | null> {
  const claimed = String(req?.user?.tenantId || '').trim();
  const key = claimed || '__default__';
  const hit = cache.get(key) as CacheEntry | undefined;
  if (hit && Date.now() - hit.at < CACHE_TTL_MS) return hit.id;
  let id: string | null = null;
  try {
    if (claimed && claimed !== 't_default') {
      const t: any = await prisma.tenant.findFirst({ where: { OR: [{ id: claimed }, { name: claimed }] }, select: { id: true } });
      id = t?.id || null;
    } else {
      const dflt: any = await prisma.tenant.findFirst({ where: { name: 'default' }, select: { id: true } });
      id = dflt?.id || null;
    }
  } catch { id = null; }
  if (cache.size >= CACHE_CAP) {
    const cutoff = Date.now() - CACHE_TTL_MS;
    for (const [k, v] of cache) if (v.at < cutoff) cache.delete(k);
    if (cache.size >= CACHE_CAP) cache.clear(); // pathological churn: drop all, TTL rebuilds
  }
  cache.set(key, { id, at: Date.now() });
  return id;
}

/** Returns the device row iff it exists AND belongs to the caller's tenant;
 *  null otherwise (callers answer 404 - do not disclose existence).
 *  Deliberately claim-strict with NO SuperAdmin bypass: several device-facing
 *  routes (posture, tenant-window enforcement) scope even platform callers by
 *  claim, and their lock tests pin that contract. SuperAdmin platform-view
 *  needs are served per-route (taskTenantAllowed, findingInTenant, and the
 *  remediation-create guard below), never by loosening this helper. */
export async function deviceInTenant(deviceId: string, req: any): Promise<any | null> {
  const tenantId = await currentTenantId(req);
  if (!tenantId) return null; // fail-closed: unresolvable tenant grants no access
  try {
    const d: any = await prisma.device.findUnique({ where: { id: deviceId } });
    if (!d) return null;
    return String(d.tenantId) === String(tenantId) ? d : null;
  } catch { return null; }
}

/** Strict tenant-claim resolution for the device-identity gate (S3 finding).
 *  Maps '' / legacy 't_default' to the platform default tenant (same
 *  convention as est.ts), resolves other claims by id-or-name, and returns
 *  null for garbage — deliberately NO silent default fallback (the gate
 *  denies those instead of degrading tenancy to default, which previously
 *  let any tenant's Operator JWT drive any device). */
export async function resolveJwtTenantStrict(claim: unknown): Promise<string | null> {
  const c = String(claim || '').trim();
  try {
    if (!c || c === 't_default') {
      const dflt = await prisma.tenant.findFirst({ where: { name: 'default' }, select: { id: true } });
      return dflt?.id || null;
    }
    const t = await prisma.tenant.findFirst({ where: { OR: [{ id: c }, { name: c }] }, select: { id: true } });
    return t?.id || null;
  } catch {
    return null;
  }
}
