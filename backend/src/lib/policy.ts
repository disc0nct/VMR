/**
 * Round-6 (R6-4): per-tenant policy scoping.
 *
 * Before this, EVERY policy read in the backend was global
 * (`policy.findMany({ where: { type, enabled: true } })`), so in a multi-tenant
 * deployment tenant A's auto_remediate threshold, maintenance windows, freezes
 * and exclusions silently governed tenant B's fleet. Two scope modes:
 *
 *  - 'override' (permissive policies: auto_remediate, orchestrator routing):
 *    ONLY the device/request tenant's own policy applies; the 'default' tenant
 *    governs the 'default' tenant's resources and nothing else. Fail-closed:
 *    no own policy -> no privilege.
 *  - 'union' (restrictive policies: freeze, maintenance_window, exclusion):
 *    own tenant + 'default' rows both apply - the global safety net stays a
 *    safety net; tenants may add restrictions but not silently remove them.
 *
 * Existing single-tenant data is untouched: every seeded/UI policy lives in
 * the 'default' tenant and devices belong to that same tenant.
 */
import { prisma } from './prisma.js';

const TTL_MS = 60_000;
let cached: { id: string | null; at: number } = { id: null, at: 0 };

/** Tenant id of the platform 'default' tenant (cached; null if absent). */
export async function defaultTenantId(): Promise<string | null> {
  if (cached.id && Date.now() - cached.at < TTL_MS) return cached.id;
  let id: string | null = null;
  try {
    const t: any = await prisma.tenant.findFirst({ where: { name: 'default' }, select: { id: true } });
    id = t?.id || null;
  } catch { id = null; }
  cached = { id, at: Date.now() };
  return id;
}

/** All enabled policies of `type` visible to `tenantId` under the chosen mode. */
export async function policiesScoped(type: string, tenantId?: string | null, mode: 'override' | 'union' = 'override'): Promise<any[]> {
  const dflt = await defaultTenantId();
  const eff = mode === 'union'
    ? [...new Set([tenantId, dflt].filter((x): x is string => !!x))]
    : [(tenantId || dflt)].filter((x): x is string => !!x);
  if (!eff.length) return [];
  try {
    return await prisma.policy.findMany({ where: { type, enabled: true, tenantId: { in: eff } }, orderBy: { updatedAt: 'desc' } });
  } catch { return []; }
}

/** The single most-recently-updated visible policy, or null. */
export async function policyScoped(type: string, tenantId?: string | null, mode: 'override' | 'union' = 'override'): Promise<any | null> {
  const rows = await policiesScoped(type, tenantId, mode);
  return rows[0] ?? null;
}

/**
 * All enabled policies of ONE tenant (override semantics, no type filter).
 * For readers that route on configJson across types (e.g. the AWX
 * orchestrator detector, which matches configJson.orchestrator on any
 * policy type) — the tenant-pinned replacement for a raw global
 * `policy.findMany`, so the pg-parity/policy-scope lock stays green and no
 * tenant's routing/creds can govern another tenant's fleet.
 */
export async function policiesForTenant(tenantId?: string | null): Promise<any[]> {
  const dflt = await defaultTenantId();
  const eff = tenantId || dflt;
  if (!eff) return [];
  try {
    return await prisma.policy.findMany({ where: { enabled: true, tenantId: eff }, orderBy: { updatedAt: 'desc' } });
  } catch { return []; }
}

/**
 * Tenant-scoped policy LIST feed (console GET /policies): every enabled AND
 * disabled row the caller may see, newest first. This is the tenant-pinned
 * replacement for the old raw `policy.findMany` in policy/routes.ts, so the
 * policy-scope lock stays green and no second raw path exists.
 *
 * Semantics preserved from the route it replaces:
 *  - non-SuperAdmin: ONLY their own tenant (falling back to 'default' when
 *    unresolvable); an unresolvable caller tenant lists unfiltered, exactly
 *    as before (fail-open parity — the route, not this helper, owns that).
 *  - SuperAdmin without a tenant filter (superAll): everything.
 *  - SuperAdmin with tenantId: that tenant only.
 *  - Optional `type` filter; NO enabled filter (the console lists disabled
 *    policies too — unlike policiesScoped, which is the enabled-only
 *    automation feed).
 */
export async function policiesListed(opts: { tenantId?: string | null; superAll?: boolean; type?: string }): Promise<any[]> {
  const where: any = {};
  if (opts.superAll && !opts.tenantId) {
    // platform view: no tenant predicate
  } else {
    const dflt = await defaultTenantId();
    const eff = opts.tenantId || (!opts.superAll ? dflt : null);
    if (eff) where.tenantId = eff;
  }
  if (opts.type) where.type = opts.type;
  try {
    return await prisma.policy.findMany({ where, orderBy: { updatedAt: 'desc' } });
  } catch { return []; }
}

/**
 * Tenant-grouped override feed (workers): most-recent enabled policy of
 * `type` per tenant, via the SAME override rule as policiesScoped. Lives here
 * (inside lib/policy.ts) so worker sweeps never issue a raw global
 * `policy.findMany` themselves — the pg-parity/policy-scope lock test bans raw
 * policy reads outside this module.
 */
export async function overridePoliciesByTenant(type: string): Promise<Map<string, any>> {
  const out = new Map<string, any>();
  try {
    const pols: any[] = await prisma.policy.findMany({ where: { type, enabled: true }, orderBy: { updatedAt: 'desc' } });
    for (const p of pols) {
      const tid = String((p as any)?.tenantId || '');
      if (!tid || out.has(tid)) continue;
      out.set(tid, p);
    }
  } catch { /* fail-closed: empty feed sweeps nothing */ }
  return out;
}

/**
 * Tenant-grouped FULL feed (workers): EVERY enabled policy of `type`,
 * grouped per tenant (updatedAt desc within a tenant). Use when the worker
 * must honor several same-tenant policies at once (e.g. two scan_freq crons
 * — daily-critical + weekly-full — for one tenant). Consumption stays
 * tenant-pinned per policy (each policy only pulls its own tenant's rows),
 * so the global-shaped feed cannot leak across tenants.
 */
export async function policiesByTenant(type: string): Promise<Map<string, any[]>> {
  const out = new Map<string, any[]>();
  try {
    const pols: any[] = await prisma.policy.findMany({ where: { type, enabled: true }, orderBy: { updatedAt: 'desc' } });
    for (const p of pols) {
      const tid = String((p as any)?.tenantId || '');
      if (!tid) continue;
      if (!out.has(tid)) out.set(tid, []);
      out.get(tid)!.push(p);
    }
  } catch { /* fail-closed: empty feed sweeps nothing */ }
  return out;
}
