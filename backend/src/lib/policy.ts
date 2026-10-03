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
import { hasConfiguredDatabase } from './db.js';
import { VmrError } from './errors.js';

const TTL_MS = 60_000;
let cached: { id: string | null; at: number } = { id: null, at: 0 };

/**
 * WHY THESE TWO CATCHES USED TO BE `return null` / `return []`, AND WHY THAT WAS A
 * SAFETY DEFECT RATHER THAN A DEFENSIVE ONE.
 *
 * `policiesScoped` is the ONLY sanctioned policy read path in this repository -
 * the rules exist to stop a raw `policy.findMany` from reopening a cross-tenant
 * leak - so its failure behaviour is the failure behaviour of every policy in the
 * platform. Both catches converted a database error into "there are no policies",
 * and most policies here are RESTRICTIVE: exclusion suppresses CVEs, freeze halts
 * remediation, maintenance_window narrows when work may run. So a locked or
 * unreachable database did not merely lose data, it silently turned the safety net
 * OFF while the UI kept drawing every restriction as enabled. The console shows
 * "no freeze in effect" because a freeze is configured.
 *
 * The second catch was worse than it looks. `defaultTenantId` returning null makes
 * the effective tenant list EMPTY, so `policiesScoped` returned `[]` at the
 * `if (!eff.length)` guard and never reached its own query at all - one swallowed
 * error silently short-circuited the second.
 *
 * The decision is `hasConfiguredDatabase()`, NOT `isDbAvailable()`, and that is
 * deliberate and measured: `isDbAvailable()` runs an UNCACHED `SELECT 1` on every
 * call, and this function is on the findings-list hot path, so routing the decision
 * through it would add a database round-trip to every request to buy a distinction
 * the environment already answers for free. No `DATABASE_URL` is explicit demo mode
 * and "no policies" is the honest answer there. A CONFIGURED database that cannot
 * be asked gets 503 DB_UNAVAILABLE, which is retryable, and the caller can tell it
 * apart from an empty policy set.
 */
function refuseOrDemo(): never | null {
  return hasConfiguredDatabase()
    ? (() => {
        throw new VmrError(
          'DB_UNAVAILABLE',
          'Policy store could not be read - retry the request',
          'policiesScoped: the primary refused and restrictive policies must not read as absent',
        );
      })()
    : null;
}

/** Tenant id of the platform 'default' tenant (cached; null if absent). */
export async function defaultTenantId(): Promise<string | null> {
  if (cached.id && Date.now() - cached.at < TTL_MS) return cached.id;
  let id: string | null = null;
  try {
    const t: any = await prisma.tenant.findFirst({ where: { name: 'default' }, select: { id: true } });
    id = t?.id || null;
  } catch { refuseOrDemo(); id = null; }
  // The cache is written ONLY after a successful read. A refusal above throws
  // before this line, so a transient outage can no longer poison the cache with
  // "there is no default tenant" for a minute - which the old `catch { id = null }`
  // did, and which is a second way the same failure became a silent absence.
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
  } catch { refuseOrDemo(); return []; }
}

/** The single most-recently-updated visible policy, or null. */
export async function policyScoped(type: string, tenantId?: string | null, mode: 'override' | 'union' = 'override'): Promise<any | null> {
  const rows = await policiesScoped(type, tenantId, mode);
  return rows[0] ?? null;
}

/**
 * The NON-swallowing core of `policiesForTenant`, for the one caller that must
 * be able to tell "this tenant has no policy" from "the policy store did not
 * answer" (P1 Task 12 / BE-020).
 *
 * Every helper in this module answers `[]`/`null` on a store error, which is
 * correct for a permissive default but WRONG for a routing decision: the
 * remediation route read the AWX orchestrator policy through it, so a policy
 * store that threw produced an empty list, no AWX policy, and a silent
 * reroute of an AWX-governed remediation onto the agent path - an operator
 * would see `200 dispatched` with `orchestrator:'agent'` and conclude their
 * policy said so.
 *
 * This is the SAME derivation and the SAME query; it is not a second scoping
 * rule. `policiesForTenant` is now a thin `try/catch` around it, so there is
 * still exactly one place that decides which tenant's rows are visible.
 */
export async function policiesForTenantStrict(tenantId?: string | null): Promise<any[]> {
  const eff = tenantId || (await defaultTenantId());
  if (!eff) throw new Error('policy scope unresolved: no tenant and no default tenant');
  return await prisma.policy.findMany({ where: { enabled: true, tenantId: eff }, orderBy: { updatedAt: 'desc' } });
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
  try {
    return await policiesForTenantStrict(tenantId);
  } catch {
    return [];
  }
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

/**
 * Track D - third-party fallback (offline_pkg_install) opt-in gate.
 *
 * Track C resolves failed locate/version tasks into an offline bundle
 * ({pkg, kind, sha256, url, targetVersion}) that the agent installs via the
 * offline_pkg_install step - i.e. the fleet runs THIRD-PARTY BYTES. That
 * must NEVER fire from auto-remediation (or any dispatch) without explicit
 * per-tenant opt-in, which is TWO conditions on the tenant's OWN
 * auto_remediate policy (override semantics, read ONLY through
 * policyScoped - never a raw global policy.findMany):
 *
 *   1. configJson.allowActions must include 'offline_pkg_install', AND
 *   2. configJson.allowThirdPartyFallback must be exactly true
 *      (absent/false -> deny; the default is closed).
 *
 * No own policy -> deny. Either condition unmet -> deny with a reason naming
 * the missing half, so the operator knows which knob to turn. Pure config
 * check (isOfflineFallbackAllowedByConfig) is exported for unit tests; the
 * tenant-scoped reader (checkOfflineFallbackAllowed) is what dispatch calls.
 */
export const OFFLINE_FALLBACK_ACTION = 'offline_pkg_install';

export interface OfflineFallbackGate {
  allowed: boolean;
  reason: string;
  policyId?: string | null;
  allowActions?: string[];
  allowThirdPartyFallback?: boolean;
}

function parseAutoRemediateConfig(pol: any): any {
  try {
    const raw = (pol as any)?.configJson;
    if (typeof raw === 'string') return raw.trim() ? JSON.parse(raw) : {};
    return raw && typeof raw === 'object' ? raw : {};
  } catch { return {}; }
}

/** Pure config check: both opt-in halves required, default deny. */
export function isOfflineFallbackAllowedByConfig(cfg: any): { allowed: boolean; reason: string } {
  const allowActions: string[] = Array.isArray(cfg?.allowActions) ? cfg.allowActions.map(String) : [];
  const flag = (cfg as any)?.allowThirdPartyFallback === true;
  if (!allowActions.includes(OFFLINE_FALLBACK_ACTION)) {
    return { allowed: false, reason: `policy allowActions lacks '${OFFLINE_FALLBACK_ACTION}'` };
  }
  if (!flag) {
    return { allowed: false, reason: 'policy config allowThirdPartyFallback is not enabled' };
  }
  return { allowed: true, reason: 'tenant opted in (allowActions + allowThirdPartyFallback)' };
}

/**
 * Tenant-scoped fallback gate (override mode: ONLY the given tenant's own
 * auto_remediate policy can opt that tenant in - the 'default' tenant's
 * opt-in never governs another tenant's fleet). Never throws: unreadable
 * policy store reads as deny (fail-closed).
 */
export async function checkOfflineFallbackAllowed(tenantId?: string | null): Promise<OfflineFallbackGate> {
  try {
    const pol: any = await policyScoped('auto_remediate', tenantId, 'override');
    if (!pol) {
      return { allowed: false, reason: 'no enabled auto_remediate policy for this tenant', policyId: null };
    }
    const cfg = parseAutoRemediateConfig(pol);
    const verdict = isOfflineFallbackAllowedByConfig(cfg);
    return {
      ...verdict,
      policyId: (pol as any)?.id || null,
      allowActions: Array.isArray(cfg?.allowActions) ? cfg.allowActions.map(String) : [],
      allowThirdPartyFallback: (cfg as any)?.allowThirdPartyFallback === true,
    };
  } catch {
    return { allowed: false, reason: 'policy store unreadable', policyId: null };
  }
}
