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
