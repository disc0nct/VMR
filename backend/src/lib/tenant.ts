// Tenant scoping helpers (field-test round 3 TN2 finding: console reads/writes
// resolved devices by raw id with no tenant check, so a tenant-A admin could
// open a tenant-B device detail and even schedule tasks onto a tenant-B host).
import { prisma } from './prisma.js';

const tenantCache = new Map<string, string | null>();
const CACHE_TTL_MS = 60_000;
type CacheEntry = { id: string | null; at: number };
const cache = new Map<string, CacheEntry>();

/** Resolve the CURRENT request's tenant id: JWT tenantId (id or legacy name)
 *  first, then the 'default' tenant (single-tenant deployments). null = unresolved. */
export async function currentTenantId(req: any): Promise<string | null> {
  const claimed = String(req?.user?.tenantId || '').trim();
  const key = claimed || '__default__';
  const hit = cache.get(key) as CacheEntry | undefined;
  if (hit && Date.now() - hit.at < CACHE_TTL_MS) return hit.id;
  let id: string | null = null;
  try {
    if (claimed) {
      const t: any = await prisma.tenant.findFirst({ where: { OR: [{ id: claimed }, { name: claimed }] }, select: { id: true } });
      id = t?.id || null;
    }
    if (!id) {
      const dflt: any = await prisma.tenant.findFirst({ where: { name: 'default' }, select: { id: true } });
      id = dflt?.id || null;
    }
  } catch { id = null; }
  cache.set(key, { id, at: Date.now() });
  return id;
}

/** Returns the device row iff it exists AND belongs to the caller's tenant;
 *  null otherwise (callers answer 404 - do not disclose existence). */
export async function deviceInTenant(deviceId: string, req: any): Promise<any | null> {
  const tenantId = await currentTenantId(req);
  if (!tenantId) return null; // fail-closed: unresolvable tenant grants no access
  try {
    const d: any = await prisma.device.findUnique({ where: { id: deviceId } });
    if (!d) return null;
    return String(d.tenantId) === String(tenantId) ? d : null;
  } catch { return null; }
}
