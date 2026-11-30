// F-18 stage 5: the remediation task read/write boundary and its effects,
// extracted from routes.ts. The store now reads the shared memory ledger
// instead of the router property, so no HTTP module import is needed.
import { prisma } from '../../lib/prisma.js';
import { withDb, isSqliteUrl } from '../../lib/db.js';
import { VmrError } from '../../lib/errors.js';
import { currentTenantId } from '../../lib/tenant.js';
import { serializeTask } from './task-support.js';
import { taskMemory } from './task-memory.js';
// The memory store, on its own. BE-066 splits it out of `loadTask` so the same
// lookup can be reached from two places that mean DIFFERENT things by it: the
// demo arm (no DATABASE_URL, where it IS the ledger) and the primary arm's
// resolved-null arm (below).
export async function loadTaskFromMemory(id: string): Promise<{ task: any; where: 'memory' } | null> {
  const mem: any[] = taskMemory.tasks;
  const t = mem.find(x => x.id === id);
  return t ? { task: t, where: 'memory' } : null;
}

/**
 * Unified task loader: DB primary, memory fallback — ON THE READ BOUNDARY.
 *
 * BE-066. WHAT IT WAS, and why 20 call sites were wrong at once:
 *
 *     if (await isDbAvailable()) {
 *       try { const t = await prisma.remediationTask.findUnique(...); if (t) return {task, where:'db'}; }
 *       catch {}
 *     }
 *     ... memory lookup ... return null
 *
 * THREE different facts collapsed into that one `null`:
 *
 *   (a) no DATABASE_URL (explicit demo mode)  — the memory store IS the ledger;
 *   (b) a CONFIGURED primary cannot be asked  — `isDbAvailable()` false, or the
 *       query threw;
 *   (c) the row genuinely does not exist      — the query RESOLVED with null.
 *
 * (b) and (c) are different answers and both produced 404 `NOT_FOUND` through
 * the caller's own `if (!found) return res.status(404)`. A 404 is a confident,
 * cacheable statement that the task id names nothing, produced by a request
 * that never reached the database — BE-063's class, at twenty sites instead of
 * one, and the reason it needed ONE derivation rather than twenty edits.
 *
 * THE DERIVATION IS `withDb` (lib/db.ts), because it already holds the contract:
 * no DATABASE_URL runs the demo arm; a CONFIGURED primary that is unreachable,
 * or whose query throws, answers 503 DB_UNAVAILABLE with the fallback NEVER
 * consulted; a query that RESOLVES with no row is an answer, not an outage; and
 * a `VmrError` thrown deliberately keeps its own status. `isDbAvailable()` is
 * still called — `withDb` calls it exactly once per invocation, where this
 * function called it once before — so the fix adds ZERO database round-trips.
 *
 * THE MEMORY FALLBACK IS STILL CONSULTED AFTER A RESOLVED `null`, and that is
 * not sentiment. `memoryTasks` is populated ON A CONFIGURED DEPLOYMENT at the
 * rollback inverse below (a `remediationTask.create` that threw) and at
 * `inventory/routes.ts` (the device-uninstall fallback), so a task this process
 * created can exist ONLY there. Dropping the fallback would turn a real task
 * into a permanent 404 — a new defect in the opposite direction, and the reason
 * the primary arm calls the same lookup rather than returning null.
 *
 * WHAT THIS DOES NOT CHANGE: a task that genuinely does not exist still answers
 * 404, a task that genuinely exists still answers 200, and demo mode still
 * serves the in-memory store. Only "the database could not be asked" changes
 * shape.
 */
export async function loadTask(id: string): Promise<{ task: any; where: 'db' | 'memory' } | null> {
  return withDb(async () => {
    const t = await prisma.remediationTask.findUnique({ where: { id } });
    if (t) return { task: serializeTask(t), where: 'db' as const };
    return loadTaskFromMemory(id);
  }, () => loadTaskFromMemory(id));
}

// H1 tenant guard (round-7): every per-task route must prove the task belongs
// to the caller's tenant — answers are 404 (never 403: do not disclose
// cross-tenant existence). SuperAdmin bypasses (platform view).
// Device-cert binding (round-8 finding 2): requests authenticated via device
// certificate carry NO JWT user — the gate (main.ts deviceIdentityCheck)
// stamps req.authDeviceId on fingerprint success. When it is present the
// task's deviceId MUST equal it: a device may only touch its OWN tasks, and
// that binding IS the authorization (JWT tenant scoping does not apply — the
// device proves its tenant by holding its enrolled cert). This also fixes
// non-default-tenant agents, whose result posts previously 404'd against the
// JWT default-tenant fallback. Requests with NEITHER user NOR device
// (in-process worker synthetic reqs, which passed their own identity check at
// the gate) pass through as before.
export async function taskTenantAllowed(task: { tenantId?: string; deviceId?: string } | null | undefined, user: any, authDeviceId?: string | null): Promise<boolean> {
  if (!task) return false;
  if (authDeviceId) {
    return !!task.deviceId && String(task.deviceId) === String(authDeviceId);
  }
  if (user?.role === 'SuperAdmin') return true;
  // Fail-open ONLY for userless callers (worker/in-process synthetic reqs
  // carry neither user nor device — pinned by tenant-isolation.test.ts).
  // Unreachable via HTTP: the global gate 401s before any route runs, so all
  // route cores always pass a verified user. Do NOT flip to default-deny
  // without auditing every in-process caller first.
  if (!user) return true;
  const tenantId = await currentTenantId({ user } as any);
  if (!tenantId) return false;
  return String((task as any).tenantId || '') === String(tenantId);
}

// Route-level variant: answers 404 directly (GET /:id, schedule, result,
// rollback, retry, verify).
export async function assertTaskInTenant(task: { tenantId?: string; deviceId?: string } | null, req: any, res: any): Promise<boolean> {
  if (!task) { res.status(404).json({ error: 'Not found', code: 'NOT_FOUND' }); return false; }
  const user = (req as any)?.user ?? req;
  const authDeviceId = (req as any)?.authDeviceId ?? null;
  if (!(await taskTenantAllowed(task, user, authDeviceId))) {
    res.status(404).json({ error: 'Not found', code: 'NOT_FOUND' });
    return false;
  }
  return true;
}

// Core-level variant for the shared approve/reject/delete cores (which throw
// VmrError instead of answering res directly — covers single + bulk paths).
export async function assertTaskTenantForUser(task: { tenantId?: string } | null, user: any): Promise<void> {
  if (!task) throw new VmrError('NOT_FOUND', 'Not found');
  if (!(await taskTenantAllowed(task, user))) throw new VmrError('NOT_FOUND', 'Not found');
}

export async function updateTask(id: string, where: 'db'|'memory', data: any): Promise<any> {
  if (where === 'db') {
    const isSqlite = isSqliteUrl();
    const d: any = { ...data, updatedAt: new Date() };
    for (const k of ['paramsJson','resultJson','rollbackJson']) {
      if (d[k] && typeof d[k] === 'object' && !(d[k] instanceof Date)) d[k] = isSqlite ? JSON.stringify(d[k]) : d[k];
    }
    const t = await prisma.remediationTask.update({ where: { id }, data: d });
    return serializeTask(t);
  }
  const mem: any[] = taskMemory.tasks;
  const t = mem.find(x => x.id === id);
  if (t) Object.assign(t, data, { updatedAt: new Date().toISOString() });
  return t;
}

export async function audit(action: string, targetId: string, afterJson?: any, beforeJson?: any) {
  try { const a: any = await import('../audit/routes.js'); await a.appendAudit({ action, targetType: 'remediation', targetId, afterJson, beforeJson }); } catch {}
}
export async function dispatch(event: string, data: any) {
  try { const d: any = await import('../integration/dispatcher.js'); await d.dispatch(event, data); } catch {}
}
