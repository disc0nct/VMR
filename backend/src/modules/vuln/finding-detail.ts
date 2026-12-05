// GET /findings/:id and GET /findings/assignees handler bodies. Extracted from
// routes.ts; both route registrations stay there, in registration order.
import { currentTenantId, resolveTenantScope, unresolvedScopeResponse } from '../../lib/tenant.js';
import { prisma } from '../../lib/prisma.js';
import { withDb, parseJsonField } from '../../lib/db.js';
import { effectiveDue, findingOverdue, overdueSource } from '../../lib/finding-due.js';
import { findings } from './stores.js';
import { getRoleFromReq, TRIAGE_ROLE_ORDER } from './roles.js';

export async function listFindingAssignees(req: any, res: any): Promise<void> {
  const { role } = getRoleFromReq(req);
  const order = role ? (TRIAGE_ROLE_ORDER[role] ?? -1) : -1;
  if (!role || order < 2) return res.status(403).json({ error: 'Forbidden: Analyst+ required', code: 'FORBIDDEN' });
  const scope = await resolveTenantScope(req, { allowPlatform: true });
  if (scope.kind === 'unresolved') return unresolvedScopeResponse(scope, res);
  const where = scope.kind === 'tenant' ? { tenantId: scope.tenantId } : {};
  const users = await prisma.user.findMany({
    where: { ...where, enabled: { not: false } } as any,
    select: { id: true, email: true, role: true, tenantId: true },
    orderBy: { email: 'asc' },
    take: 500,
  }).catch(() => null);
  if (users === null) return res.status(503).json({ error: 'The assignee directory could not be read', code: 'DB_UNAVAILABLE' });
  res.json({ users, total: users.length });
}

export async function getFindingDetail(req: any, res: any): Promise<void> {
  const data = await withDb(async () => {
    const f: any = await prisma.finding.findUnique({ where: { id: req.params.id }, include: { vulnerability: true, device: true } });
    if (!f) return null;
    // Linked remediation tasks for this finding (newest first). Empty array
    // when none — the finding page renders its remediation history from this.
    //
    // BE-065: this read sat inside a `catch { linkedTasks = []; }`, so a store
    // that could not be asked rendered the finding page's remediation history
    // as EMPTY — "nothing has ever been attempted on this finding" — for a
    // finding an operator is usually looking at precisely because something was
    // attempted. It also defeated the `withDb` boundary the route already sits
    // behind. An empty array is still the answer when there genuinely are no
    // tasks (the query RESOLVES with []), and the per-row `diagnoseTaskFailure`
    // hook below stays: that one is a pure local call, not a store read.
    const rows: any[] = await prisma.remediationTask.findMany({
      where: { findingId: req.params.id },
      select: { id: true, status: true, action: true, updatedAt: true, resultJson: true },
      orderBy: { updatedAt: 'desc' },
    });
    const { diagnoseTaskFailure } = await import('../../lib/failure-diagnosis.js');
    const linkedTasks = rows.map((t: any) => {
      const lt: any = { id: t.id, status: t.status, action: t.action, updatedAt: t.updatedAt instanceof Date ? t.updatedAt.toISOString() : t.updatedAt };
      try {
        const d = diagnoseTaskFailure({ ...t, resultJson: t.resultJson });
        if (d) lt.diagnosis = d;
      } catch {}
      return lt;
    });
    return { finding: { ...f, hostname: f.device?.hostname || f.deviceId, description: f.vulnerability?.description || '', firstSeen: f.firstSeen.toISOString(), lastSeen: f.lastSeen.toISOString(), slaDue: f.slaDue?.toISOString(), effectiveDue: effectiveDue(f)?.toISOString() ?? null, overdue: findingOverdue(f), overdueSource: overdueSource(f), mitigation: parseJsonField(f.mitigationJson), mitigationExpiresAt: f.mitigationExpiresAt ? f.mitigationExpiresAt.toISOString() : null, evidenceJson: parseJsonField(f.evidenceJson), linkedTasks }, source: 'db' };
  }, async () => {
    const f = findings.find(x => x.id === req.params.id);
    if (!f) return null;
    // Memory fallback: same shape from the in-memory task store, else [].
    let linkedTasks: any[] = [];
    try {
      const remMod: any = await import('../remediation/routes.js');
      const mem: any[] = (remMod.remediationRouter as any)?.memoryTasks || [];
      linkedTasks = mem
        .filter((t: any) => t.findingId === req.params.id)
        .map((t: any) => ({ id: t.id, status: t.status, action: t.action, updatedAt: t.updatedAt instanceof Date ? t.updatedAt.toISOString() : t.updatedAt }))
        .sort((a: any, b: any) => new Date(b.updatedAt).getTime() - new Date(a.updatedAt).getTime());
    } catch { linkedTasks = []; }
    return { finding: { ...f, effectiveDue: effectiveDue(f)?.toISOString() ?? null, overdue: findingOverdue(f), overdueSource: overdueSource(f), mitigation: f.mitigationJson ?? f.mitigation ?? null, mitigationExpiresAt: f.mitigationExpiresAt ?? null, linkedTasks }, source: 'fallback' };
  });
  if (!data) return res.status(404).json({ error: 'Not found', code: 'NOT_FOUND' });
  // S1 tenant scope: direct-id finding reads are scoped exactly like the
  // list route (SuperAdmin bypasses; unknown/unresolvable tenant reads nothing).
  {
    const role = (req as any)?.user?.role;
    if (role !== 'SuperAdmin') {
      const tenantId = await currentTenantId(req);
      const fTenant = (data as any)?.finding?.tenantId ?? (data as any)?.finding?.device?.tenantId;
      if (!tenantId || String(fTenant ?? '') !== String(tenantId)) {
        return res.status(404).json({ error: 'Not found', code: 'NOT_FOUND' });
      }
    }
  }
  res.json(data);
}
