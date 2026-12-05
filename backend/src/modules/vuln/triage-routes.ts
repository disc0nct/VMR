// Bulk and single triage/assignment HTTP handlers. The route registrations
// stay in routes.ts; these are the bodies they mount.
import { toErrorBody } from '../../lib/errors.js';
import { FINDING_OPERATOR_CLOSED, FINDING_STATUSES } from '../../lib/statuses.js';
import { resolveTenantScope, unresolvedScopeResponse } from '../../lib/tenant.js';
import { getRoleFromReq } from './roles.js';
import { triageFindingById, assignFindingById } from './triage.js';

export async function bulkAssignFindings(req: any, res: any): Promise<void> {
  // F-06 bulk assignment: one request for up to 100 findings, one audit row
  // each, the same per-row tenant/assignee validation as the single route.
  const { role, actorId } = getRoleFromReq(req);
  const scope = await resolveTenantScope(req, { allowPlatform: true });
  if (scope.kind === 'unresolved') return unresolvedScopeResponse(scope, res);
  const tenantId = scope.kind === 'tenant' ? scope.tenantId : null;
  const b: any = req.body ?? {};
  const ids = b.ids;
  if (!Array.isArray(ids) || ids.length === 0 || ids.length > 100 || !ids.every((x: any) => typeof x === 'string')) {
    return res.status(400).json({ error: 'ids must be a non-empty array of at most 100 finding ids', code: 'VALIDATION' });
  }
  if (!('assigneeId' in b)) return res.status(400).json({ error: 'assigneeId is required (string or null)', code: 'VALIDATION' });
  const results: any[] = [];
  for (const id of ids as string[]) {
    try {
      const r = await assignFindingById(id, { role, actorId, tenantId, assigneeId: b.assigneeId, expectedStatus: b.expectedStatus });
      results.push({ id, ok: true, assigneeId: (r as any).finding.assigneeId ?? null });
    } catch (e: any) {
      if (e?.code === 'DB_UNAVAILABLE') throw e;
      results.push({ id, ok: false, error: e?.error || 'Internal error' });
    }
  }
  const ok = results.filter((r: any) => r.ok).length;
  res.json({ results, ok, failed: results.length - ok });
}

export async function bulkTriageFindings(req: any, res: any): Promise<void> {
  // Optimized batch triage: ONE request for up to 100 findings (single HTTP
  // round-trip; per-row indexed updates; serial hash-chained audits).
  const { role, actorId } = getRoleFromReq(req);
  // P1 Task 5: refuse BEFORE touching any row. A bulk dismiss is a write, and
  // "I could not tell which tenant this is" must not be resolved into "any
  // tenant" by the per-row guard below.
  const scope = await resolveTenantScope(req, { allowPlatform: true });
  if (scope.kind === 'unresolved') return unresolvedScopeResponse(scope, res);
  const tenantId = scope.kind === 'tenant' ? scope.tenantId : null;
  const b: any = req.body ?? {};
  const ids = b.ids;
  if (!Array.isArray(ids) || ids.length === 0 || ids.length > 100 || !ids.every((x: any) => typeof x === 'string')) {
    return res.status(400).json({ error: 'ids must be a non-empty array of at most 100 finding ids' });
  }
  // Bulk action vocabulary maps onto the canonical finding statuses
  // (lib/statuses.ts) — the membership check below keeps the two from
  // drifting apart (round-8 finding 6).
  const byAction: Record<string, (typeof FINDING_STATUSES)[number]> = { dismiss: 'dismissed', dismissed: 'dismissed', reopen: 'open', triage: 'triaged', false_positive: 'false_positive', risk_accepted: 'risk_accepted' };
  const targetStatus = byAction[b.action];
  if (!targetStatus || !(FINDING_STATUSES as readonly string[]).includes(targetStatus)) {
    return res.status(400).json({ error: 'action must be one of: dismiss, reopen, triage, false_positive, risk_accepted', code: 'VALIDATION' });
  }
  const results: any[] = [];
  for (const id of ids) {
    try {
      const r = await triageFindingById(id, { role, actorId, tenantId, status: targetStatus, dismissedReason: [...FINDING_OPERATOR_CLOSED].includes(targetStatus) ? b.reason : undefined, dismissedUntil: [...FINDING_OPERATOR_CLOSED].includes(targetStatus) ? b.dismissedUntil : undefined });
      results.push({ id, ok: true, status: (r as any).finding.status });
    } catch (e: any) {
      // P1 Task 8: a durable-store failure is NOT a per-row verdict. Reporting
      // it as `{ ok: false }` inside a 200 said "these findings were refused",
      // which is a decision nobody made, and left the operator believing the
      // batch was adjudicated. A DB_UNAVAILABLE fails the whole request so the
      // answer is a retryable failure and the console can say so.
      if (e?.code === 'DB_UNAVAILABLE') throw e;
      results.push({ id, ok: false, error: e?.error || 'Internal error' });
    }
  }
  const ok = results.filter((r: any) => r.ok).length;
  res.json({ results, ok, failed: results.length - ok });
}

export async function triageFindingRoute(req: any, res: any): Promise<void> {
  const { role, actorId } = getRoleFromReq(req);
  // P1 Task 5: same typed gate as the bulk door - a triage write with an
  // unidentifiable tenant is refused, never attempted against every tenant.
  const scope = await resolveTenantScope(req, { allowPlatform: true });
  if (scope.kind === 'unresolved') return unresolvedScopeResponse(scope, res);
  const tenantId = scope.kind === 'tenant' ? scope.tenantId : null;
  try {
    res.json(await triageFindingById(req.params.id, { role, actorId, tenantId, status: req.body?.status, dismissedReason: req.body?.dismissedReason, dismissedUntil: req.body?.dismissedUntil, mitigation: req.body?.mitigation, expectedStatus: req.body?.expectedStatus }));
  } catch (e: any) {
    const eb = toErrorBody(e);
    return res.status(eb.status).json(eb.body);
  }
}

export async function assignFindingRoute(req: any, res: any): Promise<void> {
  const { role, actorId } = getRoleFromReq(req);
  const scope = await resolveTenantScope(req, { allowPlatform: true });
  if (scope.kind === 'unresolved') return unresolvedScopeResponse(scope, res);
  const tenantId = scope.kind === 'tenant' ? scope.tenantId : null;
  const b: any = req.body ?? {};
  if (!('assigneeId' in b)) return res.status(400).json({ error: 'assigneeId is required (string or null)', code: 'VALIDATION' });
  try {
    res.json(await assignFindingById(req.params.id, { role, actorId, tenantId, assigneeId: b.assigneeId, expectedStatus: b.expectedStatus }));
  } catch (e: any) {
    const eb = toErrorBody(e);
    return res.status(eb.status).json(eb.body);
  }
}
