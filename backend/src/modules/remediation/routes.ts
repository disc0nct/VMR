import { Router } from 'express';
import { z } from 'zod';
import crypto from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import {
  attestationFor,
} from '../../lib/remediation-contract.js';
import { withDb, withDbWrite, withDurableWrite, isSqliteUrl, parseJsonField } from '../../lib/db.js';
import { signCommand, isRevoked } from '../../lib/pki.js';
// AG-024 (server half). `redactDiagnosticText` shipped in 83cdcd3, is bounded, is
// allow-listed, and is pinned against the Go agent in BOTH directions by
// `agent/supervisor/redaction_contract_test.go` - and had ZERO production callers,
// so nothing an agent sent was scrubbed on the way IN. The agent redacts its own
// capture, which is why no agent-side test could see this: the common path looked
// clean and the gap was the shapes the shared vocabulary does not enumerate. The
// four `String(stdout || '').slice(0, 2000)` sites below are the boundary. They
// are replaced by ONE derivation, `redactPersistedStream`, because a second copy
// of a redaction rule is a copy that will drift - and this repository has been
// bitten five times by a restated expression.
import { acceptCommandResult, findDeviceResultKey } from '../../lib/command-store.js';
import { verifyResultProof, computePkgPreflightHash } from '../../lib/result-proof.js';
import { mtlsEnforceDeniesDevice } from '../../lib/mtls.js';
import type { FetchImpl } from '../../lib/offline-pkg-sources.js';
import { hashPayloadShort } from '../../lib/hash.js';
import { isVersionLess, compareVersions, dialectForVendor } from '../../lib/version.js';
import { pickSoftwareRow, evaluateAbsenceVerification, isLifecycleDetectorFinding, stdoutAssertsFixedVersion, dialectForAbsenceEvidence, candidateVerdict, candidateTargetVersionFor, hasAuthenticatedCandidateFact, recordTerminalVerificationFailure, recordTerminalVerificationFailureInTx, type CandidateVerdict } from '../../lib/auto-verify.js';
import { deriveFindingPackage, deriveSoftwareName } from '../../lib/finding-package.js';
import { taskIndexFields, isKernelPinnedPkg } from '../../lib/finding-index.js';
import { policyScoped, policiesScoped } from '../../lib/policy.js';
import { FINDING_OPERATOR_CLOSED, FINDING_VERIFIED } from '../../lib/statuses.js';
import {
  createTaskGuarded,
  duplicateTaskRefusal,
  isOpenTaskStatus,
  OPEN_TASK_STATUSES,
  DUPLICATE_OPEN_TASK_CODE,
  type DuplicateRefusal,
} from '../../lib/remediation-dedupe.js';
import { buildRollbackParams } from './validation.js';
import { evaluateApproval } from './approval.js';
import { resolveServerUrl, resolveBootstrapOrigin, configuredPublicUrl } from '../../lib/net.js';
import { checkIdempotency, storeIdempotency, getIdempotencyKeyFromReq } from '../../lib/idempotency.js';
import { capArray } from '../../lib/cap.js';
import { VmrError, toErrorBody, warn } from '../../lib/errors.js';
import { markAlive } from '../../lib/liveness.js';
import { currentTenantId, resolveTenantScope, unresolvedScopeResponse } from '../../lib/tenant.js';
import { asyncHandler } from '../../middleware/async-handler.js';
import {
  hashPayload,
  redactPersistedStream,
  issueTaskCommand,
  commandWireItem,
  stampTaskSignature,
} from './command.js';
import { checkCandidateAvailable } from './candidate.js';
import { dispatchTaskCore } from './dispatch.js';
import {
  checkKbInstallable,
  checkPkgManagerCapable,
  observedPreExecutionState,
  MANAGER_CAPABILITY_VOCABULARY,
  managerEcosystemForAction,
  managerGateKeys,
  managerGateExclusion,
  managerGateVerdict,
  sanitizeManagerFacts,
  mergeManagerFacts,
} from './package-gates.js';
import type { ManagerCapability, ManagerEcosystem, ManagerGateResult, ManagerPlatform } from './package-gates.js';
import {
  validateBody,
  serializeTask,
  isPermanentEnvelopeFailure,
  promoteLinkedFinding,
  getPlaybookForTask,
  PRECHECK_LEGACY_DEFAULT_FREE_DISK_MB,
} from './task-support.js';
import {
  loadTask,
  taskTenantAllowed,
  assertTaskInTenant,
  assertTaskTenantForUser,
  updateTask,
  audit,
  dispatch,
} from './task-store.js';
import { offlineBundleParamsError, offlineBundleUrlShapeError, OFFLINE_BUNDLE_PATH_RE } from './offline-contract.js';
import { bindMemoryTasks } from './task-memory.js';
import { bulkRoleOrder } from './task-helpers.js';
import { agentRouter, mirroredBundleOnDisk } from './agent-routes.js';
import {
  normalizeActionParams,
  SAFE_PKG_RE,
  INVALID_PKG_RE,
} from './task-helpers.js';
import {
  taskRouter,
  previewDispatchGates,
  approveTaskById,
  assertFindingBoundToTask,
  wasNeverDispatched,
  rejectTaskById,
  cancelTaskById,
  deleteTaskById,
} from './task-routes.js';
// The command cluster lives in ./command.ts (F-18 stage 3), the candidate
// gate in ./candidate.ts (stage 4), and the dispatch gate stack, store,
// offline contract and orchestration in stage-5 modules. These re-exports keep
// existing imports working unchanged.
export { hashPayload, redactPersistedStream, issueTaskCommand, commandWireItem, stampTaskSignature } from './command.js';
export type { TaskCommandInput } from './command.js';
export { checkCandidateAvailable } from './candidate.js';
export type { CandidateDispatchGate } from './candidate.js';
export { dispatchTaskCore } from './dispatch.js';
export {
  checkKbInstallable,
  checkPkgManagerCapable,
  observedPreExecutionState,
  MANAGER_CAPABILITY_VOCABULARY,
  managerEcosystemForAction,
  managerGateKeys,
  managerGateExclusion,
  managerGateVerdict,
  sanitizeManagerFacts,
  mergeManagerFacts,
} from './package-gates.js';
export type { ManagerCapability, ManagerEcosystem, ManagerGateResult, ManagerPlatform } from './package-gates.js';
export { offlineBundleParamsError, offlineBundleUrlShapeError, OFFLINE_BUNDLE_PATH_RE } from './offline-contract.js';
export {
  promoteLinkedFinding,
  getPlaybookForTask,
  isPermanentEnvelopeFailure,
  PRECHECK_LEGACY_DEFAULT_FREE_DISK_MB,
} from './task-support.js';
export type { LinkedFindingTarget } from './task-support.js';
export { taskTenantAllowed, assertTaskInTenant, assertTaskTenantForUser } from './task-store.js';
export { offlinePkgRouter, mirroredBundleOnDisk, reserveResolvedOfflineBundle } from './agent-routes.js';
export type { OfflineBundleReservation } from './agent-routes.js';
export { nextVersionStamp, SAFE_PKG_RE, INVALID_PKG_RE, normalizeActionParams, suggestFindingIds, kbParamError, scriptParamError } from './task-helpers.js';
export type { TaskStatus } from './task-helpers.js';
export { taskRouter, previewDispatchGates, approveTaskById, assertFindingBoundToTask, wasNeverDispatched, rejectTaskById, cancelTaskById, deleteTaskById } from './task-routes.js';
export { agentRouter, resultRouter, verifyRouter, offlineRouter } from './agent-routes.js';

export const remediationRouter = Router();
bindMemoryTasks(remediationRouter);







// Advisory finding suggestions for pkg_update-style creates: open findings on
// the same device whose package evidence matches `pkg` (case-insensitive
// equality on software.name/pkg/package). Purely advisory (limit 5) — the
// caller may wire findingId on a follow-up; creation never blocks on it.



function errorCodeOf(task: any): string | null {
  try {
    const rj = parseJsonField(task?.resultJson);
    const code = rj?.errorCode;
    return typeof code === 'string' && code ? code : null;
  } catch { return null; }
}

remediationRouter.get('/', asyncHandler(async (req, res) => {
  const status = req.query.status as string | undefined;
  const deviceId = req.query.deviceId as string | undefined;
  // Virtual "in progress" filter: the queue UI merges dispatched+executing
  // into one tab (identical treatment everywhere: mutex, cancellable,
  // active, open states, row actions). Legacy ?status=dispatched /
  // ?status=executing keeps working as exact matches (no link rot).
  // Exact-match filter on resultJson.errorCode (e.g. TOOL_MISSING). Parsed in
  // JS so the match is exact on every provider (sqlite stores resultJson as a
  // string column, postgres as Json) and composes with status/deviceId.
  const errorCode = typeof req.query.errorCode === 'string' && req.query.errorCode.trim()
    ? req.query.errorCode.trim()
    : undefined;
  // --- Pagination (mirrors the findings route): ?limit (default 500, max
  // 1000, min 1) + ?offset (>= 0). `total` is the filtered count BEFORE
  // paging. limit/offset ride along in the envelope (additive).
  const DEFAULT_LIMIT = 500;
  const MAX_LIMIT = 1000;
  const limitRaw = parseInt(String(req.query.limit ?? ''), 10);
  const offsetRaw = parseInt(String(req.query.offset ?? ''), 10);
  const limit = Number.isFinite(limitRaw) ? Math.min(Math.max(limitRaw, 1), MAX_LIMIT) : DEFAULT_LIMIT;
  const offset = Number.isFinite(offsetRaw) ? Math.max(offsetRaw, 0) : 0;
  // --- Sorting (?sort=created|updated|status|action|device&dir=asc|desc) ---
  // Whitelisted keys only (mirrors the findings route): unknown values fall
  // back to the default newest-first order. Effective sort+dir are echoed in
  // the envelope so clients can render sort state honestly.
  const SORT_KEYS: Record<string, { order: string; defaultDir: 'asc' | 'desc' }> = {
    created: { order: 'createdAt', defaultDir: 'desc' },
    updated: { order: 'updatedAt', defaultDir: 'desc' },
    status: { order: 'status', defaultDir: 'asc' },
    action: { order: 'action', defaultDir: 'asc' },
    device: { order: 'deviceId', defaultDir: 'asc' },
  };
  const sortRaw = String(req.query.sort ?? '').trim();
  const dirRaw = String(req.query.dir ?? '').trim().toLowerCase();
  const sortDef = SORT_KEYS[sortRaw] || null;
  const sortKey = sortDef ? sortRaw : 'created';
  const sortDir: 'asc' | 'desc' = dirRaw === 'asc' || dirRaw === 'desc' ? dirRaw : (sortDef ? sortDef.defaultDir : 'desc');
  const sortOrder = SORT_KEYS[sortKey].order;
  // P1 Task 5: typed scope, resolved BEFORE any query. The old comment admitted
  // the defect — "unresolvable tenant → no filter … (fail-open matches sibling
  // list routes)" — and a sibling that widens is still a leak: the queue is a
  // list of every task on the platform, including another tenant's hosts and
  // remediation payloads.
  const scope = await resolveTenantScope(req, { allowPlatform: true });
  if (scope.kind === 'unresolved') return unresolvedScopeResponse(scope, res);
  const data = await withDb(async () => {
    const where: any = {};
    if (scope.kind === 'tenant') where.tenantId = scope.tenantId;
    if (status === 'in_progress') where.status = { in: ['dispatched', 'executing'] };
    else if (status) where.status = status;
    if (deviceId) where.deviceId = deviceId;
    const dbTasks: any[] = await prisma.remediationTask.findMany({ where, orderBy: { [sortOrder]: sortDir } });
    const serialized = dbTasks.map(serializeTask);
    const filtered = errorCode ? serialized.filter((t: any) => errorCodeOf(t) === errorCode) : serialized;
    const total = filtered.length;
    return { tasks: filtered.slice(offset, offset + limit), total, limit, offset, sort: sortKey, dir: sortDir, source: 'db' };
  }, async () => {
    let tasks: any[] = (remediationRouter as any).memoryTasks || [];
    // Same tenant predicate as the DB arm: a degraded store is not a licence to
    // serve the whole platform.
    if (scope.kind === 'tenant') tasks = tasks.filter(t => String((t as any).tenantId || '') === String(scope.tenantId));
    if (status === 'in_progress') tasks = tasks.filter(t => ['dispatched', 'executing'].includes(t.status));
    else if (status) tasks = tasks.filter(t => t.status === status);
    if (deviceId) tasks = tasks.filter(t => t.deviceId === deviceId);
    if (errorCode) tasks = tasks.filter(t => errorCodeOf(t) === errorCode);
    const dirMul = sortDir === 'asc' ? 1 : -1;
    tasks = [...tasks].sort((a, b) => {
      const av: any = (a as any)?.[sortOrder];
      const bv: any = (b as any)?.[sortOrder];
      if (sortOrder === 'createdAt' || sortOrder === 'updatedAt') return (new Date(av).getTime() - new Date(bv).getTime()) * dirMul;
      return String(av ?? '').localeCompare(String(bv ?? '')) * dirMul;
    });
    const total = tasks.length;
    return { tasks: tasks.slice(offset, offset + limit), total, limit, offset, sort: sortKey, dir: sortDir, source: 'fallback' };
  });
  res.json(data);
}));

// --- Tab-badge counts (no rows): GET /remediations/counts returns exact
// per-status totals + overall total. The queue page used to derive badges
// from a 500-row status-less fetch (silently wrong past 500 rows, and a
// fourth heavy fetch on every 10s poll). One aggregated groupBy instead.
// Same request-tenant scoping as the list route. Registered before /:id.
remediationRouter.get('/counts', asyncHandler(async (req, res) => {
  // deviceId filter (was: ignored — the endpoint returned fleet-global
  // counts even when callers passed ?deviceId, unlike the list route).
  const deviceId = typeof req.query.deviceId === 'string' && req.query.deviceId.trim()
    ? req.query.deviceId.trim()
    : undefined;
  // P1 Task 5: a count is still a disclosure — the badges are an existence
  // oracle for another tenant's queue. Typed gate before the groupBy.
  const scope = await resolveTenantScope(req, { allowPlatform: true });
  if (scope.kind === 'unresolved') return unresolvedScopeResponse(scope, res);
  const data = await withDb(async () => {
    const where: any = {};
    if (scope.kind === 'tenant') where.tenantId = scope.tenantId;
    if (deviceId) where.deviceId = deviceId;
    // groupBy overloads reject the narrowed tuple on this generated client;
    // any-cast matches the file's warn-by-design any convention for payloads.
    const rows: any[] = await (prisma.remediationTask.groupBy as any)({ by: ['status'], where, _count: { status: true } });
    const counts: Record<string, number> = {};
    let total = 0;
    for (const r of rows) {
      const n = Number((r as any)?._count?.status || 0);
      counts[String((r as any)?.status)] = n;
      total += n;
    }
    return { counts, total, source: 'db' };
  }, async () => {
    let tasks: any[] = (remediationRouter as any).memoryTasks || [];
    if (scope.kind === 'tenant') tasks = tasks.filter((t) => String((t as any)?.tenantId || '') === String(scope.tenantId));
    if (deviceId) tasks = tasks.filter((t) => String((t as any)?.deviceId) === deviceId);
    const counts: Record<string, number> = {};
    for (const t of tasks) counts[String((t as any)?.status)] = (counts[String((t as any)?.status)] || 0) + 1;
    return { counts, total: tasks.length, source: 'fallback' };
  });
  res.json(data);
}));

// --- Auto-remediation circuit breaker (Tier 1 stability) ---
// GET  /remediations/breaker  — health introspection (any authenticated user)
// POST /remediations/breaker/reset — audited manual resume (SuperAdmin+)
remediationRouter.get('/breaker', asyncHandler(async (_req: any, res) => {
  const { getRemediationBreaker } = await import('./breaker-instance.js');
  res.json(getRemediationBreaker().snapshot());
}));

// --- Auto-remediation daily digest (Tier 3) ---
// GET /remediations/digest — last-24h activity rollup for the "one popup, not
// per-event toasts" UX: auto-created, retried, timed out, suppressed, ring
// holds, and the tasks needing operator attention. Works without DB (zeros).
remediationRouter.get('/digest', asyncHandler(async (_req: any, res) => {
  const since = new Date(Date.now() - 24 * 60 * 60 * 1000);
  const digest: any = {
    since: since.toISOString(),
    autoCreated: 0, retried: 0, timedOut: 0, suppressed: 0, ringWaiting: 0, errors: 0,
    needsAttention: [] as any[],
    breaker: null as any,
  };
  try {
    if (await isDbAvailable()) {
      const evts = await (prisma as any).auditEvent.findMany({
        where: { action: { in: ['remediation.auto_created', 'remediation.auto_retry', 'remediation.timeout', 'remediation.auto_suppressed_recent', 'remediation.auto_ring_waiting', 'remediation.breaker_blocked', 'remediation.auto_error', 'remediation.needs_attention'] }, createdAt: { gte: since } },
        orderBy: { createdAt: 'desc' },
        take: 500,
      });
      for (const e of evts) {
        let after: any = null;
        try { after = e.afterJson ? JSON.parse(e.afterJson) : null; } catch { after = null; }
        switch (e.action) {
          case 'remediation.auto_created': digest.autoCreated++; break;
          case 'remediation.auto_retry': digest.retried++; break;
          case 'remediation.timeout': digest.timedOut++; break;
          case 'remediation.auto_suppressed_recent': digest.suppressed++; break;
          case 'remediation.auto_ring_waiting': digest.ringWaiting++; break;
          case 'remediation.breaker_blocked': case 'remediation.auto_error': digest.errors++; break;
          case 'remediation.needs_attention':
            digest.needsAttention.push({
              taskId: e.targetId,
              reason: (after?.reason ? String(after.reason) : after?.retriesExhausted != null ? 'retries exhausted' : 'needs review'),
              at: e.createdAt,
              cve: after?.cve || null,
            });
            break;
        }
      }
      digest.needsAttention = digest.needsAttention.slice(0, 10);
    }
  } catch (e) {
    warn('remediation digest', e, 150);
  }
  try {
    const { getRemediationBreaker } = await import('./breaker-instance.js');
    digest.breaker = getRemediationBreaker().snapshot();
  } catch {}
  res.json(digest);
}));

// --- Auto-remediation dry-run preview (Tier 2) ---
// POST /remediations/preview — Operator+: computes what the auto-remediation
// trigger WOULD create right now (or why each candidate is blocked) without
// touching any device. Read-only; no tasks, no commands, no breaker effects.
remediationRouter.post('/preview', asyncHandler(async (req: any, res) => {
  if (bulkRoleOrder((req as any).user?.role || null) < 3) {
    return res.status(403).json({ error: 'Forbidden: Operator+ required for preview', code: 'FORBIDDEN' });
  }
  if (!(await isDbAvailable())) return res.status(503).json({ error: 'Preview requires DB', code: 'DB_UNAVAILABLE' });
  const { isAutoRemediationEnabled } = await import('../settings/routes.js');
  const globalEnabled = await isAutoRemediationEnabled();
  const { getRemediationBreaker } = await import('./breaker-instance.js');
  const breaker = getRemediationBreaker().snapshot();

  // P1 Task 5: typed scope. The old `callerTenant || '__unresolved__'` sent
  // preview at a predicate that matched nothing, which is fail-closed but
  // indistinguishable from "you have no candidates" — an operator could not
  // tell a mis-scoped request from a quiet fleet.
  const scope = await resolveTenantScope(req, { allowPlatform: true });
  if (scope.kind === 'unresolved') return unresolvedScopeResponse(scope, res);
  const callerTenant = scope.kind === 'tenant' ? scope.tenantId : null;
  const pol: any = await policyScoped('auto_remediate', callerTenant);
  const cfg: any = pol ? (typeof pol.configJson === 'string' ? JSON.parse(pol.configJson) : pol.configJson) : {};
  const policy = pol ? { id: pol.id, riskThreshold: cfg.riskThreshold ?? 90, requireApproval: cfg.requireApproval !== false, allowActions: cfg.allowActions || ['pkg_update'] } : null;

  const wouldCreate: any[] = [];
  const blocked: any[] = [];
  // QA F4.2: candidates are tenant-scoped (SuperAdmin sees all - their tenant
  // IS the platform view); previously any write-role Operator previewed (and
  // leaked) the whole platform's fleet. The action gate now mirrors the
  // trigger reroute so kernel-pinned rows are proposed as software_remove
  // purge instead of a doomed pkg_update.
  const isSuper = String((req as any).user?.role || '') === 'SuperAdmin';
  if (globalEnabled && policy && !breaker.tripped && (policy.allowActions.includes('pkg_update') || policy.allowActions.includes('software_remove'))) {
    const findings = await prisma.finding.findMany({
      where: { status: 'open', ...(callerTenant ? { tenantId: callerTenant } : {}) },
      include: { device: { include: { agent: { select: { lastHeartbeat: true } } } }, vulnerability: true },
      take: 500,
      orderBy: { riskScore: 'desc' },
    });
    for (const f of findings) {
      if (Number(f.riskScore) < policy.riskThreshold) continue;
      if (!f.vulnerability?.cveId) continue;
      const dev: any = f.device;
      const hb = dev?.agent?.lastHeartbeat ? Date.now() - new Date(dev.agent.lastHeartbeat).getTime() : Infinity;
      const rawPkg: string = ((): string => { try { const p = typeof f.evidenceJson === 'string' ? JSON.parse(f.evidenceJson) : f.evidenceJson; if (p?.os || p?.lifecycle) return ''; const derived = deriveFindingPackage(p, f.device ? { os: (f.device as any).os, osBuild: (f.device as any).osBuild } : undefined); if (!p?.software?.name && p?.scanner === 'trivy' && String(p?.pkg || '').trim() && String(p?.pkg || '').trim() === String(p?.target || '').trim()) return ''; return derived; } catch { return ''; } })();
      const entryPkg = rawPkg.trim();
      const kernelPinned = !!entryPkg && isKernelPinnedPkg(entryPkg);
      const suggested = kernelPinned && policy.allowActions.includes('software_remove') ? 'software_remove' : 'pkg_update';
      if (!policy.allowActions.includes(suggested)) continue; // same gate the trigger applies
      const open = await prisma.remediationTask.findFirst({
        where: { deviceId: f.deviceId, action: suggested, status: { in: [...OPEN_TASK_STATUSES] }, OR: [{ targetCve: f.vulnerability.cveId }, ...(entryPkg ? [{ targetPkg: entryPkg }] : [])] },
        select: { id: true },
      });
      const recent = await prisma.remediationTask.findFirst({
        where: { deviceId: f.deviceId, action: suggested, status: { in: ['failed', 'verified', 'success', 'rolled_back', 'rejected', 'verify_failed', 'cancelled'] }, OR: [{ targetCve: f.vulnerability.cveId }, ...(entryPkg ? [{ targetPkg: entryPkg }] : [])], updatedAt: { gte: new Date(Date.now() - 24 * 60 * 60 * 1000) } },
        select: { id: true },
      });
      const entry = { deviceId: f.deviceId, hostname: dev?.hostname || f.deviceId, cve: f.vulnerability.cveId, pkg: entryPkg, risk: Number(f.riskScore), action: suggested, ...(suggested === 'software_remove' ? { purge: true } : {}) };
      // Empty-pkg candidates (EOL detectors and other package-less findings)
      // can never verify a pkg_update — proposing them wasted operator review
      // and once created a nonsense task (live E2E). They NEVER belong in
      // wouldCreate; they belong in blocked with an explicit reason instead.
      // Whitespace-only counts as empty.
      if (!entry.pkg) {
        blocked.push({ ...entry, pkg: '', reason: 'no package evidence — needs operator review' });
        continue;
      }
      if (hb > 15 * 60 * 1000) blocked.push({ ...entry, reason: 'agent offline (stale heartbeat)' });
      else if (open) blocked.push({ ...entry, reason: 'task already queued' });
      else if (recent) blocked.push({ ...entry, reason: 'attempted in the last 24h — needs operator review' });
      else wouldCreate.push(entry);
      if (wouldCreate.length >= 100 && blocked.length >= 100) break;
    }
  }
  res.json({
    globalEnabled,
    breaker: { tripped: breaker.tripped, reason: breaker.reason, detail: breaker.detail },
    policy,
    scanned: true,
    // GAP4 honesty: wouldCreate is backed by machinery - the backlog sweep
    // (worker/auto-dispatch.ts) queues these automatically once enabled, and
    // ongoing discovery fires the trigger inline at ingest. sweepActive mirrors
    // the REAL switch (round-5: it used to claim true while disabled).
    sweepActive: globalEnabled,
    note: globalEnabled ? 'Backlog sweep + ingest-time trigger both active; these tasks will be created and dispatched through the normal gate stack.' : 'Enable auto-remediation in Settings to make this real (backlog sweep starts within a minute of enabling).',
    wouldCreate,
    blocked,
  });
}));

// Bulk findings -> tasks (GAP3, production readiness 2026-09-15): turn a
// multi-selected set of findings into approval-ready tasks in ONE action.
// Action per evidence shape (pip/npm evidence routes to its manager, everything
// else to the OS package manager); OS-level rows are honestly refused with a
// reason (they need the KB remediation flow, not pkg_update). Tasks land at
// pending_approval exactly like the per-finding Remediate button; deduped
// against any open task for the same finding.
remediationRouter.post('/bulk-create', asyncHandler(async (req: any, res) => {
  if (bulkRoleOrder((req as any).user?.role || null) < 3) {
    return res.status(403).json({ error: 'Forbidden: Operator+ required for bulk remediation', code: 'FORBIDDEN' });
  }
  if (!(await isDbAvailable())) return res.status(503).json({ error: 'DB unavailable', code: 'DB_UNAVAILABLE' });
  // P1 Task 5: refuse BEFORE the first finding read. The old
  // `callerTenant || 't_default'` + `if (callerTenant && ...)` pair meant an
  // unidentifiable caller got a default-tenant stamp AND a skipped tenant
  // guard — i.e. it could queue work against another tenant's findings.
  const scope = await resolveTenantScope(req);
  if (scope.kind === 'unresolved') return unresolvedScopeResponse(scope, res);
  const callerTenant = scope.tenantId;
  const ids = Array.isArray(req.body?.findingIds) ? (req.body.findingIds as unknown[]).slice(0, 100).map(String) : [];
  if (!ids.length) return res.status(400).json({ error: 'findingIds (non-empty array) required', code: 'VALIDATION' });
  const created: any[] = [];
  const skipped: any[] = [];
  const { firstFixed } = await import('../../lib/finding-package.js');
  const tenantId = callerTenant;
  const isSqlite = isSqliteUrl();
  for (const fid of ids) {
    try {
      const f: any = await prisma.finding.findUnique({ where: { id: fid }, include: { vulnerability: true, device: true } });
      if (!f) { skipped.push({ findingId: fid, reason: 'not found' }); continue; }
      // Tenant guard (QA pass HIGH-1, TN2 class): queueing against another
      // tenant's device must not be possible through the bulk door.
      if (callerTenant && String(f.tenantId) !== String(callerTenant)) { skipped.push({ findingId: fid, reason: 'not in your tenant' }); continue; }
      // ONE status gate for the bulk door, derived from the two classes the
      // server declares: the operator's terminal decisions
      // (`FINDING_OPERATOR_CLOSED`) and the already-proven-fixed class
      // (`FINDING_VERIFIED`). That is exactly the pair
      // `lib/remediation-dedupe.ts`'s `duplicateTaskRefusal` refuses on, so
      // the two doors now agree.
      //
      // What this replaced, and why it mattered: a hand-typed
      // `['open','triaged','in_progress','failed']` allowlist that sat ONE LINE
      // below a `FINDING_OPERATOR_CLOSED` check it fully subsumed (all three
      // operator-closed statuses are absent from that list), so the specific
      // "operator-closed finding" reason could never fire and the specific
      // check was dead code. The allowlist was also WRONG against the rest of
      // the server: it refused `remediation_approved` — the status a finding
      // sits in precisely when it has been approved and still needs the patch —
      // while `POST /remediations` accepted it. The same finding, bulk vs
      // single, produced opposite answers.
      //
      // No status weakens: `in_progress` and `failed` stay eligible (a failed
      // patch is the legitimate re-run `remediation-dedupe.ts` documents, and
      // `in_progress` still meets the open-task check below), and the only
      // behaviour that changes is that `remediation_approved` is no longer
      // refused — which is what "keep bulk behaviour consistent with the single
      // create" means. The refusal keeps naming the operator decision, because
      // the closed check runs first and returns its own text.
      if (FINDING_OPERATOR_CLOSED.includes(String(f.status))) { skipped.push({ findingId: fid, reason: 'operator-closed finding' }); continue; }
      if (FINDING_VERIFIED.includes(String(f.status))) { skipped.push({ findingId: fid, reason: `already ${String(f.status)}` }); continue; }
      let ev: any = {};
      try { ev = typeof f.evidenceJson === 'string' ? JSON.parse(f.evidenceJson || '{}') : (f.evidenceJson || {}); } catch { ev = {}; }
      if (ev?.os || ev?.lifecycle) { skipped.push({ findingId: fid, reason: 'OS-level finding - use the KB remediation flow (findings detail)' }); continue; }
      const pkg = String(ev?.software?.name || ev?.pkg || '').trim();
      if (!pkg) { skipped.push({ findingId: fid, reason: 'no package evidence' }); continue; }
      // Same package-name contract the manual create enforces (QA MEDIUM-10):
      // no shell-hostile strings, no CVE/EOL detector ids, no lockfile targets.
      if (!SAFE_PKG_RE.test(pkg) || INVALID_PKG_RE.test(pkg) || (!ev?.software?.name && pkg === String(ev?.target || '').trim())) {
        skipped.push({ findingId: fid, reason: 'package evidence is not an installable package name' });
        continue;
      }
      const vendor = String(ev?.software?.vendor || '').toLowerCase();
      // Round-6: version-pinned kernel packages get the purge-removal flow
      // (apt cannot upgrade them) - same rule the auto trigger applies.
      const kernelPinned = isKernelPinnedPkg(pkg);
      const action = kernelPinned ? 'software_remove' : vendor === 'pip' ? 'pip_update' : vendor === 'npm' ? 'npm_update' : 'pkg_update';
      // Mirror maybeAutoRemediate allow-check: a kernel-pinned purge queued
      // while the device tenant's auto_remediate policy disallows
      // software_remove is a doomed task — skip with a suppression audit.
      if (kernelPinned) {
        try {
          const pol: any = await policyScoped('auto_remediate', (f as any).tenantId || (f as any).device?.tenantId, 'override');
          if (pol) {
            let cfg: any = {};
            try { cfg = typeof pol.configJson === 'string' ? JSON.parse(pol.configJson) : (pol.configJson || {}); } catch {}
            const allowed: string[] = Array.isArray(cfg.allowActions) ? cfg.allowActions : ['pkg_update'];
            if (!allowed.includes('software_remove')) {
              skipped.push({ findingId: fid, reason: 'policy disallows software_remove for kernel-pinned package' });
              try {
                const a: any = await import('../audit/routes.js');
                await a.appendAudit({ action: 'remediation.auto_suppressed_recent', targetType: 'device', targetId: f.deviceId, afterJson: { cve: String(f.vulnerability?.cveId || ''), pkg, window: 'kernel-pinned-package', reason: 'bulk-create: policy allowActions lacks software_remove' } });
              } catch {}
              continue;
            }
          }
        } catch { /* policy unreadable: proceed (manual bulk is operator-driven) */ }
      }
      const targetVersion = firstFixed(ev?.fixedVersion || f.vulnerability?.fixedVersion || 'latest');
      const cve = String(f.vulnerability?.cveId || '');
      const params = normalizeActionParams(action, { pkg, targetVersion, ...(kernelPinned ? { purge: true } : {}), ...(cve ? { cve } : {}) });
      // Kernel-pinned fan-out: ONE purge task covers every CVE finding on the
      // superseded package (7,659-row class) - dedup at package level too.
      // Package-scope coalescing (fleet scale): one live task per
      // (device, action, package) — 42 same-package CVE findings must not
      // queue 42 identical installs. A live task whose target already covers
      // this finding's required fix absorbs it; one with a LOWER target is
      // upgraded (params re-signed) so a single install fixes every CVE.
      const openDup: any = await prisma.remediationTask.findFirst({ where: { status: { in: [...OPEN_TASK_STATUSES] }, OR: [{ findingId: fid }, { deviceId: f.deviceId, action, targetPkg: pkg }] }, select: { id: true, findingId: true, paramsJson: true, dryRun: true } });
      if (openDup && (openDup.findingId === fid || kernelPinned)) { skipped.push({ findingId: fid, reason: 'task already queued' }); continue; }
      if (openDup && !kernelPinned) {
        let curTarget = '';
        try {
          const cp: any = typeof openDup.paramsJson === 'string' ? JSON.parse(openDup.paramsJson || '{}') : (openDup.paramsJson || {});
          curTarget = String(cp?.targetVersion || '');
        } catch {}
        const need = String(targetVersion || '');
        if (curTarget && need && curTarget !== 'latest' && need !== 'latest') {
          let cmp = 0;
          try { cmp = compareVersions(need, curTarget, dialectForVendor(vendor)); } catch { cmp = 0; }
          if (cmp <= 0) {
            skipped.push({ findingId: fid, reason: `coalesced into ${openDup.id} (same package, queued target ${curTarget} covers ${need})` });
            continue;
          }
          try {
            const cp: any = typeof openDup.paramsJson === 'string' ? JSON.parse(openDup.paramsJson || '{}') : { ...((openDup.paramsJson as any) || {}) };
            const np = { ...cp, targetVersion: need };
            // AG-001: the raised target is re-signed as a canonical envelope, so
            // a queue-coalesced task never ships the superseded short hash.
            // AG-001: the raised target is re-signed as a canonical envelope, so
            // a queue-coalesced task never ships the superseded short hash. The
            // identity comes from the open task row plus this finding's device -
            // the coalesce query only selected the fields the comparison needed.
            // AG-002: the queued task's OWN dryRun is carried over. Coalescing
            // must not promote a simulated task into a real one.
            const raised = await issueTaskCommand({
              task: { id: openDup.id, deviceId: f.deviceId, tenantId: f.tenantId || tenantId, action, dryRun: !!openDup.dryRun },
              params: np,
              persistence: 'delivery',
              // Bookkeeping stamp only: this envelope never reaches a device, so
              // it must not occupy the (task, device, action) delivery slot.
              recordAttempt: false,
            });
            await prisma.remediationTask.update({
              where: { id: openDup.id },
              data: {
                paramsJson: (isSqlite ? JSON.stringify(np) : np) as any,
                // Round-6: this rewrite of paramsJson must restamp the index
                // columns derived from it. The coalesce query keys on
                // `targetPkg`, so a row whose payload is replaced while
                // targetCve/targetPkg keep describing the OLD payload is a
                // drift this exact sweep now reports (and, before it, nothing
                // did: the `...taskIndexFields(params)` spread 27 lines below
                // belongs to a DIFFERENT statement, the `create` in the
                // fall-through branch, so the file-level name-grep was
                // satisfied by it).
                ...taskIndexFields(np),
                payloadHash: raised.payloadHash,
                signature: raised.signature,
              },
            });
            skipped.push({ findingId: fid, reason: `coalesced into ${openDup.id} (queued target raised to ${need})` });
            continue;
          } catch { /* upgrade failed — fall through and create */ }
        }
      }
      const seedHash = hashPayloadShort(params);
      // BE-013: the queued task and its `remediation.created` event are ONE
      // transaction. The route used to emit a single `remediation.bulk_created`
      // SUMMARY after the loop, inside a swallowed `try {}` — so a failure there
      // left N queued patches (each of which an approver can then approve and a
      // dispatcher will push to a host) with no event naming who queued them. The
      // per-task event is what `POST /remediations` already emits, so bulk and
      // single now record the same claim; the summary below stays as the roll-up.
      //
      // WK-008. THE AUTHORITATIVE DEDUP READ MOVED INSIDE THE CREATING TRANSACTION.
      //
      // The `openDup` read above is a cheap filter, and being outside the
      // transaction it was a TOCTOU: two operators pressing Remediate over the
      // same finding both saw no open task and both created one, so the host got
      // two patch attempts and two conflicting verification outcomes for a single
      // finding. `POST /remediations` (the single-create door) already does not
      // have this hole — it runs `createTaskGuarded`, whose check and insert share
      // one transaction, for exactly this reason.
      //
      // THE PREDICATE IS NARROWER THAN THE READ ABOVE, AND THAT IS THE WHOLE
      // SUBTLETY. The outer read matches a package-scope sibling too, but it does
      // not treat that as a refusal: `:1052` either coalesces this finding into the
      // sibling's task or upgrades the sibling's target, and only falls through to
      // a create when neither applies. Re-reading with the OUTER predicate here
      // would therefore refuse exactly the case the coalescing logic just decided
      // is legitimate. So this re-read matches only what `:1051` treats as an
      // absolute skip: an open task for THIS finding, plus — only for the
      // kernel-pinned fan-out, where the purge is deduped per package — an open
      // task for this package.
      //
      // The result is a discriminated union rather than a bare row, for the reason
      // `createTaskGuarded` uses: "did I create it or was I refused" must not be a
      // question a caller can answer wrongly. And the audit returns null on the
      // refusal arm, so a refused create writes no `remediation.created` event for a
      // task that does not exist.
      const outcome = await withDurableWrite<{ created: any } | { duplicate: any }>(
        async (tx: any) => {
          const stillDup: any = await tx.remediationTask.findFirst({
            where: {
              status: { in: [...OPEN_TASK_STATUSES] },
              OR: kernelPinned
                ? [{ findingId: fid }, { deviceId: f.deviceId, action, targetPkg: pkg }]
                : [{ findingId: fid }],
            },
            select: { id: true, findingId: true },
          });
          if (stillDup) return { duplicate: stillDup };
          return {
            created: await tx.remediationTask.create({
              data: {
                tenantId: f.tenantId || tenantId,
                deviceId: f.deviceId,
                findingId: fid,
                action,
                paramsJson: isSqlite ? JSON.stringify(params) : (params as any),
                ...taskIndexFields(params),
                payloadHash: seedHash,
                signature: signCommand(seedHash),
                status: 'pending_approval',
                dryRun: false,
              } as any,
            }),
          };
        },
        (_tx: any, value: any) => {
          if (!value || !value.created) return null;
          return {
            action: 'remediation.created',
            targetType: 'remediation',
            targetId: value.created.id,
            actorId: (req as any).user?.sub || null,
            afterJson: { action, deviceId: f.deviceId, findingId: fid, signed: true, via: 'bulk-create' },
          };
        },
        async () => { throw new VmrError('DB_UNAVAILABLE', 'Database temporarily unavailable - retry the request'); },
        { op: 'remediation:bulk-create' },
      );
      // The refusal is REPORTED, not silent: a bulk create that quietly drops a
      // finding is indistinguishable from one where the finding was ineligible, and
      // the operator has no way to learn the task already exists.
      if (!outcome || !(outcome as any).created) {
        const dupeId = String((outcome as any)?.duplicate?.id || 'unknown');
        skipped.push({ findingId: fid, reason: `task already queued (${dupeId}) - a concurrent request claimed this finding first` });
        continue;
      }
      const task: any = (outcome as any).created;
      // AG-001: stamp the canonical envelope on the freshly queued task. This one
      // is bookkeeping - it is NOT delivered, so it records no attempt (AG-003).
      try {
        const queued = await issueTaskCommand({ task, params, persistence: 'delivery', recordAttempt: false });
        await stampTaskSignature(task.id, queued);
      } catch { /* the queued row keeps its seed stamp; dispatch re-signs */ }
      created.push({ id: task.id, findingId: fid, action, pkg: String(params.pkg || ''), targetVersion, cve, status: 'pending_approval' });
    } catch (e: any) {
      // A BOUNDARY failure is not a per-finding skip. `withDurableWrite` throws
      // when the task could not be committed WITH its event, and recording that
      // as `{reason: 'Database temporarily unavailable'}` under `skipped` would
      // be a fabricated outcome: the operator reads `created: []` and concludes
      // the finding was ineligible, when in fact the store refused the write. It
      // escapes to the route, which answers a retryable 503.
      if (e instanceof VmrError && (e.code === 'DB_UNAVAILABLE' || e.code === 'CONFLICT')) throw e;
      skipped.push({ findingId: fid, reason: String(e?.message || e).slice(0, 120) });
    }
  }
  // The ROLL-UP, not the claim. Every queued task already committed with its own
  // `remediation.created` event above, so a lost summary cannot hide a patch
  // that exists — and the loss is still counted by `appendAudit` into
  // `auditDegradedState()`, which `GET /audit/verify` exposes. Swallowing is
  // therefore correct HERE and only here: the alternative is a 503 that tells an
  // operator to retry a bulk create whose tasks already exist (the retry would
  // report every one of them as "task already queued", i.e. a false zero).
  try {
    const a: any = await import('../audit/routes.js');
    await a.appendAudit({ action: 'remediation.bulk_created', targetType: 'remediation', targetId: 'bulk', actorId: (req as any).user?.sub || null, afterJson: { created: created.length, skipped: skipped.length, createdIds: created.map((c) => c.id).slice(0, 50) } });
  } catch {}
  res.json({ created, skipped });
}));

remediationRouter.post('/breaker/reset', asyncHandler(async (req: any, res) => {
  // Role gate lives here (instead of requireRole middleware) so the 403
  // carries the taxonomy code. Message text matches requireRole exactly.
  if (!(req as any).user) {
    const eb = toErrorBody(new VmrError('AUTH_REQUIRED', 'Unauthorized'));
    return res.status(eb.status).json(eb.body);
  }
  if ((req as any).user?.role !== 'SuperAdmin') {
    const eb = toErrorBody(new VmrError('FORBIDDEN', 'Forbidden: SuperAdmin required'));
    return res.status(eb.status).json(eb.body);
  }
  const { getRemediationBreaker } = await import('./breaker-instance.js');
  const before = getRemediationBreaker().snapshot();
  const actor = req.user?.email || req.user?.sub || 'operator';
  // BE-013: the record is made BEFORE the interlock is released, and a failure
  // to make it durable REFUSES the reset. There is no transaction to put this in
  // — the breaker is a process-local circuit breaker, not a row — so wrapping the
  // reset in `withDurableWrite` would be a ceremonial transaction holding no
  // state. The honest fail-closed shape is the ordering: "who re-enabled
  // auto-remediation after the breaker tripped, and why" must be answerable from
  // the hash chain before the platform is allowed to act on it again. The
  // residual torn state is the SAFE direction: a crash between the append and the
  // reset leaves the breaker tripped, never a silently re-armed platform.
  const a: any = await import('../audit/routes.js');
  await a.appendAudit({ action: 'remediation.breaker_reset', targetType: 'system', targetId: 'auto-remediation', afterJson: { actor, wasTripped: before.tripped, reason: before.reason, detail: before.detail } });
  getRemediationBreaker().reset();
  res.json({ ok: true, breaker: getRemediationBreaker().snapshot() });
}));

remediationRouter.get('/:id', asyncHandler(async (req, res) => {
  const found = await loadTask(req.params.id);
  if (!found) return res.status(404).json({ error: 'Not found', code: 'NOT_FOUND' });
  if (!(await assertTaskInTenant(found.task, req, res))) return;
  res.json({ task: found.task, source: found.where === 'db' ? 'db' : 'fallback' });
}));

// F-18 stages 8-9: the task lifecycle (create/approve/reject/cancel/delete/
// bulk/schedule) and the agent result/verify/rollback/fallback routes, mounted
// after the read/preview routes in the original registration order.
remediationRouter.use('/', taskRouter);
remediationRouter.use('/', agentRouter);

