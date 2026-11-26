import { Router } from 'express';
import { z } from 'zod';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { withDb, withDbWrite, parseJsonField, isSqliteUrl, hasConfiguredDatabase } from '../../lib/db.js';
import { authRequired, requireRole } from '../../middleware/auth.js';
import { currentTenantId, resolveTenantScope, unresolvedScopeResponse, isPlatformCaller } from '../../lib/tenant.js';
import { defaultTenantId, policiesListed } from '../../lib/policy.js';
import { warn } from '../../lib/errors.js';
import { asyncHandler } from '../../middleware/async-handler.js';
import { readIntegrationConfig } from '../../lib/integration-credentials.js';
export const policyRouter = Router();

// Fallback when DB not available — real data is in Prisma (seeded)
export let policies: any[] = [
  { id: 'p_001', tenantId: 't_default', type: 'scan_freq', name: 'Critical daily', configJson: { group: 'servers', cron: '0 2 * * *', criticality: 4 }, enabled: true, updatedAt: new Date().toISOString() },
  { id: 'p_002', tenantId: 't_default', type: 'sla', name: 'Default SLA', configJson: { kev: '24h', critical: '7d', high: '14d', medium: '30d' }, enabled: true, updatedAt: new Date().toISOString() },
  { id: 'p_003', tenantId: 't_default', type: 'auto_remediate', name: 'Auto patch low-risk', configJson: { riskThreshold: 60, allowActions: ['pkg_update'], requireApproval: true }, enabled: false, updatedAt: new Date().toISOString() },
  { id: 'p_004', tenantId: 't_default', type: 'maintenance_window', name: 'Prod Sat 02:00', configJson: { group: 'servers', cron: '0 2 * * 6', timezone: 'UTC', durationHours: 4 }, enabled: true, updatedAt: new Date().toISOString() },
  { id: 'p_005', tenantId: 't_default', type: 'exclusion', name: 'False positive CVE-2024-21412 on WKS-012', configJson: { cve: 'CVE-2024-21412', deviceId: 'dev_001', reason: 'compensating control', expiresAt: '2026-09-30' }, enabled: true, updatedAt: new Date().toISOString() },
];

policyRouter.get('/', asyncHandler(async (req, res) => {
  const type = req.query.type as string | undefined;
  const data = await withDb(async () => {
    // R6-4: SuperAdmin sees everything (or ?tenantId=<id|name>); every other
    // caller (incl. anonymous GET under VMR_PUBLIC_READ) is pinned to the
    // 'default' tenant they resolve to - previously this route only ever
    // listed the default tenant's rows regardless of caller.
    const isSuper = String((req as any).user?.role || '') === 'SuperAdmin';
    let tid: string | null = null;
    if (isSuper) {
      const want = String(req.query.tenantId || '').trim();
      if (want) {
        const t: any = await prisma.tenant.findFirst({ where: { OR: [{ id: want }, { name: want }] }, select: { id: true } });
        if (!t) return { policies: [], source: 'db' as const };
        tid = t.id;
      }
    } else {
      tid = await currentTenantId(req) ?? await defaultTenantId();
    }
    // Round-8 finding 5: the list read goes through the lib/policy.ts scoped
    // helper (tenant-pinned; override/union semantics preserved by the
    // caller-side tid resolution above) — no second raw path.
    const dbPols: any[] = await policiesListed({ tenantId: tid, superAll: isSuper, type });
    const mapped = dbPols.map((p: any) => ({ ...p, configJson: parseJsonField(p.configJson), createdAt: p.createdAt.toISOString(), updatedAt: p.updatedAt.toISOString() }));
    return { policies: mapped, source: 'db' };
  }, async () => {
    const filtered = type ? policies.filter(p => p.type === type) : policies;
    return { policies: filtered, source: 'fallback' };
  });
  res.json(data);
}));

const createSchema = z.object({ type: z.string(), name: z.string(), configJson: z.record(z.any()), enabled: z.boolean().optional(), tenantId: z.string().optional() });

/**
 * The ONE write-scope decision a policy MUTATION makes, shared by PATCH, DELETE
 * and the AWX trigger. Fail-CLOSED (P2 Task 11 / FE-017's "add a tenant-scope
 * regression for non-SuperAdmin deletion", which is what surfaced this).
 *
 * The guard used to be
 *
 *   if (!isSuper) { const caller = await currentTenantId(req);
 *                  if (caller && existing.tenantId && existing.tenantId !== caller) return null; }
 *
 * and the leading `caller &&` is a FAIL-OPEN. `currentTenantId` returns null for
 * a claim that names no tenant and for a tenant lookup that THREW — and in
 * exactly those cases the comparison was skipped entirely, so a write-role
 * caller with an unresolvable scope could PATCH, DELETE and launch AWX jobs
 * from ANOTHER tenant's policy. `resolveTenantScope` exists precisely to keep
 * "the claim does not resolve" and "this caller is entitled to the platform
 * view" as two different answers; a mutation must never confuse them.
 *
 * `tenantId: null` means the explicit SuperAdmin platform exemption (retained:
 * it is a route-role exemption, and a policy console is where a platform
 * operator works). Every other caller gets exactly one tenant, and a row whose
 * `tenantId` is not that tenant is simply not theirs.
 */
type PolicyWriteScope = { tenantId: string | null; unresolved: any | null };

/**
 * KNOWN, DELIBERATELY VISIBLE GAP — these three writes are NOT audited.
 *
 * `POST /policies`, `PATCH /policies/:id` and `DELETE /policies/:id` commit
 * through `withDbWrite`, which carries no `appendAudit` and no `setting.updated`
 * -style event, so the audit chain records nothing when a policy that governs
 * auto-remediation, maintenance windows or SLAs is created, edited, toggled or
 * deleted. (`POST /:id/trigger` IS audited, in three forms: `…_dry_run`,
 * `…_launch_refused` and `…_triggered`.)
 *
 * It was NOT closed here. Closing it means choosing a vocabulary — three new
 * event names, and whether a tenant policy edit is one `policy.updated` or a
 * per-key `policy.key_updated` — and inventing event vocabulary is a product
 * decision, not a durability fix. The alternative half-measure, wrapping the
 * mutation in `withDurableWrite` with a placeholder event, would put a name
 * nobody chose into a tamper-evident chain. The claim is recorded here and in
 * the lane report instead, where a reader cannot miss it, and `POST /audit/verify`
 * will report the chain as VALID while this hole is open: chain validity is not
 * trail completeness.
 */
async function resolvePolicyWriteScope(req: any): Promise<PolicyWriteScope> {
  if (isPlatformCaller(req)) return { tenantId: null, unresolved: null };
  const scope = await resolveTenantScope(req);
  if (scope.kind === 'unresolved') return { tenantId: null, unresolved: scope };
  return { tenantId: scope.kind === 'tenant' ? scope.tenantId : null, unresolved: null };
}

/** Is this row the caller's to mutate? `null` scope = SuperAdmin platform view. */
function policyWritableBy(row: any, scope: PolicyWriteScope): boolean {
  if (scope.tenantId === null) return true;
  if (!row?.tenantId) return false;
  return String(row.tenantId) === String(scope.tenantId);
}

// PATCH validation: previously body.name/configJson/enabled were read raw —
// enabled:"false" (truthy string) flipped policies ON and a string configJson
// 500'd in the sqlite JSON.stringify path. Strict so unknown keys are rejected.
const patchSchema = z.object({
  name: z.string().min(1).max(200).optional(),
  configJson: z.record(z.any()).optional(),
  enabled: z.boolean().optional(),
}).strict();

policyRouter.post('/', asyncHandler(authRequired), requireRole('SuperAdmin', 'TenantAdmin', 'Operator'), asyncHandler(async (req, res) => {
  const parsed = createSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: parsed.error.issues.map((i: any) => `${i.path.join('.')}: ${i.message}`).join('; '), code: 'VALIDATION' });
  const data = await withDbWrite(async () => {
    // R6-4: policies are created IN A TENANT. SuperAdmin may target one via
    // body.tenantId (id or name); everyone else is pinned to their own
    // (previously hardcoded to 'default' for all callers).
    const isSuper = String((req as any).user?.role || '') === 'SuperAdmin';
    let tenantId: string | null = null;
    if (isSuper && parsed.data.tenantId) {
      const t: any = await prisma.tenant.findFirst({ where: { OR: [{ id: String(parsed.data.tenantId) }, { name: String(parsed.data.tenantId) }] }, select: { id: true } });
      if (!t) return { error: 'Unknown tenantId', code: 'NOT_FOUND' } as any;
      tenantId = t.id;
    }
    if (!tenantId) tenantId = (await currentTenantId(req)) || await defaultTenantId() || 't_default';
    const isSqlite = isSqliteUrl();
    const pol: any = await prisma.policy.create({
      data: {
        tenantId,
        type: parsed.data.type,
        name: parsed.data.name,
        configJson: (isSqlite ? JSON.stringify(parsed.data.configJson) : parsed.data.configJson) as any,
        enabled: parsed.data.enabled ?? true,
      } as any,
    });
    return { policy: { ...pol, configJson: parseJsonField(pol.configJson), createdAt: pol.createdAt.toISOString(), updatedAt: pol.updatedAt.toISOString() }, source: 'db' };
  }, async () => {
    // Demo mode ONLY (no DATABASE_URL). A configured primary that throws is a
    // 503 DB_UNAVAILABLE from withDbWrite: the memory store is not the platform,
    // and a 201 from it is a policy that exists on nobody's fleet.
    const pol = { id: 'p_' + Math.random().toString(36).slice(2,6), tenantId: 't_default', ...parsed.data, enabled: parsed.data.enabled ?? true, updatedAt: new Date().toISOString() };
    policies.push(pol);
    return { policy: pol, source: 'memory' };
  });
  if ((data as any)?.error) return res.status(404).json(data);
  res.status(201).json(data);
}));

policyRouter.patch('/:id', asyncHandler(authRequired), requireRole('SuperAdmin', 'TenantAdmin', 'Operator'), asyncHandler(async (req, res) => {
  const parsed = patchSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: parsed.error.issues.map((i: any) => `${i.path.join('.')}: ${i.message}`).join('; '), code: 'VALIDATION' });
  // Mass-assignment guard: only whitelisted fields are updatable
  const body: any = parsed.data;
  const patch: any = { updatedAt: new Date() };
  if (body.name !== undefined) patch.name = body.name;
  if (body.configJson !== undefined) patch.configJson = body.configJson;
  if (body.enabled !== undefined) patch.enabled = body.enabled;
  // Resolved BEFORE the write arm, so an unresolvable scope is refused with the
  // platform's own typed answer (503 TENANT_SCOPE_UNRESOLVED) instead of being
  // read as "no scope restriction applies". 503, not 404: the request is
  // well-formed and the caller is authenticated — the platform cannot say WHICH
  // tenant it is, and "Not found" would blame the policy.
  const scope = await resolvePolicyWriteScope(req);
  if (scope.unresolved) return unresolvedScopeResponse(scope.unresolved, res);
  const data = await withDbWrite(async () => {
    const existing: any = await prisma.policy.findUnique({ where: { id: req.params.id } });
    if (!existing) return null;
    // R6-4: tenant guard - non-SuperAdmin may only touch their own tenant's
    // policy; out-of-scope ids 404 (no existence disclosure).
    if (!policyWritableBy(existing, scope)) return null;
    const isSqlite = isSqliteUrl();
    const updateData: any = { ...patch };
    if (updateData.configJson && typeof updateData.configJson === 'object') {
      updateData.configJson = (isSqlite ? JSON.stringify(updateData.configJson) : updateData.configJson) as any;
    }
    const updated: any = await prisma.policy.update({ where: { id: req.params.id }, data: updateData });
    return { policy: { ...updated, configJson: parseJsonField(updated.configJson), createdAt: updated.createdAt.toISOString(), updatedAt: updated.updatedAt.toISOString() }, source: 'db' };
  }, async () => {
    const p = policies.find(x => x.id === req.params.id);
    if (!p) return null;
    Object.assign(p, { ...patch, updatedAt: new Date().toISOString() });
    return { policy: p, source: 'memory' };
  });
  if (!data) return res.status(404).json({ error: 'Not found', code: 'NOT_FOUND' });
  res.json(data);
}));

policyRouter.delete('/:id', asyncHandler(authRequired), requireRole('SuperAdmin', 'TenantAdmin', 'Operator'), asyncHandler(async (req, res) => {
  const scope = await resolvePolicyWriteScope(req);
  if (scope.unresolved) return unresolvedScopeResponse(scope.unresolved, res);
  const data = await withDbWrite(async () => {
    const existing: any = await prisma.policy.findUnique({ where: { id: req.params.id } });
    if (!existing) return null;
    if (!policyWritableBy(existing, scope)) return null;
    await prisma.policy.delete({ where: { id: req.params.id } });
    return { ok: true, source: 'db' };
  }, async () => {
    const before = policies.length;
    policies = policies.filter(x => x.id !== req.params.id);
    if (policies.length === before) return null;
    return { ok: true, source: 'memory' };
  });
  if (!data) return res.status(404).json({ error: 'Not found', code: 'NOT_FOUND' });
  res.json(data);
}));

// --- AWX playbookTrigger binding (F06) ---
// Binds policy orchestrator config to AWX bridge so that remediation schedule can switch
// between agent push and AWX dispatch based on policy.configJson.orchestrator==="awx".
// Endpoints:
//   POST /policies/:id/trigger — manually launch a playbook via AWX (or stub) for a limit.
//   GET  /policies/orchestrator/status — report AWX stub vs real (AWX_URL)
policyRouter.get('/orchestrator/status', asyncHandler(async (_req, res) => {
  const cfg = await readIntegrationConfig('awx');
  const awxUrl = cfg.url || null;
  res.json({
    orchestrator: awxUrl ? 'awx' : 'agent',
    stub: !awxUrl,
    awxUrl,
    awxTemplateId: process.env.AWX_TEMPLATE_ID || process.env.AWX_JOB_TEMPLATE_ID || null,
    message: awxUrl ? 'AWX configured' : 'AWX stub (set AWX_URL/AWX_TOKEN to enable)',
  });
}));

// P1 Task 12 (BE-019/BE-020): the codes this route can answer with. Each names a
// DIFFERENT thing that went wrong, because the previous route answered a
// refused launch with `200 { triggered: true }` and a thrown error with a body
// that had no `code` at all - so a client could not tell "AWX refused" from
// "the policy store is down" from "the route has a bug", and none of them from
// success.
const POLICY_TARGET_UNCONFIGURED_CODE = 'POLICY_AWX_TARGET_UNCONFIGURED';
const POLICY_FLEET_TRIGGER_REFUSED_CODE = 'POLICY_FLEET_TRIGGER_REFUSED';
const POLICY_STORE_UNAVAILABLE = 'Policy store unavailable - the policy could not be read, so no launch was attempted. Retry shortly.';

policyRouter.post('/:id/trigger', asyncHandler(authRequired), requireRole('SuperAdmin', 'TenantAdmin', 'Operator'), asyncHandler(async (req, res) => {
  // Same fail-closed write scope as PATCH/DELETE, and it is decided BEFORE the
  // policy is read: a launch is a mutation of the orchestrator, and an
  // unresolvable caller scope must not be read as "any policy will do".
  const scope = await resolvePolicyWriteScope(req);
  if (scope.unresolved) return unresolvedScopeResponse(scope.unresolved, res);
  // P1 Task 12: the read is FAIL-CLOSED. It used to run through `withDb`, whose
  // fallback is the in-memory demo array - so a CONFIGURED database that threw
  // answered `404 Policy not found` for a policy that exists. That is the worst
  // of the four conflations: a store outage read as "this policy does not
  // apply", and the operator concluded there was nothing to do. Only a genuinely
  // unconfigured database (explicit demo mode) reaches the memory arm.
  const found = hasConfiguredDatabase()
    ? await (async () => {
        let p: any;
        try {
          p = await prisma.policy.findUnique({ where: { id: req.params.id } });
        } catch (e: any) {
          warn('policy trigger read', e, 200);
          // Answered here rather than thrown to the terminal funnel so the body carries the same `awx` discriminator every other refusal on this route carries: a client must be able to tell a policy store that is down from an AWX that refused, without parsing prose. `code` stays inside the shipped taxonomy so existing clients still branch on it.
          return res.status(503).json({ error: POLICY_STORE_UNAVAILABLE, code: 'DB_UNAVAILABLE', awx: { outcome: 'refused', reason: 'policy-store-unavailable', retryable: true, requestSent: false, awxStatus: null, jobId: null } });
        }
        if (!p) return null;
        // R6-4: launching an AWX playbook from another tenant's policy is
        // off-limits. Answered as NOT_FOUND, never 403: a 403 would disclose
        // that the id exists in some other tenant.
        if (!policyWritableBy(p, scope)) return null;
        return { ...p, configJson: parseJsonField(p.configJson) };
      })()
    : (() => { const p = policies.find(x => x.id === req.params.id); return p ? { ...p } : null; })();
  if (!found) return res.status(404).json({ error: 'Policy not found', code: 'NOT_FOUND' });

  // AG-001: playbook, target, variables, and template are POLICY-OWNED. A
  // body-supplied templateId/limit/extraVars is never read: this endpoint
  // launches the orchestrator job the tenant configured, so an operator with
  // this role cannot redirect the job at another template or another host.
  const cfg: any = (found as any).configJson || {};
  const playbook = String(cfg.playbook || cfg.playbookFile || 'windows_patch.yml');
  const configuredLimit = cfg.limit ?? cfg.vmr_limit ?? cfg.hostname;
  if (configuredLimit === undefined || configuredLimit === null || String(configuredLimit).trim() === '') {
    // A refusal BY the policy, not a malformed request: 409 with a code that
    // names the policy, not `VALIDATION`, which tells a client its own payload
    // was wrong. The policy cannot name a target, so nothing can be launched.
    return res.status(409).json({
      error: 'Policy has no configured AWX target: set configJson.limit before triggering',
      code: POLICY_TARGET_UNCONFIGURED_CODE,
      policyId: found.id,
      awx: { outcome: 'refused-by-policy', reason: 'policy-target-unconfigured', retryable: false, requestSent: false, awxStatus: null, jobId: null },
    });
  }
  // Never allow a silent all-fleet trigger from this route.
  if (String(configuredLimit).trim() === 'all') {
    return res.status(400).json({
      error: 'Refusing fleet-wide trigger: the policy must name an explicit limit',
      code: POLICY_FLEET_TRIGGER_REFUSED_CODE,
      policyId: found.id,
      awx: { outcome: 'refused-by-policy', reason: 'policy-limit-is-fleet-wide', retryable: false, requestSent: false, awxStatus: null, jobId: null },
    });
  }
  const limit = String(configuredLimit);
  const extraVars = cfg.extraVars && typeof cfg.extraVars === 'object' && !Array.isArray(cfg.extraVars) ? cfg.extraVars : {};
  const templateId = cfg.templateId ?? process.env.AWX_TEMPLATE_ID;
  // AG-002: the dry-run decision is POLICY-OWNED, exactly as the template,
  // target, and variables are. `req.body.dryRun` is never read, and a
  // `dryRun` key inside the policy's own extraVars is ordinary data - the
  // adapter forces the signed value into the launch vars.
  const dryRun = cfg.dryRun === true;

  // Dynamic import to avoid cycle; triggerAwxJob is the SAME adapter the
  // remediation and integration routes use, so there is one launch path.
  let result: any;
  try {
    const { triggerAwxJob } = await import('../remediation/awx.js');
    result = await triggerAwxJob({ playbook, limit, extraVars: extraVars as any, templateId, dryRun });
  } catch (e: any) {
    // The adapter is not supposed to throw (it reports unreachable as a value),
    // so a throw here is a defect on this route's side. It must still answer the
    // flat {error, code} envelope - the old body had no `code`, so a client
    // could not branch on it.
    warn('policy trigger launch', e, 200);
    return res.status(502).json({
      error: 'The AWX launch could not be attempted. No job was created and no policy work was queued.',
      code: 'AWX_LAUNCH_ATTEMPT_FAILED',
      policyId: found.id,
      awx: { outcome: 'refused', reason: 'launch-attempt-threw', retryable: true, requestSent: false, awxStatus: null, jobId: null },
    });
  }

  // P1 Task 12 (BE-020): the launch state decides the answer. `accepted` is the
  // ONLY value that may answer 200 with `triggered: true`, and it requires HTTP
  // 2xx, ok, and a POSITIVE numeric job id - re-derived here from the adapter's
  // own fields, not taken on trust.
  const { classifyAwxLaunch, awxRefusalResponse } = await import('../remediation/awx-receipt.js');
  const decision = classifyAwxLaunch(result);
  if (decision.outcome === 'simulated') {
    // No job id exists for a simulation, so the response must not invent one.
    try {
      const a: any = await import('../audit/routes.js');
      await a.appendAudit({ action: 'policy.playbook_dry_run', targetType: 'policy', targetId: found.id, afterJson: { playbook, limit, simulated: true, receipt: result.receipt } });
    } catch {}
    return res.json({ policyId: found.id, playbook, limit, ...result, jobId: null, jobIdText: '', triggered: false, simulated: true, dryRun: true, resultKind: 'dry_run' });
  }
  if (decision.outcome === 'refused') {
    // A refused launch records a REFUSAL, never a `policy.playbook_triggered`
    // event: an audit trail that says the playbook ran when AWX created no job
    // is the false operational state BE-020 is about.
    const refusal = awxRefusalResponse(decision, { policyId: found.id, playbook, limit, auditEvent: 'policy.playbook_launch_refused' });
    try {
      const a: any = await import('../audit/routes.js');
      await a.appendAudit({ action: 'policy.playbook_launch_refused', targetType: 'policy', targetId: found.id, afterJson: { playbook, limit, reason: decision.reason, awxStatus: decision.awxStatus, retryable: decision.retryable, requestSent: decision.reason !== 'not-configured' } });
    } catch {}
    return res.status(refusal.status).json(refusal.body);
  }
  // Audit hook
  try {
    const a: any = await import('../audit/routes.js');
    await a.appendAudit({ action: 'policy.playbook_triggered', targetType: 'policy', targetId: found.id, afterJson: { playbook, limit, jobId: decision.jobId, jobIdText: decision.jobIdText, stub: false, receipt: result.receipt } });
  } catch {}
  res.json({
    policyId: found.id, playbook, limit, ...result,
    jobId: decision.jobId, jobIdText: decision.jobIdText,
    triggered: true, simulated: false, resultKind: 'execution',
    awx: { outcome: decision.outcome, reason: null, retryable: false, requestSent: true, awxStatus: decision.awxStatus, jobId: decision.jobId, templateId: decision.templateId || null, limit: decision.limit || null, extraVarsHash: decision.extraVarsHash, droppedVarKeys: decision.droppedKeys },
  });
}));

// Export helper for remediation to resolve orchestrator without import cycle
export function getOrchestratorConfig(): { enabled: boolean; orchestrator: string | null; templateId?: string | number } {
  const awx = policies.find(p => (p.configJson as any)?.orchestrator?.toLowerCase?.() === 'awx');
  if (awx) return { enabled: !!awx.enabled, orchestrator: 'awx', templateId: (awx.configJson as any)?.templateId };
  if (process.env.AWX_URL) return { enabled: true, orchestrator: 'awx', templateId: (process.env.AWX_TEMPLATE_ID as any) };
  return { enabled: false, orchestrator: null };
}

// Alias per spec naming
export const playbookTrigger = async (opts: { playbook: string; limit: string; extraVars: Record<string, any>; templateId?: string | number; dryRun?: boolean }) => {
  const { triggerAwxJob } = await import('../remediation/awx.js');
  return triggerAwxJob(opts);
};
