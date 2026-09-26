import { Router } from 'express';
import { z } from 'zod';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { withDb, withDbWrite, parseJsonField, isSqliteUrl } from '../../lib/db.js';
import { authRequired, requireRole } from '../../middleware/auth.js';
import { currentTenantId } from '../../lib/tenant.js';
import { defaultTenantId, policiesListed } from '../../lib/policy.js';
import { asyncHandler } from '../../middleware/async-handler.js';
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
  const data = await withDbWrite(async () => {
    const existing: any = await prisma.policy.findUnique({ where: { id: req.params.id } });
    if (!existing) return null;
    // R6-4: tenant guard - non-SuperAdmin may only touch their own tenant's
    // policy; out-of-scope ids 404 (no existence disclosure).
    const isSuper = String((req as any).user?.role || '') === 'SuperAdmin';
    if (!isSuper) { const caller = await currentTenantId(req); if (caller && existing.tenantId && existing.tenantId !== caller) return null; }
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
  const data = await withDbWrite(async () => {
    const existing: any = await prisma.policy.findUnique({ where: { id: req.params.id } });
    if (!existing) return null;
    const isSuper = String((req as any).user?.role || '') === 'SuperAdmin';
    if (!isSuper) { const caller = await currentTenantId(req); if (caller && existing.tenantId && existing.tenantId !== caller) return null; }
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
  const awxUrl = process.env.AWX_URL || null;
  res.json({
    orchestrator: awxUrl ? 'awx' : 'agent',
    stub: !awxUrl,
    awxUrl,
    awxTemplateId: process.env.AWX_TEMPLATE_ID || process.env.AWX_JOB_TEMPLATE_ID || null,
    message: awxUrl ? 'AWX configured' : 'AWX stub (set AWX_URL/AWX_TOKEN to enable)',
  });
}));

policyRouter.post('/:id/trigger', asyncHandler(authRequired), requireRole('SuperAdmin', 'TenantAdmin', 'Operator'), asyncHandler(async (req, res) => {
  const found = await withDb(async () => {
    const p: any = await prisma.policy.findUnique({ where: { id: req.params.id } });
    if (!p) return null;
    // R6-4: launching an AWX playbook from another tenant's policy is off-limits.
    const isSuper = String((req as any).user?.role || '') === 'SuperAdmin';
    if (!isSuper) { const caller = await currentTenantId(req); if (caller && p.tenantId && p.tenantId !== caller) return null; }
    return { ...p, configJson: parseJsonField(p.configJson) };
  }, async () => {
    const p = policies.find(x => x.id === req.params.id);
    return p ? { ...p } : null;
  });
  if (!found) return res.status(404).json({ error: 'Policy not found', code: 'NOT_FOUND' });

  // AG-001: playbook, target, variables, and template are POLICY-OWNED. A
  // body-supplied templateId/limit/extraVars is never read: this endpoint
  // launches the orchestrator job the tenant configured, so an operator with
  // this role cannot redirect the job at another template or another host.
  const cfg: any = (found as any).configJson || {};
  const playbook = String(cfg.playbook || cfg.playbookFile || 'windows_patch.yml');
  const configuredLimit = cfg.limit ?? cfg.vmr_limit ?? cfg.hostname;
  if (configuredLimit === undefined || configuredLimit === null || String(configuredLimit).trim() === '') {
    return res.status(409).json({ error: 'Policy has no configured AWX target: set configJson.limit before triggering', code: 'VALIDATION' });
  }
  // Never allow a silent all-fleet trigger from this route.
  if (String(configuredLimit).trim() === 'all') {
    return res.status(400).json({ error: 'Refusing fleet-wide trigger: the policy must name an explicit limit', code: 'VALIDATION' });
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
  try {
    const { triggerAwxJob } = await import('../remediation/awx.js');
    const result = await triggerAwxJob({ playbook, limit, extraVars: extraVars as any, templateId, dryRun });
    if (result.simulated) {
      // No job id exists for a simulation, so the response must not invent one.
      try {
        const a: any = await import('../audit/routes.js');
        await a.appendAudit({ action: 'policy.playbook_dry_run', targetType: 'policy', targetId: found.id, afterJson: { playbook, limit, simulated: true, receipt: result.receipt } });
      } catch {}
      return res.json({ policyId: found.id, playbook, limit, ...result, jobId: null, jobIdText: '', triggered: false, simulated: true, dryRun: true, resultKind: 'dry_run' });
    }
    // Audit hook
    try {
      const a: any = await import('../audit/routes.js');
      await a.appendAudit({ action: 'policy.playbook_triggered', targetType: 'policy', targetId: found.id, afterJson: { playbook, limit, jobId: result.jobId, stub: result.stub, receipt: result.receipt } });
    } catch {}
    res.json({ policyId: found.id, playbook, limit, ...result, jobId: result.jobIdNumber ?? result.jobId, jobIdText: result.jobId, triggered: true, simulated: false, resultKind: 'execution' });
  } catch (e: any) {
    res.status(500).json({ error: 'playbookTrigger failed', detail: String(e).slice(0, 400) });
  }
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
