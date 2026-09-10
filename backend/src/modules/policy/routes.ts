import { Router } from 'express';
import { z } from 'zod';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { withDb, parseJsonField, isSqliteUrl } from '../../lib/db.js';
import { authRequired, requireRole } from '../../middleware/auth.js';
export const policyRouter = Router();

// Fallback when DB not available — real data is in Prisma (seeded)
export let policies: any[] = [
  { id: 'p_001', tenantId: 't_default', type: 'scan_freq', name: 'Critical daily', configJson: { group: 'servers', cron: '0 2 * * *', criticality: 4 }, enabled: true, updatedAt: new Date().toISOString() },
  { id: 'p_002', tenantId: 't_default', type: 'sla', name: 'Default SLA', configJson: { kev: '24h', critical: '7d', high: '14d', medium: '30d' }, enabled: true, updatedAt: new Date().toISOString() },
  { id: 'p_003', tenantId: 't_default', type: 'auto_remediate', name: 'Auto patch low-risk', configJson: { riskThreshold: 60, allowActions: ['pkg_update'], requireApproval: true }, enabled: false, updatedAt: new Date().toISOString() },
  { id: 'p_004', tenantId: 't_default', type: 'maintenance_window', name: 'Prod Sat 02:00', configJson: { group: 'servers', cron: '0 2 * * 6', timezone: 'UTC', durationHours: 4 }, enabled: true, updatedAt: new Date().toISOString() },
  { id: 'p_005', tenantId: 't_default', type: 'exclusion', name: 'False positive CVE-2024-21412 on WKS-012', configJson: { cve: 'CVE-2024-21412', deviceId: 'dev_001', reason: 'compensating control', expiresAt: '2026-09-30' }, enabled: true, updatedAt: new Date().toISOString() },
];

policyRouter.get('/', async (req, res) => {
  const type = req.query.type as string | undefined;
  const data = await withDb(async () => {
    const tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    const where: any = {};
    if (tenant) where.tenantId = tenant.id;
    if (type) where.type = type;
    const dbPols: any[] = await prisma.policy.findMany({ where, orderBy: { updatedAt: 'desc' } });
    const mapped = dbPols.map((p: any) => ({ ...p, configJson: parseJsonField(p.configJson), createdAt: p.createdAt.toISOString(), updatedAt: p.updatedAt.toISOString() }));
    return { policies: mapped, source: 'db' };
  }, async () => {
    const filtered = type ? policies.filter(p => p.type === type) : policies;
    return { policies: filtered, source: 'fallback' };
  });
  res.json(data);
});

const createSchema = z.object({ type: z.string(), name: z.string(), configJson: z.record(z.any()), enabled: z.boolean().optional() });

// PATCH validation: previously body.name/configJson/enabled were read raw —
// enabled:"false" (truthy string) flipped policies ON and a string configJson
// 500'd in the sqlite JSON.stringify path. Strict so unknown keys are rejected.
const patchSchema = z.object({
  name: z.string().min(1).max(200).optional(),
  configJson: z.record(z.any()).optional(),
  enabled: z.boolean().optional(),
}).strict();

policyRouter.post('/', authRequired, requireRole('SuperAdmin', 'TenantAdmin', 'Operator'), async (req, res) => {
  const parsed = createSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: parsed.error.issues.map((i: any) => `${i.path.join('.')}: ${i.message}`).join('; '), code: 'VALIDATION' });
  const data = await withDb(async () => {
    const tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    const tenantId = tenant?.id || 't_default';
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
    const pol = { id: 'p_' + Math.random().toString(36).slice(2,6), tenantId: 't_default', ...parsed.data, enabled: parsed.data.enabled ?? true, updatedAt: new Date().toISOString() };
    policies.push(pol);
    return { policy: pol, source: 'fallback' };
  });
  res.status(201).json(data);
});

policyRouter.patch('/:id', authRequired, requireRole('SuperAdmin', 'TenantAdmin', 'Operator'), async (req, res) => {
  const parsed = patchSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: parsed.error.issues.map((i: any) => `${i.path.join('.')}: ${i.message}`).join('; '), code: 'VALIDATION' });
  // Mass-assignment guard: only whitelisted fields are updatable
  const body: any = parsed.data;
  const patch: any = { updatedAt: new Date() };
  if (body.name !== undefined) patch.name = body.name;
  if (body.configJson !== undefined) patch.configJson = body.configJson;
  if (body.enabled !== undefined) patch.enabled = body.enabled;
  const data = await withDb(async () => {
    const existing: any = await prisma.policy.findUnique({ where: { id: req.params.id } });
    if (!existing) return null;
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
    return { policy: p, source: 'fallback' };
  });
  if (!data) return res.status(404).json({ error: 'Not found', code: 'NOT_FOUND' });
  res.json(data);
});

policyRouter.delete('/:id', authRequired, requireRole('SuperAdmin', 'TenantAdmin', 'Operator'), async (req, res) => {
  const data = await withDb(async () => {
    const existing: any = await prisma.policy.findUnique({ where: { id: req.params.id } });
    if (!existing) return null;
    await prisma.policy.delete({ where: { id: req.params.id } });
    return { ok: true, source: 'db' };
  }, async () => {
    const before = policies.length;
    policies = policies.filter(x => x.id !== req.params.id);
    if (policies.length === before) return null;
    return { ok: true, source: 'fallback' };
  });
  if (!data) return res.status(404).json({ error: 'Not found', code: 'NOT_FOUND' });
  res.json(data);
});

// --- AWX playbookTrigger binding (F06) ---
// Binds policy orchestrator config to AWX bridge so that remediation schedule can switch
// between agent push and AWX dispatch based on policy.configJson.orchestrator==="awx".
// Endpoints:
//   POST /policies/:id/trigger — manually launch a playbook via AWX (or stub) for a limit.
//   GET  /policies/orchestrator/status — report AWX stub vs real (AWX_URL)
policyRouter.get('/orchestrator/status', async (_req, res) => {
  const awxUrl = process.env.AWX_URL || null;
  res.json({
    orchestrator: awxUrl ? 'awx' : 'agent',
    stub: !awxUrl,
    awxUrl,
    awxTemplateId: process.env.AWX_TEMPLATE_ID || process.env.AWX_JOB_TEMPLATE_ID || null,
    message: awxUrl ? 'AWX configured' : 'AWX stub (set AWX_URL/AWX_TOKEN to enable)',
  });
});

policyRouter.post('/:id/trigger', async (req, res) => {
  const found = await withDb(async () => {
    const p: any = await prisma.policy.findUnique({ where: { id: req.params.id } });
    if (!p) return null;
    return { ...p, configJson: parseJsonField(p.configJson) };
  }, async () => {
    const p = policies.find(x => x.id === req.params.id);
    return p ? { ...p } : null;
  });
  if (!found) return res.status(404).json({ error: 'Policy not found', code: 'NOT_FOUND' });

  // Resolve playbook/vars from request or policy configJson
  const playbook = req.body.playbook || (found as any).configJson?.playbook || (found as any).configJson?.playbookFile || 'windows_patch.yml';
  const rawLimit = req.body.limit ?? req.body.vmr_limit ?? req.body.hostname;
  // Never allow a silent all-fleet trigger: the policies UI never calls this endpoint,
  // so no caller relies on the old default-'all'. An explicit limit is required, or an
  // explicit { confirmAll: true } flag when targeting the whole fleet.
  if (rawLimit === undefined || rawLimit === null || String(rawLimit).trim() === '' || String(rawLimit) === 'all') {
    if (req.body.confirmAll !== true) {
      return res.status(400).json({ error: 'Refusing fleet-wide trigger: provide an explicit limit or { confirmAll: true }', code: 'VALIDATION' });
    }
  }
  const limit = rawLimit === undefined || rawLimit === null || String(rawLimit).trim() === '' ? 'all' : String(rawLimit);
  const extraVars = req.body.extraVars || req.body.vars || (found as any).configJson?.extraVars || {};
  const templateId = req.body.templateId || (found as any).configJson?.templateId || process.env.AWX_TEMPLATE_ID || undefined;

  // Dynamic import to avoid cycle; playbookTrigger is the binding point used by remediation schedule
  try {
    const { triggerAwxJob } = await import('../remediation/awx.js');
    const result = await triggerAwxJob({ playbook, limit, extraVars: extraVars as any, templateId });
    // Audit hook
    try {
      const a: any = await import('../audit/routes.js');
      await a.appendAudit({ action: 'policy.playbook_triggered', targetType: 'policy', targetId: found.id, afterJson: { playbook, limit, jobId: result.jobId, stub: result.stub } });
    } catch {}
    res.json({ policyId: found.id, playbook, limit, ...result, triggered: true });
  } catch (e: any) {
    res.status(500).json({ error: 'playbookTrigger failed', detail: String(e).slice(0, 400) });
  }
});

// Export helper for remediation to resolve orchestrator without import cycle
export function getOrchestratorConfig(): { enabled: boolean; orchestrator: string | null; templateId?: string | number } {
  const awx = policies.find(p => (p.configJson as any)?.orchestrator?.toLowerCase?.() === 'awx');
  if (awx) return { enabled: !!awx.enabled, orchestrator: 'awx', templateId: (awx.configJson as any)?.templateId };
  if (process.env.AWX_URL) return { enabled: true, orchestrator: 'awx', templateId: (process.env.AWX_TEMPLATE_ID as any) };
  return { enabled: false, orchestrator: null };
}

// Alias per spec naming
export const playbookTrigger = async (opts: { playbook: string; limit: string; extraVars: Record<string, any>; templateId?: string | number }) => {
  const { triggerAwxJob } = await import('../remediation/awx.js');
  return triggerAwxJob(opts);
};
