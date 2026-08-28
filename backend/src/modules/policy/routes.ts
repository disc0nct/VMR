import { Router } from 'express';
import { z } from 'zod';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { withDb, parseJsonField, isSqliteUrl } from '../../lib/db.js';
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

policyRouter.post('/', async (req, res) => {
  const parsed = createSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: parsed.error.issues });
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

policyRouter.patch('/:id', async (req, res) => {
  const data = await withDb(async () => {
    const existing: any = await prisma.policy.findUnique({ where: { id: req.params.id } });
    if (!existing) return null;
    const isSqlite = isSqliteUrl();
    const updateData: any = { ...req.body, updatedAt: new Date() };
    if (updateData.configJson && typeof updateData.configJson === 'object') {
      updateData.configJson = (isSqlite ? JSON.stringify(updateData.configJson) : updateData.configJson) as any;
    }
    const updated: any = await prisma.policy.update({ where: { id: req.params.id }, data: updateData });
    return { policy: { ...updated, configJson: parseJsonField(updated.configJson), createdAt: updated.createdAt.toISOString(), updatedAt: updated.updatedAt.toISOString() }, source: 'db' };
  }, async () => {
    const p = policies.find(x => x.id === req.params.id);
    if (!p) return null;
    Object.assign(p, req.body, { updatedAt: new Date().toISOString() });
    return { policy: p, source: 'fallback' };
  });
  if (!data) return res.status(404).json({ error: 'Not found' });
  res.json(data);
});

policyRouter.delete('/:id', async (req, res) => {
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
  if (!data) return res.status(404).json({ error: 'Not found' });
  res.json(data);
});
