import { Router } from 'express';
import { z } from 'zod';
export const policyRouter = Router();

export let policies: any[] = [
  { id: 'p_001', tenantId: 't_default', type: 'scan_freq', name: 'Critical daily', configJson: { group: 'servers', cron: '0 2 * * *', criticality: 4 }, enabled: true, updatedAt: new Date().toISOString() },
  { id: 'p_002', tenantId: 't_default', type: 'sla', name: 'Default SLA', configJson: { kev: '24h', critical: '7d', high: '14d', medium: '30d' }, enabled: true, updatedAt: new Date().toISOString() },
  { id: 'p_003', tenantId: 't_default', type: 'auto_remediate', name: 'Auto patch low-risk', configJson: { riskThreshold: 60, allowActions: ['pkg_update'], requireApproval: true }, enabled: false, updatedAt: new Date().toISOString() },
  { id: 'p_004', tenantId: 't_default', type: 'maintenance_window', name: 'Prod Sat 02:00', configJson: { group: 'servers', cron: '0 2 * * 6', timezone: 'UTC', durationHours: 4 }, enabled: true, updatedAt: new Date().toISOString() },
  { id: 'p_005', tenantId: 't_default', type: 'exclusion', name: 'False positive CVE-2024-21412 on WKS-012', configJson: { cve: 'CVE-2024-21412', deviceId: 'dev_001', reason: 'compensating control', expiresAt: '2026-09-30' }, enabled: true, updatedAt: new Date().toISOString() },
];

policyRouter.get('/', (req, res) => {
  const type = req.query.type as string | undefined;
  const filtered = type ? policies.filter(p => p.type === type) : policies;
  res.json({ policies: filtered });
});

const createSchema = z.object({ type: z.string(), name: z.string(), configJson: z.record(z.any()), enabled: z.boolean().optional() });

policyRouter.post('/', (req, res) => {
  const parsed = createSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: parsed.error.issues });
  const pol = { id: 'p_' + Math.random().toString(36).slice(2,6), tenantId: 't_default', ...parsed.data, enabled: parsed.data.enabled ?? true, updatedAt: new Date().toISOString() };
  policies.push(pol);
  res.status(201).json({ policy: pol });
});

policyRouter.patch('/:id', (req, res) => {
  const p = policies.find(x => x.id === req.params.id);
  if (!p) return res.status(404).json({ error: 'Not found' });
  Object.assign(p, req.body, { updatedAt: new Date().toISOString() });
  res.json({ policy: p });
});

policyRouter.delete('/:id', (req, res) => {
  policies = policies.filter(x => x.id !== req.params.id);
  res.json({ ok: true });
});
