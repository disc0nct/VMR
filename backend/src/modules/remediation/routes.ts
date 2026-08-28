import { Router } from 'express';
import { z } from 'zod';
import crypto from 'node:crypto';

export const remediationRouter = Router();

export type TaskStatus = 'pending_approval'|'scheduled'|'dispatched'|'executing'|'success'|'failed'|'rolled_back'|'verified';
let tasks: any[] = [
  { id: 't_001', tenantId: 't_default', deviceId: 'dev_003', findingId: 'f_003', action: 'pkg_update', paramsJson: { pkg: 'xz-utils', targetVersion: '5.4.5' }, payloadHash: 'sha256:abc', status: 'pending_approval', dryRun: true, createdAt: new Date(Date.now()-3600000).toISOString() },
  { id: 't_002', tenantId: 't_default', deviceId: 'dev_001', findingId: 'f_001', action: 'patch_install', paramsJson: { kb: 'KB5040442' }, payloadHash: 'sha256:def', status: 'scheduled', dryRun: false, createdAt: new Date().toISOString() },
];

const createSchema = z.object({
  deviceId: z.string(),
  findingId: z.string().optional(),
  action: z.enum(['patch_install','pkg_update','software_remove','service_disable','registry_set','firewall_rule','config_hardening','script_run_sandboxed']),
  params: z.record(z.any()),
  dryRun: z.boolean().optional(),
});

function hashPayload(params: any): string {
  return 'sha256:' + crypto.createHash('sha256').update(JSON.stringify(params)).digest('hex').slice(0,16);
}

remediationRouter.get('/', (req, res) => {
  const status = req.query.status as string | undefined;
  const deviceId = req.query.deviceId as string | undefined;
  let filtered = [...tasks];
  if (status) filtered = filtered.filter(t => t.status === status);
  if (deviceId) filtered = filtered.filter(t => t.deviceId === deviceId);
  filtered.sort((a,b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());
  res.json({ tasks: filtered, total: filtered.length });
});

remediationRouter.get('/:id', (req, res) => {
  const t = tasks.find(x => x.id === req.params.id);
  if (!t) return res.status(404).json({ error: 'Not found' });
  res.json({ task: t });
});

remediationRouter.post('/', (req, res) => {
  const parsed = createSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: parsed.error.issues });
  const { deviceId, findingId, action, params, dryRun } = parsed.data;
  const payloadHash = hashPayload(params);
  const task = {
    id: 't_' + Math.random().toString(36).slice(2,8),
    tenantId: 't_default',
    deviceId, findingId, action,
    paramsJson: params,
    payloadHash,
    signature: 'stub_sig_' + payloadHash.slice(7,11),
    status: 'pending_approval' as TaskStatus,
    dryRun: !!dryRun,
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  };
  tasks.push(task);
  res.status(201).json({ task });
});

remediationRouter.post('/:id/approve', (req, res) => {
  const t = tasks.find(x => x.id === req.params.id);
  if (!t) return res.status(404).json({ error: 'Not found' });
  if (t.status !== 'pending_approval') return res.status(409).json({ error: `Cannot approve from ${t.status}` });
  t.status = 'scheduled';
  t.approvalId = 'apr_' + Math.random().toString(36).slice(2,6);
  t.updatedAt = new Date().toISOString();
  res.json({ task: t, message: 'Approved, waiting for maintenance window dispatch' });
});

remediationRouter.post('/:id/schedule', (req, res) => {
  const t = tasks.find(x => x.id === req.params.id);
  if (!t) return res.status(404).json({ error: 'Not found' });
  const { windowId } = req.body;
  t.windowId = windowId || 'immediate';
  if (t.status === 'scheduled') t.status = 'dispatched';
  t.updatedAt = new Date().toISOString();
  res.json({ task: t, dispatched: t.status === 'dispatched' });
});

remediationRouter.post('/:id/result', (req, res) => {
  const t = tasks.find(x => x.id === req.params.id);
  if (!t) return res.status(404).json({ error: 'Not found' });
  const { exitCode, stdout, preHash, postHash, attestationSig } = req.body;
  t.resultJson = { exitCode, stdout, preHash, postHash, attestationSig, receivedAt: new Date().toISOString() };
  t.status = exitCode === 0 ? 'success' : 'failed';
  t.updatedAt = new Date().toISOString();
  res.json({ task: t });
});

remediationRouter.post('/:id/rollback', (req, res) => {
  const t = tasks.find(x => x.id === req.params.id);
  if (!t) return res.status(404).json({ error: 'Not found' });
  t.status = 'rolled_back';
  t.rollbackJson = { reason: req.body.reason || 'operator rollback', at: new Date().toISOString() };
  res.json({ task: t });
});

remediationRouter.post('/:id/verify', (req, res) => {
  const t = tasks.find(x => x.id === req.params.id);
  if (!t) return res.status(404).json({ error: 'Not found' });
  // Stub verification: success becomes verified
  if (t.status === 'success') t.status = 'verified';
  res.json({ task: t, verified: t.status === 'verified' });
});
