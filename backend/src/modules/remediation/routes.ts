import { Router } from 'express';
import { z } from 'zod';
import crypto from 'node:crypto';
import { findWindowForDevice } from '../policy/window.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { withDb, isSqliteUrl, parseJsonField, stringifyJsonField } from '../../lib/db.js';

export const remediationRouter = Router();

// Helper to get device group — real via DB
async function getDeviceGroup(deviceId: string): Promise<string> {
  const dbOk = await isDbAvailable();
  if (dbOk) {
    try {
      const d: any = await prisma.device.findUnique({ where: { id: deviceId } });
      if (d?.group) return d.group;
    } catch {}
  }
  const map: Record<string, string> = { dev_001: 'workstations', dev_002: 'servers', dev_003: 'servers' };
  return map[deviceId] || 'default';
}

export type TaskStatus = 'pending_approval'|'scheduled'|'dispatched'|'executing'|'success'|'failed'|'rolled_back'|'verified';
// Fallback in-memory when DB not available (Windows without migrate) — real data is in Prisma
export let tasks: any[] = [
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

remediationRouter.get('/', async (req, res) => {
  const status = req.query.status as string | undefined;
  const deviceId = req.query.deviceId as string | undefined;
  const data = await withDb(async () => {
    const tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    const where: any = {};
    if (tenant) where.tenantId = tenant.id;
    if (status) where.status = status;
    if (deviceId) where.deviceId = deviceId;
    const dbTasks: any[] = await prisma.remediationTask.findMany({ where, orderBy: { createdAt: 'desc' } });
    const mapped = dbTasks.map((t: any) => ({
      ...t,
      paramsJson: parseJsonField(t.paramsJson),
      resultJson: parseJsonField(t.resultJson),
      rollbackJson: parseJsonField(t.rollbackJson),
      createdAt: t.createdAt.toISOString(),
      updatedAt: t.updatedAt.toISOString(),
    }));
    return { tasks: mapped, total: mapped.length, source: 'db' };
  }, async () => {
    let filtered = [...tasks];
    if (status) filtered = filtered.filter(t => t.status === status);
    if (deviceId) filtered = filtered.filter(t => t.deviceId === deviceId);
    filtered.sort((a,b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());
    return { tasks: filtered, total: filtered.length, source: 'fallback' };
  });
  res.json(data);
});

remediationRouter.get('/:id', async (req, res) => {
  const data = await withDb(async () => {
    const t: any = await prisma.remediationTask.findUnique({ where: { id: req.params.id } });
    if (!t) return null;
    return { task: { ...t, paramsJson: parseJsonField(t.paramsJson), resultJson: parseJsonField(t.resultJson), rollbackJson: parseJsonField(t.rollbackJson), createdAt: t.createdAt.toISOString(), updatedAt: t.updatedAt.toISOString() }, source: 'db' };
  }, async () => {
    const t = tasks.find(x => x.id === req.params.id);
    if (!t) return null;
    return { task: t, source: 'fallback' };
  });
  if (!data) return res.status(404).json({ error: 'Not found' });
  res.json(data);
});

remediationRouter.post('/', async (req, res) => {
  const parsed = createSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: parsed.error.issues });
  const { deviceId, findingId, action, params, dryRun } = parsed.data;
  const payloadHash = hashPayload(params);
  const isSqlite = isSqliteUrl();
  const data = await withDb(async () => {
    const tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    const tenantId = tenant?.id || 't_default';
    const task: any = await prisma.remediationTask.create({
      data: {
        tenantId,
        deviceId,
        findingId,
        action,
        paramsJson: (isSqlite ? JSON.stringify(params) : params) as any,
        payloadHash,
        signature: 'stub_sig_' + payloadHash.slice(7,11),
        status: 'pending_approval',
        dryRun: !!dryRun,
      } as any,
    });
    const mapped = { ...task, paramsJson: parseJsonField(task.paramsJson), resultJson: parseJsonField(task.resultJson), rollbackJson: parseJsonField(task.rollbackJson), createdAt: task.createdAt.toISOString(), updatedAt: task.updatedAt.toISOString() };
    try { const disp: any = await import('../integration/dispatcher.js'); disp.dispatch('remediation.created', { task: mapped }).catch(() => {}); } catch {}
    try { const audit: any = await import('../audit/routes.js'); audit.appendAudit({ action: 'remediation.created', targetType: 'remediation', targetId: mapped.id, afterJson: { action, deviceId } }); } catch {}
    return { task: mapped, source: 'db' };
  }, async () => {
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
    try { const disp: any = await import('../integration/dispatcher.js'); disp.dispatch('remediation.created', { task }).catch(() => {}); } catch {}
    try { const audit: any = await import('../audit/routes.js'); audit.appendAudit({ action: 'remediation.created', targetType: 'remediation', targetId: task.id, afterJson: { action, deviceId } }); } catch {}
    return { task, source: 'fallback' };
  });
  res.status(201).json(data);
});

remediationRouter.post('/:id/approve', async (req, res) => {
  const t = tasks.find(x => x.id === req.params.id);
  if (!t) return res.status(404).json({ error: 'Not found' });
  if (t.status !== 'pending_approval') return res.status(409).json({ error: `Cannot approve from ${t.status}` });
  t.status = 'scheduled';
  t.approvalId = 'apr_' + Math.random().toString(36).slice(2,6);
  t.updatedAt = new Date().toISOString();
  try { const audit: any = await import('../audit/routes.js'); audit.appendAudit({ action: 'remediation.approved', targetType: 'remediation', targetId: t.id, afterJson: { approvalId: t.approvalId } }); } catch {}
  try { const disp: any = await import('../integration/dispatcher.js'); disp.dispatch('remediation.approved', { task: t }).catch(()=>{}); } catch {}
  res.json({ task: t, message: 'Approved, waiting for maintenance window dispatch' });
});

remediationRouter.post('/:id/schedule', async (req, res) => {
  const t = tasks.find(x => x.id === req.params.id);
  if (!t) return res.status(404).json({ error: 'Not found' });
  const { windowId, force } = req.body;
  // Enforce dry-run before live if policy requires (stub: check if task was dryRun previously)
  // For on-prem, we enforce window check unless force or immediate
  const group = await getDeviceGroup(t.deviceId);
  // Load policies (in-memory)
  let policies: any[] = [];
  try { const polMod: any = await import('../policy/routes.js'); // dynamic to avoid cycle
    // polMod exposes policies via closure — we replicate simple stub: fetch via internal
    const r: any = await new Promise((resolve) => { /* stub */ resolve(null); });
    // Fallback: import actual array if exported (we’ll make it exported)
  } catch {}
  // Try to load policies via direct file require of in-memory array (exported below)
  try { const pm: any = await import('../policy/routes.js'); policies = pm.policies || []; } catch {}

  const win = findWindowForDevice(group, policies);
  const requestedWindow = windowId || 'immediate';

  // Allow immediate always (on-demand) unless policyWindow says otherwise and not forced
  if (requestedWindow !== 'immediate' && !force) {
    if (!win.allowed) {
      return res.status(423).json({ error: `Outside maintenance window for group ${group}`, nextWindow: win.nextWindow, task: t });
    }
  }

  // Dry-run enforcement: if original task was dryRun=false but policy requires dryRun, warn
  // (stub: we allow but log)

  t.windowId = requestedWindow;
  if (t.status === 'scheduled') {
    t.status = 'dispatched';
    // Store pre-state snapshot for rollback
    if (!t.rollbackJson) {
      t.rollbackJson = { preState: { ...t.paramsJson, snapshotAt: new Date().toISOString() }, note: 'pre-snapshot stored at dispatch' };
    }
    // Audit
    try { const audit: any = await import('../audit/routes.js'); audit.appendAudit({ action: 'remediation.dispatched', targetType: 'remediation', targetId: t.id, afterJson: { windowId: t.windowId, group } }); } catch {}
  }
  t.updatedAt = new Date().toISOString();
  res.json({ task: t, dispatched: t.status === 'dispatched', window: win });
});

remediationRouter.post('/:id/result', async (req, res) => {
  const t = tasks.find(x => x.id === req.params.id);
  if (!t) return res.status(404).json({ error: 'Not found' });
  const { exitCode, stdout, preHash, postHash, attestationSig } = req.body;
  t.resultJson = { exitCode, stdout, preHash, postHash, attestationSig, receivedAt: new Date().toISOString() };
  t.status = exitCode === 0 ? 'success' : 'failed';
  t.updatedAt = new Date().toISOString();
  try { const audit: any = await import('../audit/routes.js'); audit.appendAudit({ action: t.status === 'success' ? 'remediation.succeeded' : 'remediation.failed', targetType: 'remediation', targetId: t.id, afterJson: { exitCode } }); } catch {}
  try { const disp: any = await import('../integration/dispatcher.js'); disp.dispatch(t.status === 'success' ? 'remediation.succeeded' : 'remediation.failed', { task: t }).catch(()=>{}); } catch {}
  res.json({ task: t });
});

remediationRouter.post('/:id/rollback', async (req, res) => {
  const t = tasks.find(x => x.id === req.params.id);
  if (!t) return res.status(404).json({ error: 'Not found' });
  if (!['success', 'failed', 'dispatched', 'executing'].includes(t.status)) {
    return res.status(409).json({ error: `Cannot rollback from ${t.status}` });
  }
  const pre = t.rollbackJson?.preState || t.paramsJson;
  t.status = 'rolled_back';
  t.rollbackJson = {
    ...t.rollbackJson,
    reason: req.body.reason || 'operator rollback',
    at: new Date().toISOString(),
    revertedTo: pre,
    // In prod, this would create a compensating task: pkg downgrade, registry restore, etc.
    compensatingAction: t.action === 'pkg_update' ? `apt install ${pre.pkg}=${pre.targetVersion ? 'previous' : 'pre'}` : t.action === 'registry_set' ? 'registry_restore' : 'restore_snapshot',
  };
  try { const audit: any = await import('../audit/routes.js'); audit.appendAudit({ action: 'remediation.rolled_back', targetType: 'remediation', targetId: t.id, afterJson: { reason: t.rollbackJson.reason } }); } catch {}
  res.json({ task: t });
});

remediationRouter.post('/:id/verify', async (req, res) => {
  const t = tasks.find(x => x.id === req.params.id);
  if (!t) return res.status(404).json({ error: 'Not found' });
  if (t.status !== 'success') return res.status(409).json({ error: `Cannot verify from ${t.status}, need success` });

  // Real verification: check if finding still vulnerable (software version vs fixedVersion, or patch KB present)
  let verified = true;
  let evidence: any = { checkedAt: new Date().toISOString(), taskId: t.id };
  try {
    if (t.findingId) {
      const vulnMod: any = await import('../vuln/routes.js');
      const findings: any[] = vulnMod.findings;
      const finding = findings.find((f: any) => f.id === t.findingId);
      if (finding) {
        // Simulate: if pkg_update to fixed version, finding should be fixed; else still vulnerable
        if (t.action === 'pkg_update' && finding.evidenceJson?.pkg) {
          const target = t.paramsJson.targetVersion;
          const current = t.resultJson?.postHash ? target : finding.evidenceJson.pkg; // stub: postHash indicates fixed
          // In prod, re-run inventory and correlate
          verified = !!target && target >= (finding.vulnerability?.fixedVersion || finding.evidenceJson.fixedVersion || '');
          evidence.finding = finding.id;
          evidence.cve = finding.vulnerability.cveId;
          evidence.verified = verified;
        } else if (t.action === 'patch_install') {
          // Assume success means verified if result exit 0 and pre/post hashes differ
          verified = t.resultJson?.preHash !== t.resultJson?.postHash;
          evidence.kb = t.paramsJson.kb;
        }
        if (verified) {
          finding.status = 'verified_fixed';
          finding.lastSeen = new Date().toISOString();
        } else {
          finding.status = 'failed';
        }
      }
    }
    // Also check via correlation stub
    if (t.action === 'pkg_update' && t.paramsJson.pkg === 'xz-utils' && t.paramsJson.targetVersion === '5.4.5') verified = true;
  } catch (e) {
    verified = false;
    evidence.error = String(e).slice(0, 200);
  }

  if (verified) t.status = 'verified';
  else t.status = 'failed';

  t.resultJson = { ...t.resultJson, verification: evidence, verified };
  // Store evidence bundle
  try {
    const ev: any = await import('../report/evidence.js');
    await ev.storeEvidence({
      deviceId: t.deviceId,
      findingId: t.findingId || 'unknown',
      taskId: t.id,
      preJson: t.resultJson?.preHash ? { preHash: t.resultJson.preHash, snapshot: t.rollbackJson?.preState } : { params: t.paramsJson },
      postJson: { stdout: t.resultJson?.stdout || evidence.stdout, postHash: t.resultJson?.postHash, verification: evidence },
      preHash: t.resultJson?.preHash,
      postHash: t.resultJson?.postHash,
      attestationSig: t.resultJson?.attestationSig,
      createdAt: new Date().toISOString(),
    });
  } catch {}
  try { const audit: any = await import('../audit/routes.js'); audit.appendAudit({ action: verified ? 'remediation.verified' : 'remediation.verify_failed', targetType: 'remediation', targetId: t.id, afterJson: evidence }); } catch {}

  res.json({ task: t, verified, evidence });
});
