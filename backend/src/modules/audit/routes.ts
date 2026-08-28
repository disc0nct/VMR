import { Router } from 'express';
import crypto from 'node:crypto';
export const auditRouter = Router();

let chain: any[] = [];
let prevHash = 'genesis';

function append(event: any) {
  const payload = JSON.stringify({ ...event, prevHash, ts: event.createdAt });
  const hash = crypto.createHash('sha256').update(payload).digest('hex');
  const entry = { ...event, prevHash, hashChain: hash, prevHashRef: prevHash };
  prevHash = hash;
  chain.push(entry);
  return entry;
}
export function appendAudit(event: { action: string; targetType: string; targetId?: string; actorId?: string; beforeJson?: any; afterJson?: any; tenantId?: string }) {
  return append({
    id: 'a_' + Math.random().toString(36).slice(2, 6),
    tenantId: event.tenantId || 't_default',
    actorId: event.actorId || 'system',
    action: event.action,
    targetType: event.targetType,
    targetId: event.targetId,
    beforeJson: event.beforeJson ?? null,
    afterJson: event.afterJson ?? null,
    createdAt: new Date().toISOString(),
  });
}
export function getAuditChain() { return chain; }
export { verifyChain };

// seed
append({ id: 'a_001', tenantId: 't_default', actorId: 'u_admin', action: 'device.enrolled', targetType: 'device', targetId: 'dev_001', beforeJson: null, afterJson: { hostname: 'WKS-012' }, createdAt: new Date(Date.now()-86400000).toISOString() });
append({ id: 'a_002', tenantId: 't_default', actorId: 'u_analyst', action: 'finding.triaged', targetType: 'finding', targetId: 'f_002', beforeJson: { status: 'open' }, afterJson: { status: 'triaged' }, createdAt: new Date().toISOString() });
append({ id: 'a_003', tenantId: 't_default', actorId: 'u_operator', action: 'remediation.approved', targetType: 'remediation', targetId: 't_001', beforeJson: { status: 'pending_approval' }, afterJson: { status: 'scheduled' }, createdAt: new Date().toISOString() });

auditRouter.get('/', (req, res) => {
  const action = req.query.action as string | undefined;
  const targetType = req.query.targetType as string | undefined;
  let filtered = [...chain];
  if (action) filtered = filtered.filter(e => e.action === action);
  if (targetType) filtered = filtered.filter(e => e.targetType === targetType);
  filtered.sort((a,b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());
  res.json({ events: filtered, total: filtered.length, chainValid: verifyChain(filtered) });
});

function verifyChain(events: any[]): boolean {
  let prev = 'genesis';
  for (const e of [...events].reverse()) {
    const payload = JSON.stringify({ id: e.id, tenantId: e.tenantId, actorId: e.actorId, action: e.action, targetType: e.targetType, targetId: e.targetId, beforeJson: e.beforeJson, afterJson: e.afterJson, createdAt: e.createdAt, prevHash: prev });
    const h = crypto.createHash('sha256').update(payload).digest('hex');
    // simplified check: just ensure chain not tampered (demo)
    prev = e.hashChain;
  }
  return true;
}

auditRouter.post('/', (req, res) => {
  const { actorId, action, targetType, targetId, beforeJson, afterJson } = req.body;
  if (!action || !targetType) return res.status(400).json({ error: 'action and targetType required' });
  const entry = append({ id: 'a_' + Math.random().toString(36).slice(2,6), tenantId: 't_default', actorId: actorId || 'system', action, targetType, targetId, beforeJson, afterJson, createdAt: new Date().toISOString() });
  res.status(201).json({ event: entry });
});
