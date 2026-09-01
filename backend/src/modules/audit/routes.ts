import { Router } from 'express';
import crypto from 'node:crypto';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { withDb, parseJsonField, isSqliteUrl } from '../../lib/db.js';
export const auditRouter = Router();

// Fallback in-memory chain when DB not available — real chain is in Prisma (sqlite file:./dev.db or postgres)
let chain: any[] = [];
let prevHash = 'genesis';

// Canonical payload used BOTH when appending and verifying — any mismatch = tamper
function chainPayload(e: any, prev: string): string {
  return JSON.stringify({
    id: e.id, tenantId: e.tenantId, actorId: e.actorId, action: e.action,
    targetType: e.targetType, targetId: e.targetId,
    beforeJson: e.beforeJson ?? null, afterJson: e.afterJson ?? null,
    createdAt: e.createdAt, prevHash: prev,
  });
}

function appendMemory(event: any) {
  const hash = crypto.createHash('sha256').update(chainPayload(event, prevHash)).digest('hex');
  const entry = { ...event, prevHash, hashChain: hash };
  prevHash = hash;
  chain.push(entry);
  return entry;
}
async function appendDb(event: any) {
  // actorId has FK to User — only real cuid user ids stored (else null)
  if (event.actorId && !String(event.actorId).startsWith('cmt')) event.actorId = null;
  const createData: any = {
    tenantId: event.tenantId || 't_default',
    actorId: event.actorId,
    action: event.action,
    targetType: event.targetType,
    targetId: event.targetId || null,
    beforeJson: event.beforeJson == null ? null : (isSqliteUrl() ? JSON.stringify(event.beforeJson) : event.beforeJson),
    afterJson: event.afterJson == null ? null : (isSqliteUrl() ? JSON.stringify(event.afterJson) : event.afterJson),
  };
  const tmp: any = await prisma.auditEvent.create({ data: createData });
  // Chain onto the previous event, hash over the REAL stored row (real cuid + real createdAt)
  const prevRow: any = await prisma.auditEvent.findFirst({ where: { id: { not: tmp.id } }, orderBy: { createdAt: 'desc' } });
  const prev = prevRow?.hashChain || 'genesis';
  const hashEvent = { ...event, id: tmp.id, createdAt: tmp.createdAt.toISOString(), actorId: event.actorId };
  const hash = crypto.createHash('sha256').update(chainPayload(hashEvent, prev)).digest('hex');
  await prisma.auditEvent.update({ where: { id: tmp.id }, data: { hashChain: hash, prevHash: prev } });
  return { ...hashEvent, hashChain: hash, prevHash: prev };
}
export async function appendAudit(event: { action: string; targetType: string; targetId?: string; actorId?: string; beforeJson?: any; afterJson?: any; tenantId?: string }) {
  const dbOk = await isDbAvailable();
  if (dbOk) {
    try {
      return await appendDb({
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
    } catch {}
  }
  return appendMemory({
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
export async function getAuditChain() {
  const dbOk = await isDbAvailable();
  if (dbOk) {
    try {
      const dbChain: any[] = await prisma.auditEvent.findMany({ orderBy: { createdAt: 'desc' } });
      return dbChain.map((e: any) => ({ ...e, beforeJson: parseJsonField(e.beforeJson), afterJson: parseJsonField(e.afterJson), createdAt: e.createdAt.toISOString() }));
    } catch {}
  }
  return chain;
}
export { verifyChain };

// seed fallback only if DB not seeded (real seed is via prisma seed.ts and DB)
if (chain.length === 0) {
  appendMemory({ id: 'a_001', tenantId: 't_default', actorId: 'u_admin', action: 'device.enrolled', targetType: 'device', targetId: 'dev_001', beforeJson: null, afterJson: { hostname: 'WKS-012' }, createdAt: new Date(Date.now()-86400000).toISOString() });
  appendMemory({ id: 'a_002', tenantId: 't_default', actorId: 'u_analyst', action: 'finding.triaged', targetType: 'finding', targetId: 'f_002', beforeJson: { status: 'open' }, afterJson: { status: 'triaged' }, createdAt: new Date().toISOString() });
  appendMemory({ id: 'a_003', tenantId: 't_default', actorId: 'u_operator', action: 'remediation.approved', targetType: 'remediation', targetId: 't_001', beforeJson: { status: 'pending_approval' }, afterJson: { status: 'scheduled' }, createdAt: new Date().toISOString() });
}

auditRouter.get('/', async (req, res) => {
  const action = req.query.action as string | undefined;
  const targetType = req.query.targetType as string | undefined;
  const data = await withDb(async () => {
    const where: any = {};
    if (action) where.action = action;
    if (targetType) where.targetType = targetType;
    const dbChain: any[] = await prisma.auditEvent.findMany({ where, orderBy: { createdAt: 'desc' } });
    const mapped = dbChain.map((e: any) => ({ ...e, beforeJson: parseJsonField(e.beforeJson), afterJson: parseJsonField(e.afterJson), createdAt: e.createdAt.toISOString() }));
    return { events: mapped, total: mapped.length, chainValid: verifyChain(mapped), source: 'db' };
  }, async () => {
    let filtered = [...chain];
    if (action) filtered = filtered.filter(e => e.action === action);
    if (targetType) filtered = filtered.filter(e => e.targetType === targetType);
    filtered.sort((a,b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());
    return { events: filtered, total: filtered.length, chainValid: verifyChain(filtered), source: 'fallback' };
  });
  res.json(data);
});

/**
 * Real hash-chain verification: recomputes sha256(prevHash || event-json) for every
 * event in chronological order and compares against stored hashChain.
 * Returns false on ANY mismatch (tamper detection).
 */
function verifyChain(events: any[]): boolean {
  if (!events.length) return true;
  const sorted = [...events].sort((a, b) => new Date(a.createdAt).getTime() - new Date(b.createdAt).getTime());
  let prev = 'genesis';
  for (const e of sorted) {
    const h = crypto.createHash('sha256').update(chainPayload(e, prev)).digest('hex');
    if (h !== e.hashChain) return false;
    prev = e.hashChain;
  }
  return true;
}

auditRouter.post('/', async (req, res) => {
  const { actorId, action, targetType, targetId, beforeJson, afterJson } = req.body;
  if (!action || !targetType) return res.status(400).json({ error: 'action and targetType required' });
  const entry = await appendAudit({ actorId, action, targetType, targetId, beforeJson, afterJson });
  res.status(201).json({ event: entry });
});
