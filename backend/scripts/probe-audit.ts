import { prisma, isDbAvailable } from '../src/lib/prisma.js';
import crypto from 'node:crypto';
async function main() {
  const event: any = { id: 'a_z9', tenantId: 't_default', actorId: 'system', action: 't', targetType: 't', targetId: 'x', beforeJson: null, afterJson: { n: 1 }, createdAt: new Date().toISOString() };
  if (event.actorId && !String(event.actorId).startsWith('cmt')) event.actorId = null;
  try {
    const createData: any = { tenantId: event.tenantId || 't_default', actorId: event.actorId, action: event.action, targetType: event.targetType, targetId: event.targetId || null, beforeJson: null, afterJson: (process.env.DATABASE_URL || '').startsWith('file:') ? JSON.stringify(event.afterJson) : event.afterJson };
    const tmp: any = await prisma.auditEvent.create({ data: createData });
    console.log('STEP1 create ok', tmp.id);
    const prevRow: any = await prisma.auditEvent.findFirst({ where: { id: { not: tmp.id } }, orderBy: { createdAt: 'desc' } });
    const prev = prevRow?.hashChain || 'genesis';
    const payload = JSON.stringify({ id: tmp.id, tenantId: event.tenantId, actorId: event.actorId, action: event.action, targetType: event.targetType, targetId: event.targetId, beforeJson: null, afterJson: event.afterJson ?? null, createdAt: tmp.createdAt.toISOString(), prevHash: prev });
    const hash = crypto.createHash('sha256').update(payload).digest('hex');
    await prisma.auditEvent.update({ where: { id: tmp.id }, data: { hashChain: hash, prevHash: prev } });
    console.log('STEP2 hash ok', hash.slice(0, 10));
  } catch (e: any) { console.log('FAILED AT:', String(e.message || e).slice(0, 300)); }
  await prisma.$disconnect();
}
main();
