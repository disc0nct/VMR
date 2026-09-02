import { PrismaClient } from '@prisma/client';
import crypto from 'node:crypto';
import { parseJsonField } from '../src/lib/db.js';
const p = new PrismaClient();
function chainPayload(e: any, prev: string): string {
  return JSON.stringify({
    id: e.id, tenantId: e.tenantId, actorId: e.actorId, action: e.action,
    targetType: e.targetType, targetId: e.targetId,
    beforeJson: e.beforeJson ?? null, afterJson: e.afterJson ?? null,
    createdAt: e.createdAt, prevHash: prev,
  });
}
p.auditEvent.findMany({ orderBy: [{ createdAt: 'desc' }, { id: 'desc' }] })
  .then((rows: any[]) => {
    // EXACTLY like the API: map first, then verifyChain sorts ascending
    const mapped = rows.map((e: any) => ({ ...e, beforeJson: parseJsonField(e.beforeJson), afterJson: parseJsonField(e.afterJson), createdAt: e.createdAt.toISOString() }));
    const sorted = [...mapped].sort((a: any, b: any) => new Date(a.createdAt).getTime() - new Date(b.createdAt).getTime());
    let prev = 'genesis';
    let bad = 0;
    for (const e of sorted) {
      const h = crypto.createHash('sha256').update(chainPayload(e, prev)).digest('hex');
      if (h !== e.hashChain) {
        bad++;
        if (bad <= 3) {
          console.log('MISMATCH', e.id, e.action);
          console.log(' stored  :', e.hashChain?.slice(0, 12));
          console.log(' expected:', h.slice(0, 12));
          console.log(' prev used:', prev.slice(0, 12), ' row.prev:', e.prevHash?.slice(0, 12));
          console.log(' createdAt:', e.createdAt);
        }
      }
      prev = e.hashChain;
    }
    console.log('rows:', mapped.length, 'mismatches:', bad);
    return p.$disconnect();
  });
