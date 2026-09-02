import { PrismaClient } from '@prisma/client';
import crypto from 'node:crypto';
import { parseJsonField, isSqliteUrl } from '../src/lib/db.js';

const p = new PrismaClient();

function chainPayload(e: any, prev: string): string {
  return JSON.stringify({
    id: e.id, tenantId: e.tenantId, actorId: e.actorId, action: e.action,
    targetType: e.targetType, targetId: e.targetId,
    beforeJson: e.beforeJson ?? null, afterJson: e.afterJson ?? null,
    createdAt: e.createdAt, prevHash: prev,
  });
}

p.auditEvent.findMany({ orderBy: [{ createdAt: 'asc' }, { id: 'asc' }] })
  .then((rows: any[]) => {
    let prev = 'genesis';
    let bad = 0;
    for (const e of rows) {
      const ev = {
        ...e,
        beforeJson: parseJsonField(e.beforeJson),
        afterJson: parseJsonField(e.afterJson),
        createdAt: e.createdAt.toISOString(),
      };
      const h = crypto.createHash('sha256').update(chainPayload(ev, prev)).digest('hex');
      if (h !== e.hashChain) {
        bad++;
        if (bad <= 3) {
          console.log('MISMATCH at', e.id, e.action);
          console.log('  stored  :', e.hashChain?.slice(0, 12));
          console.log('  expected:', h.slice(0, 12));
          console.log('  targetId:', JSON.stringify(ev.targetId), 'actorId:', JSON.stringify(ev.actorId), 'createdAt:', ev.createdAt);
        }
      }
      prev = e.hashChain;
    }
    console.log('rows:', rows.length, 'mismatches:', bad);
    return p.$disconnect();
  });
