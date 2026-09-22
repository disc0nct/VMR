// One-time repair: rehash the entire audit chain in canonical order (createdAt asc, id asc).
// Fixes historical forks from parallel test runs. The startup migration handles this too.
//
// P3 SAFETY GUARD: this REWRITES hashChain/prevHash on live rows, violating
// the append-only rule — legitimate ONLY against the isolated test database.
// Refuses any other DATABASE_URL (prod/dev) fail-closed.
const dbUrl = String(process.env.DATABASE_URL || '');
if (!/(^|[\\/])test\.db(\?.*)?$/.test(dbUrl)) {
  console.error('[chain-repair] REFUSED: DATABASE_URL does not point at test.db — this script rewrites audit hashes and must never run on prod/dev. Got:', dbUrl.slice(0, 80));
  process.exit(2);
}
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
  .then(async (rows: any[]) => {
    let prev = 'genesis';
    let fixed = 0;
    for (const e of rows) {
      const createdAt = e.createdAt.toISOString();
      const hashEvent = {
        id: e.id, tenantId: e.tenantId, actorId: e.actorId, action: e.action,
        targetType: e.targetType, targetId: e.targetId || null,
        beforeJson: parseJsonField(e.beforeJson), afterJson: parseJsonField(e.afterJson),
        createdAt, prevHash: prev,
      };
      const expected = crypto.createHash('sha256').update(chainPayload(hashEvent, prev)).digest('hex');
      if (e.hashChain !== expected) {
        await p.auditEvent.update({ where: { id: e.id }, data: { hashChain: expected, prevHash: prev } });
        fixed++;
      }
      prev = expected;
    }
    console.log('rows:', rows.length, 'repaired:', fixed, 'sqlite:', isSqliteUrl());
    return p.$disconnect();
  });
