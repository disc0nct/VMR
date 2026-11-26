import { describe, it, expect } from 'vitest';
import { prisma } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';
import { appendAudit, appendAuditBatch } from './routes.js';

const uid = () => Math.random().toString(36).slice(2, 8);

/**
 * M9: F-03's per-finding closure rows are appended as ONE chained batch, not
 * one transaction per row. The chain semantics must be identical, so this pins
 * the linkage: every row's prevHash is the previous row's hash, and a later
 * single append continues from the batch's tail.
 */
describe('audit: batch append preserves the hash chain', () => {
  it('chains three batched rows and lets a later append continue from the tail', async () => {
    await requireDb('audit/append-batch.test.ts');
    const tenant: any = (await prisma.tenant.findFirst()) || (await prisma.tenant.create({ data: { name: 'audit-batch-' + uid() } as any }));
    const tenantId = String(tenant.id);
    const tag = 'batch_probe_' + uid();
    const headBefore: any = await prisma.auditEvent.findFirst({ orderBy: [{ createdAt: 'desc' }, { id: 'desc' }] });

    const r = await appendAuditBatch([
      { action: 'test.batch', targetType: 'system', targetId: tag, actorId: null, tenantId, afterJson: { n: 1 } },
      { action: 'test.batch', targetType: 'system', targetId: tag, actorId: null, tenantId, afterJson: { n: 2 } },
      { action: 'test.batch', targetType: 'system', targetId: tag, actorId: null, tenantId, afterJson: { n: 3 } },
    ]);
    expect(r.count).toBe(3);
    expect(r.durable).toBe(true);

    const rows: any[] = await prisma.auditEvent.findMany({
      where: { targetId: tag },
      orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
    });
    expect(rows.length, 'the batch did not persist every event').toBe(3);
    if (headBefore) {
      // Positive control that this is a CONTINUATION, not a fresh chain.
      expect(rows[0].prevHash).toBe(headBefore.hashChain);
    }
    expect(rows[1].prevHash).toBe(rows[0].hashChain);
    expect(rows[2].prevHash).toBe(rows[1].hashChain);
    expect(new Set(rows.map((x) => x.hashChain)).size).toBe(3);

    const tail = await appendAudit({ action: 'test.single', targetType: 'system', targetId: tag + '_single', actorId: null, tenantId });
    expect(tail.prevHash, 'the single append bypassed the batch tail').toBe(rows[2].hashChain);

    // The empty batch is a no-op, not a chain write.
    expect(await appendAuditBatch([])).toMatchObject({ count: 0 });
  }, 60000);

  it('preserves a default-generated cuid actor on a single append', async () => {
    await requireDb('audit/append-batch.test.ts');
    const tenant: any = (await prisma.tenant.findFirst()) || (await prisma.tenant.create({ data: { name: 'audit-actor-' + uid() } as any }));
    const user: any = await prisma.user.create({
      data: {
        tenantId: tenant.id,
        email: `audit-actor-${uid()}@test.local`,
        passwordHash: 'test-fixture-not-a-real-hash',
        role: 'Operator',
      },
    });
    expect(user.id.startsWith('cmt'), 'the fixture must exercise the production cuid default').toBe(false);
    const tag = 'single_actor_' + uid();

    const receipt = await appendAudit({ action: 'test.actor', targetType: 'system', targetId: tag, actorId: user.id, tenantId: tenant.id });
    const row: any = await prisma.auditEvent.findFirst({ where: { targetId: tag } });
    expect(row?.actorId, 'a real user id was rewritten instead of persisted').toBe(user.id);
    expect(receipt.actorId).toBe(user.id);
  }, 60000);

  it('preserves cuid actors and normalizes omitted/system actors to null in a batch', async () => {
    await requireDb('audit/append-batch.test.ts');
    const tenant: any = (await prisma.tenant.findFirst()) || (await prisma.tenant.create({ data: { name: 'audit-batch-actor-' + uid() } as any }));
    const user: any = await prisma.user.create({
      data: {
        tenantId: tenant.id,
        email: `audit-batch-actor-${uid()}@test.local`,
        passwordHash: 'test-fixture-not-a-real-hash',
        role: 'Analyst',
      },
    });
    expect(user.id.startsWith('cmt'), 'the fixture must exercise the production cuid default').toBe(false);
    const tag = 'batch_actor_' + uid();

    const result = await appendAuditBatch([
      { action: 'test.actor', targetType: 'system', targetId: tag + '_real', actorId: user.id, tenantId: tenant.id },
      { action: 'test.actor', targetType: 'system', targetId: tag + '_system', actorId: 'system', tenantId: tenant.id },
      { action: 'test.actor', targetType: 'system', targetId: tag + '_omitted', tenantId: tenant.id },
    ]);
    expect(result.count).toBe(3);
    const rows: any[] = await prisma.auditEvent.findMany({
      where: { targetId: { startsWith: tag } },
      orderBy: { createdAt: 'asc' },
    });
    expect(rows.map((row) => row.actorId)).toEqual([user.id, null, null]);
  }, 60000);
});
