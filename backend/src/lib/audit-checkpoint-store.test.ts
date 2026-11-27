import { afterEach, describe, expect, it } from 'vitest';
import { prisma } from './prisma.js';
import { requireDb } from '../../tests/require-db.js';
import {
  latestAuditCheckpoint,
  listAuditCheckpoints,
  persistAuditCheckpoint,
} from './audit-checkpoint-store.js';
import type { AuditCheckpointRecord } from './audit-checkpoint-verify.js';

const seqBase = 900000 + (Date.now() % 10000);

function fakeRecord(seq: number, overrides: Partial<AuditCheckpointRecord> = {}): AuditCheckpointRecord {
  return {
    version: 1,
    seq,
    windowStart: '2020-01-01T00:00:00.000Z',
    windowEnd: '2020-01-02T00:00:00.000Z',
    prevHead: 'genesis',
    head: `head-${seq}`,
    firstSeq: null,
    lastSeq: null,
    firstEventId: null,
    lastEventId: null,
    eventCount: 0,
    totalEvents: 0,
    chainVersion: '2',
    hashAlgorithm: 'sha256',
    createdAt: '2020-01-02T00:00:00.000Z',
    keyId: 'acp-test',
    keyFingerprint: 'fingerprint',
    statementJson: JSON.stringify({ seq }),
    signature: `ed25519:${'A'.repeat(86)}`,
    ...overrides,
  };
}

afterEach(async () => {
  await prisma.auditCheckpoint.deleteMany({ where: { seq: { in: [seqBase, seqBase + 1] } } }).catch(() => {});
});

describe('audit checkpoint storage', () => {
  it('persists, lists in sequence order, and returns the newest checkpoint', async () => {
    await requireDb('lib/audit-checkpoint-store.test.ts');
    await persistAuditCheckpoint(fakeRecord(seqBase));
    await persistAuditCheckpoint(fakeRecord(seqBase + 1));

    const all = await listAuditCheckpoints();
    const mine = all.filter((row) => row.seq === seqBase || row.seq === seqBase + 1);
    expect(mine.map((row) => row.seq)).toEqual([seqBase, seqBase + 1]);
    expect((await latestAuditCheckpoint())?.seq).toBe(seqBase + 1);
  });

  it('is idempotent for an identical retry and refuses a conflicting seq', async () => {
    await requireDb('lib/audit-checkpoint-store.test.ts');
    const first = fakeRecord(seqBase);
    await persistAuditCheckpoint(first);
    await expect(persistAuditCheckpoint(first)).resolves.toMatchObject({ seq: seqBase });

    await expect(persistAuditCheckpoint(fakeRecord(seqBase, { statementJson: JSON.stringify({ different: true }) })))
      .rejects.toThrow(/AUDIT_CHECKPOINT_SEQ_CONFLICT/);
  });
});
