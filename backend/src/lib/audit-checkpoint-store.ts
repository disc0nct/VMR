/**
 * F-10 persistence + reader adapter for signed audit checkpoints.
 *
 * The pure verifier intentionally has no database dependency. This module is
 * the one storage port it runs against, so the route and the worker cannot
 * disagree about what a checkpoint row means.
 *
 * `seq` is the 1-based ordinal in the canonical audit-chain order
 * `(createdAt, id)`. There is no seq column on AuditEvent; the reader derives
 * the ordinal from the checkpoint's `afterSeq` and the number of rows in the
 * requested window. The audit chain is append-only with strictly increasing
 * createdAt, so the window boundaries and ordinals cannot interleave.
 */
import { prisma } from './prisma.js';
import type {
  AuditCheckpointSegment,
  CheckpointStatementV1,
} from './audit-checkpoint.js';
import type {
  AuditCheckpointRecord,
  AuditCheckpointTailEvent,
  CheckpointReader,
  CheckpointSegmentQuery,
} from './audit-checkpoint-verify.js';

type Row = {
  id: string;
  version: number;
  seq: number;
  windowStart: string;
  windowEnd: string;
  prevHead: string;
  head: string;
  firstSeq: number | null;
  lastSeq: number | null;
  firstEventId: string | null;
  lastEventId: string | null;
  eventCount: number;
  totalEvents: number;
  chainVersion: string;
  hashAlgorithm: string;
  createdAt: string;
  keyId: string;
  keyFingerprint: string;
  statementJson: string;
  signature: string;
};

function record(row: Row): AuditCheckpointRecord {
  return {
    version: row.version as CheckpointStatementV1['version'],
    seq: row.seq,
    windowStart: row.windowStart,
    windowEnd: row.windowEnd,
    prevHead: row.prevHead,
    head: row.head,
    firstSeq: row.firstSeq,
    lastSeq: row.lastSeq,
    firstEventId: row.firstEventId,
    lastEventId: row.lastEventId,
    eventCount: row.eventCount,
    totalEvents: row.totalEvents,
    chainVersion: row.chainVersion,
    hashAlgorithm: row.hashAlgorithm as 'sha256',
    createdAt: row.createdAt,
    keyId: row.keyId,
    keyFingerprint: row.keyFingerprint,
    statementJson: row.statementJson,
    signature: row.signature,
  };
}

function parseJson(value: unknown): unknown {
  if (value == null) return null;
  if (typeof value !== 'string') return value;
  try { return JSON.parse(value); } catch { return value; }
}

/** Insert a checkpoint. An identical retry is idempotent; a conflicting seq throws. */
export async function persistAuditCheckpoint(input: AuditCheckpointRecord): Promise<AuditCheckpointRecord> {
  const data = {
    version: input.version,
    seq: input.seq,
    windowStart: input.windowStart,
    windowEnd: input.windowEnd,
    prevHead: input.prevHead,
    head: input.head,
    firstSeq: input.firstSeq,
    lastSeq: input.lastSeq,
    firstEventId: input.firstEventId,
    lastEventId: input.lastEventId,
    eventCount: input.eventCount,
    totalEvents: input.totalEvents,
    chainVersion: input.chainVersion,
    hashAlgorithm: input.hashAlgorithm,
    createdAt: input.createdAt,
    keyId: input.keyId,
    keyFingerprint: input.keyFingerprint,
    statementJson: input.statementJson,
    signature: input.signature,
  };
  try {
    const row = await prisma.auditCheckpoint.create({ data });
    return record(row as Row);
  } catch (error: any) {
    if (String(error?.code || '') !== 'P2002') throw error;
    const existing = await prisma.auditCheckpoint.findUnique({ where: { seq: input.seq } });
    if (!existing) throw error;
    if (existing.statementJson !== input.statementJson || existing.signature !== input.signature) {
      throw new Error(`AUDIT_CHECKPOINT_SEQ_CONFLICT: seq ${input.seq} already holds a different statement`);
    }
    return record(existing as Row);
  }
}

export async function listAuditCheckpoints(): Promise<AuditCheckpointRecord[]> {
  const rows = await prisma.auditCheckpoint.findMany({ orderBy: { seq: 'asc' } });
  return rows.map((row: any) => record(row as Row));
}

export async function latestAuditCheckpoint(): Promise<AuditCheckpointRecord | null> {
  const row = await prisma.auditCheckpoint.findFirst({ orderBy: { seq: 'desc' } });
  return row ? record(row as Row) : null;
}

/**
 * The CheckpointReader the verifier runs against.
 *
 * `checkpoints()` records each checkpoint's windowEnd by its lastSeq so
 * `countSealedEvents(seq)` can use an indexed `createdAt < windowEnd` count
 * instead of re-walking every growing prefix. The verifier always calls
 * `checkpoints()` first.
 */
export function auditCheckpointReader(): CheckpointReader {
  let sealedBoundaries = new Map<number, string>();
  return {
    async checkpoints() {
      const rows = await prisma.auditCheckpoint.findMany({ orderBy: { seq: 'asc' } });
      // FIRST checkpoint that attains a lastSeq owns the boundary. Later EMPTY
      // checkpoints carry the same lastSeq but a later windowEnd; using their
      // end would count events after the sealed prefix and fail a healthy chain.
      const boundaries = new Map<number, string>();
      for (const row of rows as any[]) {
        if (row.lastSeq != null && !boundaries.has(Number(row.lastSeq))) {
          boundaries.set(Number(row.lastSeq), String(row.windowEnd));
        }
      }
      sealedBoundaries = boundaries;
      return rows.map((row: any) => record(row as Row));
    },
    async readSegment(query: CheckpointSegmentQuery): Promise<AuditCheckpointSegment> {
      const rows = await prisma.auditEvent.findMany({
        where: {
          createdAt: { gte: new Date(query.windowStart), lt: new Date(query.windowEnd) },
        },
        orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
        select: { id: true, hashChain: true },
      });
      const count = rows.length;
      const base = query.afterSeq ?? 0;
      return {
        firstSeq: count ? base + 1 : null,
        lastSeq: count ? base + count : null,
        firstEventId: count ? String(rows[0].id) : null,
        lastEventId: count ? String(rows[count - 1].id) : null,
        eventCount: count,
        head: count ? String(rows[count - 1].hashChain) : null,
      };
    },
    async countSealedEvents(throughSeq: number | null): Promise<number> {
      if (throughSeq == null) return 0;
      const end = sealedBoundaries.get(throughSeq);
      if (!end) throw new Error(`no checkpoint boundary for seq ${throughSeq}`);
      return prisma.auditEvent.count({ where: { createdAt: { lt: new Date(end) } } });
    },
    async readTailEvents(afterSeq: number | null): Promise<AuditCheckpointTailEvent[]> {
      const skip = afterSeq ?? 0;
      const rows = await prisma.auditEvent.findMany({
        orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
        skip,
      });
      return rows.map((row: any, index: number) => ({
        seq: skip + index + 1,
        id: String(row.id),
        tenantId: String(row.tenantId),
        actorId: row.actorId == null ? null : String(row.actorId),
        action: String(row.action),
        targetType: String(row.targetType),
        targetId: row.targetId == null ? null : String(row.targetId),
        beforeJson: parseJson(row.beforeJson),
        afterJson: parseJson(row.afterJson),
        createdAt: new Date(row.createdAt).toISOString(),
        prevHash: row.prevHash == null ? null : String(row.prevHash),
        hashChain: String(row.hashChain),
      }));
    },
    async countEvents(): Promise<number> {
      return prisma.auditEvent.count();
    },
  };
}
