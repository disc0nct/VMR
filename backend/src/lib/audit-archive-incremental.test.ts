import { describe, expect, it } from 'vitest';
import crypto from 'node:crypto';
import { chainPayload } from './audit-chain.js';
import {
  buildAuditArchiveArtifacts,
  serializeAuditArchiveEvents,
} from './audit-archive.js';
import type {
  AuditArchiveSegmentRecord,
  AuditArchiveStore,
  AuditArchiveSigningKey,
} from './audit-archive.js';
import { verifyIncrementalAuditArchives } from './audit-archive-verify.js';
import type {
  AuditCheckpointRecord,
  AuditCheckpointTailEvent,
  CheckpointReader,
  CheckpointSegmentQuery,
  CheckpointSignatureInput,
} from './audit-checkpoint-verify.js';
import {
  auditCheckpointCanonicalBytes,
  canonicalCheckpointStatement,
  composeCheckpointStatement,
} from './audit-checkpoint.js';
import type { AuditCheckpointSegment } from './audit-checkpoint.js';

const D0 = '2026-11-22T00:00:00.000Z';
const D1 = '2026-11-23T00:00:00.000Z';
const D2 = '2026-11-24T00:00:00.000Z';
const D3 = '2026-11-25T00:00:00.000Z';

interface MemorySigner extends AuditArchiveSigningKey {
  sign(bytes: Uint8Array): string;
  verify(input: CheckpointSignatureInput): boolean;
}

function signer(): MemorySigner {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const pub = publicKey.export({ format: 'jwk' }) as crypto.JsonWebKey;
  const priv = privateKey.export({ format: 'jwk' }) as crypto.JsonWebKey;
  const publicKeyB64 = String(pub.x);
  const privateKeyB64 = String(priv.d);
  const keyId = 'acp-incremental-test';
  const keyFingerprint = crypto.createHash('sha256').update(Buffer.from(publicKeyB64, 'base64url')).digest('hex');
  return {
    keyId,
    keyFingerprint,
    sign(bytes) {
      const key = crypto.createPrivateKey({
        key: { kty: 'OKP', crv: 'Ed25519', x: publicKeyB64, d: privateKeyB64 } as crypto.JsonWebKey,
        format: 'jwk',
      });
      return `ed25519:${crypto.sign(null, Buffer.from(bytes), key).toString('base64url')}`;
    },
    verify(input) {
      if (input.keyId !== keyId || input.keyFingerprint !== keyFingerprint) return false;
      try {
        const key = crypto.createPublicKey({
          key: { kty: 'OKP', crv: 'Ed25519', x: publicKeyB64 } as crypto.JsonWebKey,
          format: 'jwk',
        });
        return crypto.verify(null, input.bytes, key, Buffer.from(input.signature.slice(8), 'base64url'));
      } catch {
        return false;
      }
    },
  };
}

function event(seq: number, createdAt: string, prevHash: string): AuditCheckpointTailEvent {
  const value: AuditCheckpointTailEvent = {
    seq,
    id: `evt-${seq}`,
    tenantId: seq === 3 ? 't_foreign' : 't_default',
    actorId: null,
    action: 'incremental.test',
    targetType: 'system',
    targetId: `target-${seq}`,
    beforeJson: null,
    afterJson: { seq },
    createdAt,
    prevHash,
    hashChain: '',
  };
  value.hashChain = crypto.createHash('sha256').update(chainPayload(value, prevHash)).digest('hex');
  return value;
}

class MemoryReader implements CheckpointReader {
  tailReadCalls = 0;
  constructor(public records: AuditCheckpointRecord[], public events: AuditCheckpointTailEvent[]) {}
  checkpoints(): AuditCheckpointRecord[] { return this.records; }
  readSegment(query: CheckpointSegmentQuery): AuditCheckpointSegment {
    const rows = this.events.filter((row) =>
      (query.afterSeq === null || row.seq > query.afterSeq)
      && Date.parse(row.createdAt) >= Date.parse(query.windowStart)
      && Date.parse(row.createdAt) < Date.parse(query.windowEnd),
    );
    return {
      firstSeq: rows[0]?.seq ?? null,
      lastSeq: rows[rows.length - 1]?.seq ?? null,
      firstEventId: rows[0]?.id ?? null,
      lastEventId: rows[rows.length - 1]?.id ?? null,
      eventCount: rows.length,
      head: rows[rows.length - 1]?.hashChain ?? null,
    };
  }
  countSealedEvents(throughSeq: number | null): number {
    return throughSeq === null ? 0 : this.events.filter((row) => row.seq <= throughSeq).length;
  }
  readTailEvents(afterSeq: number | null): AuditCheckpointTailEvent[] {
    this.tailReadCalls++;
    return this.events.filter((row) => afterSeq === null || row.seq > afterSeq);
  }
  countEvents(): number { return this.events.length; }
}

class MemoryStore implements AuditArchiveStore {
  constructor(public records: AuditArchiveSegmentRecord[]) {}
  async list(): Promise<AuditArchiveSegmentRecord[]> { return this.records; }
  async find(checkpointSeq: number): Promise<AuditArchiveSegmentRecord | null> {
    return this.records.find((record) => record.checkpointSeq === checkpointSeq) ?? null;
  }
  async insert(): Promise<AuditArchiveSegmentRecord> { throw new Error('not used'); }
}

function fixture() {
  const sign = signer();
  const e1 = event(1, '2026-11-22T01:00:00.000Z', 'genesis');
  const e2 = event(2, '2026-11-22T02:00:00.000Z', e1.hashChain);
  const e3 = event(3, '2026-11-23T01:00:00.000Z', e2.hashChain);
  const e4 = event(4, '2026-11-24T01:00:00.000Z', e3.hashChain);
  const e5 = event(5, '2026-11-24T02:00:00.000Z', e4.hashChain);
  const first = canonicalCheckpointStatement({
    version: 1,
    seq: 1,
    windowStart: D0,
    windowEnd: D1,
    prevHead: 'genesis',
    head: e2.hashChain,
    firstSeq: 1,
    lastSeq: 2,
    firstEventId: e1.id,
    lastEventId: e2.id,
    eventCount: 2,
    totalEvents: 2,
    chainVersion: '2',
    hashAlgorithm: 'sha256',
    createdAt: '2026-11-23T00:00:01.000Z',
    keyId: sign.keyId,
    keyFingerprint: sign.keyFingerprint,
  });
  const second = composeCheckpointStatement({
    seq: 2,
    previous: first,
    windowStart: D1,
    windowEnd: D2,
    segment: { firstSeq: 3, lastSeq: 3, firstEventId: e3.id, lastEventId: e3.id, eventCount: 1, head: e3.hashChain },
    createdAt: '2026-11-24T00:00:01.000Z',
    keyId: sign.keyId,
    keyFingerprint: sign.keyFingerprint,
  });
  const recordFor = (statement: typeof first): AuditCheckpointRecord => {
    const statementJson = auditCheckpointCanonicalBytes(statement).toString('utf8');
    return { ...statement, statementJson, signature: sign.sign(Buffer.from(statementJson, 'utf8')) };
  };
  const checkpoints = [recordFor(first), recordFor(second)];
  const archiveRecords: AuditArchiveSegmentRecord[] = [
    { ...buildAuditArchiveArtifacts(checkpoints[0], [e1, e2], sign), id: 'a1', persistedAt: checkpoints[0].createdAt },
    { ...buildAuditArchiveArtifacts(checkpoints[1], [e3], sign), id: 'a2', persistedAt: checkpoints[1].createdAt },
  ];
  const files = new Map([
    [archiveRecords[0].storageRef, serializeAuditArchiveEvents([e1, e2])],
    [archiveRecords[1].storageRef, serializeAuditArchiveEvents([e3])],
  ]);
  const reader = new MemoryReader(checkpoints, [e1, e2, e3, e4, e5]);
  const store = new MemoryStore(archiveRecords);
  return { sign, checkpoints, archiveRecords, files, reader, store, events: [e1, e2, e3, e4, e5] };
}

describe('incremental audit archive verification', () => {
  it('verifies the complete archived prefix and re-hashes only the database tail', async () => {
    const { sign, reader, store, files, events } = fixture();
    // An in-place edit to a sealed DB body is outside the incremental DB read
    // path: the signed archive remains the content authority for that prefix.
    events[0].afterJson = { seq: 1, editedInDatabase: true };
    const result = await verifyIncrementalAuditArchives({
      reader,
      store,
      readArchive: async (record) => files.get(record.storageRef)!,
      verifySignature: (input) => sign.verify(input),
    });
    expect(result.valid, JSON.stringify(result.failures)).toBe(true);
    expect(result.sealedPrefixContentVerified).toBe(true);
    expect(result.verificationScope).toBe('ARCHIVED_PREFIX_AND_UNSEALED_TAIL_CONTENT');
    expect(result.archiveSegmentsVerified).toBe(2);
    expect(result.attestedEvents).toBe(3);
    expect(result.tailEvents.map((row) => row.seq)).toEqual([4, 5]);
    expect(reader.tailReadCalls).toBe(1);
  });

  it('detects an edit in the unsealed database tail', async () => {
    const { sign, reader, store, files, events } = fixture();
    events[3].afterJson = { seq: 4, edited: true };
    const result = await verifyIncrementalAuditArchives({
      reader,
      store,
      readArchive: async (record) => files.get(record.storageRef)!,
      verifySignature: (input) => sign.verify(input),
    });
    expect(result.valid).toBe(false);
    expect(result.sealedPrefixContentVerified).toBe(false);
    expect(result.failures.map((failure) => failure.code)).toContain('TAIL_HASH_MISMATCH');
  });

  it('does not claim sealed-prefix verification when the newest checkpoint has no archive', async () => {
    const { sign, reader, store, files } = fixture();
    store.records = [store.records[0]];
    const result = await verifyIncrementalAuditArchives({
      reader,
      store,
      readArchive: async (record) => files.get(record.storageRef)!,
      verifySignature: (input) => sign.verify(input),
    });
    expect(result.valid).toBe(false);
    expect(result.sealedPrefixContentVerified).toBe(false);
    expect(result.failures.map((failure) => failure.code)).toContain('ARCHIVE_ANCHOR_UNAVAILABLE');
    expect(result.limitations.map((limitation) => limitation.code)).toContain('SEALED_PREFIX_CONTENT_NOT_VERIFIED');
  });

  it('detects an interior gap even when the newest checkpoint archive exists', async () => {
    const { sign, reader, store, files } = fixture();
    // Only seq 2 remains: previousSeq === anchor.seq, so a guard keyed on that
    // comparison skips the completeness check and the verifier dereferences an
    // absent seq-1 record. This must return a classified failure, not throw.
    store.records = [store.records[1]];
    const result = await verifyIncrementalAuditArchives({
      reader,
      store,
      readArchive: async (record) => files.get(record.storageRef)!,
      verifySignature: (input) => sign.verify(input),
    });
    expect(result.valid).toBe(false);
    expect(result.sealedPrefixContentVerified).toBe(false);
    expect(result.failures.map((failure) => failure.code)).toContain('ARCHIVE_ANCHOR_UNAVAILABLE');
    expect(result.failures.map((failure) => failure.checkpointSeq)).toContain(1);
  });

  it('fails closed on a tampered archive instead of falling back to a false success', async () => {
    const { sign, reader, store, files, archiveRecords } = fixture();
    files.set(archiveRecords[1].storageRef, Buffer.concat([files.get(archiveRecords[1].storageRef)!, Buffer.from('x')]));
    const result = await verifyIncrementalAuditArchives({
      reader,
      store,
      readArchive: async (record) => files.get(record.storageRef)!,
      verifySignature: (input) => sign.verify(input),
    });
    expect(result.valid).toBe(false);
    expect(result.sealedPrefixContentVerified).toBe(false);
    expect(result.failures.map((failure) => failure.code)).toContain('ARCHIVE_HASH_MISMATCH');
  });

  it('refuses a duplicate or conflicting archive sequence', async () => {
    const { sign, reader, store, files } = fixture();
    store.records = [store.records[0], store.records[0], store.records[1]];
    const result = await verifyIncrementalAuditArchives({
      reader,
      store,
      readArchive: async (record) => files.get(record.storageRef)!,
      verifySignature: (input) => sign.verify(input),
    });
    expect(result.valid).toBe(false);
    expect(result.sealedPrefixContentVerified).toBe(false);
    expect(result.failures.map((failure) => failure.code)).toContain('ARCHIVE_ORDER');
  });

  it('returns a non-success result when no checkpoint anchor exists', async () => {
    const { sign } = fixture();
    const reader = new MemoryReader([], []);
    const store = new MemoryStore([]);
    const result = await verifyIncrementalAuditArchives({
      reader,
      store,
      readArchive: async () => Buffer.alloc(0),
      verifySignature: (input) => sign.verify(input),
    });
    expect(result.valid).toBe(false);
    expect(result.sealedPrefixContentVerified).toBe(false);
    expect(result.failures.map((failure) => failure.code)).toContain('ARCHIVE_ANCHOR_UNAVAILABLE');
  });
});
