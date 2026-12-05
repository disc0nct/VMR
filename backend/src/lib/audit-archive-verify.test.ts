import { afterEach, describe, expect, it } from 'vitest';
import crypto from 'node:crypto';
import { chainPayload } from './audit-chain.js';
import {
  AuditArchiveError,
  auditArchiveManifestBytes,
  buildAuditArchiveArtifacts,
  canonicalAuditArchiveEvent,
  canonicalAuditArchiveManifest,
  serializeAuditArchiveEvents,
} from './audit-archive.js';
import type {
  AuditArchiveSegmentMetadata,
  AuditArchiveSegmentRecord,
  AuditArchiveSigningKey,
} from './audit-archive.js';
import { verifyAuditArchiveSegment } from './audit-archive-verify.js';
import type { AuditArchiveFailureCode } from './audit-archive-verify.js';
import type {
  AuditCheckpointRecord,
  AuditCheckpointTailEvent,
  CheckpointSignatureInput,
} from './audit-checkpoint-verify.js';
import {
  auditCheckpointCanonicalBytes,
  canonicalCheckpointStatement,
} from './audit-checkpoint.js';

const D0 = '2026-11-22T00:00:00.000Z';
const D1 = '2026-11-23T00:00:00.000Z';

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
  const keyId = 'acp-archive-verify';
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
    tenantId: 't_default',
    actorId: null,
    action: 'archive.verify',
    targetType: 'system',
    targetId: `target-${seq}`,
    beforeJson: { z: seq, a: true },
    afterJson: { seq },
    createdAt,
    prevHash,
    hashChain: '',
  };
  value.hashChain = crypto.createHash('sha256').update(chainPayload(value, prevHash)).digest('hex');
  return value;
}

function fixture() {
  const sign = signer();
  const e1 = event(1, '2026-11-22T01:00:00.000Z', 'genesis');
  const e2 = event(2, '2026-11-22T02:00:00.000Z', e1.hashChain);
  const statement = canonicalCheckpointStatement({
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
  const statementJson = auditCheckpointCanonicalBytes(statement).toString('utf8');
  const checkpoint: AuditCheckpointRecord = {
    ...statement,
    statementJson,
    signature: sign.sign(Buffer.from(statementJson, 'utf8')),
  };
  const metadata = buildAuditArchiveArtifacts(checkpoint, [e1, e2], sign);
  const record: AuditArchiveSegmentRecord = {
    ...metadata,
    id: 'archive-row-1',
    persistedAt: '2026-11-23T00:00:02.000Z',
  };
  return { sign, e1, e2, checkpoint, metadata, record, bytes: serializeAuditArchiveEvents([e1, e2]) };
}

function codes(result: { failures: Array<{ code: AuditArchiveFailureCode }> }): AuditArchiveFailureCode[] {
  return result.failures.map((failure) => failure.code);
}

/** Re-sign a forged archive so the test reaches content checks instead of stopping at the outer hash. */
function resignArchive(
  original: AuditArchiveSegmentRecord,
  events: AuditCheckpointTailEvent[],
  sign: MemorySigner,
): { record: AuditArchiveSegmentRecord; bytes: Buffer } {
  const bytes = serializeAuditArchiveEvents(events);
  const manifest = canonicalAuditArchiveManifest({
    version: original.version,
    checkpointSeq: original.checkpointSeq,
    windowStart: original.windowStart,
    windowEnd: original.windowEnd,
    prevHead: original.prevHead,
    head: original.head,
    firstSeq: original.firstSeq,
    lastSeq: original.lastSeq,
    firstEventId: original.firstEventId,
    lastEventId: original.lastEventId,
    eventCount: original.eventCount,
    totalEvents: original.totalEvents,
    chainVersion: original.chainVersion,
    hashAlgorithm: original.hashAlgorithm,
    archiveSha256: crypto.createHash('sha256').update(bytes).digest('hex'),
    archiveSizeBytes: bytes.byteLength,
    createdAt: original.createdAt,
    keyId: sign.keyId,
    keyFingerprint: sign.keyFingerprint,
  });
  const manifestBytes = auditArchiveManifestBytes(manifest);
  return {
    bytes,
    record: {
      ...original,
      ...manifest,
      archiveSha256: manifest.archiveSha256,
      archiveSizeBytes: manifest.archiveSizeBytes,
      manifestSha256: crypto.createHash('sha256').update(manifestBytes).digest('hex'),
      manifestJson: manifestBytes.toString('utf8'),
      signature: sign.sign(manifestBytes),
    },
  };
}

afterEach(() => {
  // No global mocks or files are retained by this suite.
});

describe('pure audit archive verifier', () => {
  it('verifies exact bytes, signature, row count, boundaries, hashes, links and checkpoint head', async () => {
    const { sign, record, bytes, checkpoint } = fixture();
    const result = await verifyAuditArchiveSegment(record, checkpoint, {
      readArchive: async () => bytes,
      verifySignature: (input) => sign.verify(input),
    });
    expect(result.valid, JSON.stringify(result.failures)).toBe(true);
    expect(result.failures).toEqual([]);
    expect(result.archiveBytes).toEqual(bytes);
    expect(result.manifestBytes).not.toBeNull();
    expect(result.manifestBytes!.toString('utf8')).toBe(record.manifestJson);
  });

  it('fails closed when the archive bytes are tampered with', async () => {
    const { sign, record, bytes, checkpoint } = fixture();
    const result = await verifyAuditArchiveSegment(record, checkpoint, {
      readArchive: async () => Buffer.concat([bytes, Buffer.from('tamper')]),
      verifySignature: (input) => sign.verify(input),
    });
    expect(result.valid).toBe(false);
    expect(codes(result)).toContain('ARCHIVE_HASH_MISMATCH');
  });

  it('fails closed when the archive is missing', async () => {
    const { sign, record, checkpoint } = fixture();
    const result = await verifyAuditArchiveSegment(record, checkpoint, {
      readArchive: async () => { throw new AuditArchiveError('AUDIT_ARCHIVE_MISSING', 'missing'); },
      verifySignature: (input) => sign.verify(input),
    });
    expect(result.valid).toBe(false);
    expect(codes(result)).toContain('ARCHIVE_MISSING');
  });

  it('refuses a forged manifest signature', async () => {
    const { sign, record, bytes, checkpoint } = fixture();
    const result = await verifyAuditArchiveSegment({ ...record, signature: `ed25519:${'A'.repeat(86)}` }, checkpoint, {
      readArchive: async () => bytes,
      verifySignature: (input) => sign.verify(input),
    });
    expect(result.valid).toBe(false);
    expect(codes(result)).toContain('ARCHIVE_SIGNATURE_INVALID');
  });

  it('refuses pretty-printed or reordered manifest bytes even when they parse to the same object', async () => {
    const { sign, record, bytes, checkpoint } = fixture();
    const pretty = JSON.stringify(JSON.parse(record.manifestJson), null, 2);
    const forged = {
      ...record,
      manifestJson: pretty,
      manifestSha256: crypto.createHash('sha256').update(pretty).digest('hex'),
    };
    const result = await verifyAuditArchiveSegment(forged, checkpoint, {
      readArchive: async () => bytes,
      verifySignature: (input) => sign.verify(input),
    });
    expect(result.valid).toBe(false);
    expect(codes(result)).toContain('ARCHIVE_MANIFEST_CANONICAL_MISMATCH');
  });

  it('detects a sequence gap inside an otherwise correctly hashed and signed file', async () => {
    const { sign, record, e1, e2, checkpoint } = fixture();
    const forged = resignArchive(record, [{ ...e1, seq: 3 }, e2], sign);
    const result = await verifyAuditArchiveSegment(forged.record, checkpoint, {
      readArchive: async () => forged.bytes,
      verifySignature: (input) => sign.verify(input),
    });
    expect(result.valid).toBe(false);
    expect(codes(result)).toContain('ARCHIVE_SEQ_GAP');
  });

  it('detects duplicate event ids', async () => {
    const { sign, record, e1, e2, checkpoint } = fixture();
    const forged = resignArchive(record, [e1, { ...e2, id: e1.id }], sign);
    const result = await verifyAuditArchiveSegment(forged.record, checkpoint, {
      readArchive: async () => forged.bytes,
      verifySignature: (input) => sign.verify(input),
    });
    expect(result.valid).toBe(false);
    expect(codes(result)).toContain('ARCHIVE_DUPLICATE_EVENT');
  });

  it('detects an event-body edit even when the outer archive hash and manifest are re-signed', async () => {
    const { sign, record, e1, e2, checkpoint } = fixture();
    const forged = resignArchive(record, [{ ...e1, afterJson: { edited: true } }, e2], sign);
    const result = await verifyAuditArchiveSegment(forged.record, checkpoint, {
      readArchive: async () => forged.bytes,
      verifySignature: (input) => sign.verify(input),
    });
    expect(result.valid).toBe(false);
    expect(codes(result)).toContain('ARCHIVE_EVENT_HASH_MISMATCH');
  });

  it('detects a broken prevHash link independently of the content hash', async () => {
    const { sign, record, e1, e2, checkpoint } = fixture();
    const forged = resignArchive(record, [e1, { ...e2, prevHash: 'f'.repeat(64) }], sign);
    const result = await verifyAuditArchiveSegment(forged.record, checkpoint, {
      readArchive: async () => forged.bytes,
      verifySignature: (input) => sign.verify(input),
    });
    expect(result.valid).toBe(false);
    expect(codes(result)).toContain('ARCHIVE_CHAIN_BREAK');
  });

  it('rejects non-canonical JSONL rather than normalizing it into a different byte stream', async () => {
    const { sign, record, e1, e2, checkpoint } = fixture();
    const canonical = serializeAuditArchiveEvents([e1, e2]);
    const pretty = canonical.toString('utf8').split('\n').filter(Boolean).map((line) => JSON.stringify(JSON.parse(line), null, 2)).join('\n') + '\n';
    const bytes = Buffer.from(pretty);
    const manifest = canonicalAuditArchiveManifest({
      ...JSON.parse(record.manifestJson),
      archiveSha256: crypto.createHash('sha256').update(bytes).digest('hex'),
      archiveSizeBytes: bytes.byteLength,
    });
    const manifestBytes = auditArchiveManifestBytes(manifest);
    const forged: AuditArchiveSegmentRecord = {
      ...record,
      ...manifest,
      manifestJson: manifestBytes.toString('utf8'),
      manifestSha256: crypto.createHash('sha256').update(manifestBytes).digest('hex'),
      signature: sign.sign(manifestBytes),
    };
    const result = await verifyAuditArchiveSegment(forged, checkpoint, {
      readArchive: async () => bytes,
      verifySignature: (input) => sign.verify(input),
    });
    expect(result.valid).toBe(false);
    expect(codes(result)).toContain('ARCHIVE_JSONL_INVALID');
  });

  it('accepts an empty checkpoint window as a zero-byte archive carrying the previous head', async () => {
    const { sign, checkpoint: first, e1, e2 } = fixture();
    const emptyStatement = canonicalCheckpointStatement({
      version: 1,
      seq: 2,
      windowStart: D1,
      windowEnd: '2026-11-24T00:00:00.000Z',
      prevHead: first.head,
      head: first.head,
      firstSeq: null,
      lastSeq: null,
      firstEventId: null,
      lastEventId: null,
      eventCount: 0,
      totalEvents: 2,
      chainVersion: '2',
      hashAlgorithm: 'sha256',
      createdAt: '2026-11-24T00:00:01.000Z',
      keyId: sign.keyId,
      keyFingerprint: sign.keyFingerprint,
    });
    const statementJson = auditCheckpointCanonicalBytes(emptyStatement).toString('utf8');
    const checkpoint: AuditCheckpointRecord = {
      ...emptyStatement,
      statementJson,
      signature: sign.sign(Buffer.from(statementJson, 'utf8')),
    };
    const metadata = buildAuditArchiveArtifacts(checkpoint, [], sign);
    const record: AuditArchiveSegmentRecord = { ...metadata, id: 'empty', persistedAt: checkpoint.createdAt };
    const result = await verifyAuditArchiveSegment(record, checkpoint, {
      readArchive: async () => Buffer.alloc(0),
      verifySignature: (input) => sign.verify(input),
    });
    expect(result.valid, JSON.stringify(result.failures)).toBe(true);
    expect(e1.id).not.toBe(e2.id);
  });
});
