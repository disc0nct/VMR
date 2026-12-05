import { afterEach, describe, expect, it } from 'vitest';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { chainPayload } from './audit-chain.js';
import {
  createAuditArchiveSegment,
  serializeAuditArchiveEvents,
} from './audit-archive.js';
import type {
  AuditArchiveSegmentMetadata,
  AuditArchiveSegmentRecord,
  AuditArchiveSourceEvent,
  AuditArchiveStore,
} from './audit-archive.js';
import type {
  AuditCheckpointRecord,
  CheckpointSignatureInput,
} from './audit-checkpoint-verify.js';
import {
  auditCheckpointCanonicalBytes,
  canonicalCheckpointStatement,
} from './audit-checkpoint.js';

function signer() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const pub = publicKey.export({ format: 'jwk' }) as crypto.JsonWebKey;
  const priv = privateKey.export({ format: 'jwk' }) as crypto.JsonWebKey;
  const publicKeyB64 = String(pub.x);
  const privateKeyB64 = String(priv.d);
  const keyId = 'acp-create-test';
  const keyFingerprint = crypto.createHash('sha256').update(Buffer.from(publicKeyB64, 'base64url')).digest('hex');
  return {
    keyId,
    keyFingerprint,
    sign(bytes: Uint8Array) {
      const key = crypto.createPrivateKey({
        key: { kty: 'OKP', crv: 'Ed25519', x: publicKeyB64, d: privateKeyB64 } as crypto.JsonWebKey,
        format: 'jwk',
      });
      return `ed25519:${crypto.sign(null, Buffer.from(bytes), key).toString('base64url')}`;
    },
    verify(input: CheckpointSignatureInput) {
      if (input.keyId !== keyId || input.keyFingerprint !== keyFingerprint) return false;
      const key = crypto.createPublicKey({
        key: { kty: 'OKP', crv: 'Ed25519', x: publicKeyB64 } as crypto.JsonWebKey,
        format: 'jwk',
      });
      return crypto.verify(null, input.bytes, key, Buffer.from(input.signature.slice(8), 'base64url'));
    },
  };
}

function fixture() {
  const sign = signer();
  const events: AuditArchiveSourceEvent[] = [];
  let prevHash = 'genesis';
  for (let seq = 1; seq <= 2; seq++) {
    const event: AuditArchiveSourceEvent = {
      id: `evt-${seq}`,
      tenantId: 't_default',
      actorId: null,
      action: 'archive.create',
      targetType: 'system',
      targetId: `target-${seq}`,
      beforeJson: null,
      afterJson: { seq },
      createdAt: `2026-11-22T0${seq}:00:00.000Z`,
      prevHash,
      hashChain: '',
    };
    event.hashChain = crypto.createHash('sha256').update(chainPayload(event, prevHash)).digest('hex');
    events.push(event);
    prevHash = event.hashChain;
  }
  const statement = canonicalCheckpointStatement({
    version: 1,
    seq: 1,
    windowStart: '2026-11-22T00:00:00.000Z',
    windowEnd: '2026-11-23T00:00:00.000Z',
    prevHead: 'genesis',
    head: prevHash,
    firstSeq: 1,
    lastSeq: 2,
    firstEventId: 'evt-1',
    lastEventId: 'evt-2',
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
  return { sign, events, checkpoint };
}

class MemoryStore implements AuditArchiveStore {
  records: AuditArchiveSegmentRecord[] = [];
  inserts = 0;
  async list(): Promise<AuditArchiveSegmentRecord[]> { return this.records; }
  async find(checkpointSeq: number): Promise<AuditArchiveSegmentRecord | null> {
    return this.records.find((record) => record.checkpointSeq === checkpointSeq) ?? null;
  }
  async insert(metadata: AuditArchiveSegmentMetadata): Promise<AuditArchiveSegmentRecord> {
    this.inserts++;
    const record: AuditArchiveSegmentRecord = { ...metadata, id: `row-${this.inserts}`, persistedAt: '2026-11-23T00:00:02.000Z' };
    this.records.push(record);
    return record;
  }
}

class FailOnceStore extends MemoryStore {
  private remaining = 1;
  async insert(metadata: AuditArchiveSegmentMetadata): Promise<AuditArchiveSegmentRecord> {
    if (this.remaining-- > 0) {
      const error: any = new Error('database temporarily unavailable');
      error.code = 'DB_UNAVAILABLE';
      throw error;
    }
    return super.insert(metadata);
  }
}

const roots: string[] = [];
function root(): string {
  const value = fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-audit-create-'));
  roots.push(value);
  return value;
}

afterEach(() => {
  for (const value of roots.splice(0)) fs.rmSync(value, { recursive: true, force: true });
});

describe('audit archive creation service', () => {
  it('preflights, signs, atomically stores and persists one segment', async () => {
    const { sign, events, checkpoint } = fixture();
    const store = new MemoryStore();
    const archiveRoot = root();
    const result = await createAuditArchiveSegment(checkpoint, {
      archiveRoot,
      store,
      source: { dialect: 'sqlite', readPrefix: async () => events },
      key: sign,
      sign: (bytes) => sign.sign(bytes),
      verifySignature: (input) => sign.verify(input),
    });
    expect(result.created).toBe(true);
    expect(result.record.checkpointSeq).toBe(1);
    expect(store.inserts).toBe(1);
    expect(fs.readFileSync(path.join(archiveRoot, result.record.storageRef))).toEqual(serializeAuditArchiveEvents([
      { ...events[0], seq: 1 },
      { ...events[1], seq: 2 },
    ]));
  });

  it('is idempotent for an identical retry and does not rewrite the file or insert a second row', async () => {
    const { sign, events, checkpoint } = fixture();
    const store = new MemoryStore();
    const archiveRoot = root();
    const options = {
      archiveRoot,
      store,
      source: { dialect: 'sqlite' as const, readPrefix: async () => events },
      key: sign,
      sign: (bytes: Uint8Array) => sign.sign(bytes),
      verifySignature: (input: CheckpointSignatureInput) => sign.verify(input),
    };
    const first = await createAuditArchiveSegment(checkpoint, options);
    const file = path.join(archiveRoot, first.record.storageRef);
    const before = fs.statSync(file).mtimeMs;
    const second = await createAuditArchiveSegment(checkpoint, options);
    expect(second.created).toBe(false);
    expect(second.record.id).toBe(first.record.id);
    expect(store.inserts).toBe(1);
    expect(fs.statSync(file).mtimeMs).toBe(before);
  });

  it('re-checks checkpoint continuity on the idempotent-retry path when a previous checkpoint is supplied', async () => {
    const { sign, events, checkpoint } = fixture();
    const store = new MemoryStore();
    const archiveRoot = root();
    const options = {
      archiveRoot,
      store,
      source: { dialect: 'sqlite' as const, readPrefix: async () => events },
      key: sign,
      sign: (bytes: Uint8Array) => sign.sign(bytes),
      verifySignature: (input: CheckpointSignatureInput) => sign.verify(input),
    };
    await createAuditArchiveSegment(checkpoint, options);
    // A "previous" checkpoint whose window does not butt against this one's:
    // the retry must refuse instead of returning the existing row as sealed.
    const bogusPrevious = { ...checkpoint, seq: 0, windowEnd: '2026-01-01T00:00:00.000Z', head: 'bogus-head' };
    await expect(createAuditArchiveSegment(checkpoint, { ...options, previousCheckpoint: bogusPrevious }))
      .rejects.toMatchObject({ code: 'AUDIT_ARCHIVE_INVALID' });
    // And the honest predecessor (here: none, checkpoint 1 is genesis) still passes.
    const retry = await createAuditArchiveSegment(checkpoint, { ...options, previousCheckpoint: null });
    expect(retry.created).toBe(false);
  });

  it('rolls back its own published file when the row insert fails, so a retry can seal the checkpoint', async () => {
    const { sign, events, checkpoint } = fixture();
    const store = new FailOnceStore();
    const archiveRoot = root();
    const options = {
      archiveRoot,
      store,
      source: { dialect: 'sqlite' as const, readPrefix: async () => events },
      key: sign,
      sign: (bytes: Uint8Array) => sign.sign(bytes),
      verifySignature: (input: CheckpointSignatureInput) => sign.verify(input),
    };
    await expect(createAuditArchiveSegment(checkpoint, options)).rejects.toMatchObject({ code: 'DB_UNAVAILABLE' });
    expect(fs.readdirSync(archiveRoot), 'an orphan archive would block the retry with EEXIST').toEqual([]);
    const retry = await createAuditArchiveSegment(checkpoint, options);
    expect(retry.created).toBe(true);
    expect(store.inserts).toBe(1);
  });

  it('refuses to overwrite a conflicting existing archive', async () => {
    const { sign, events, checkpoint } = fixture();
    const store = new MemoryStore();
    const archiveRoot = root();
    const options = {
      archiveRoot,
      store,
      source: { dialect: 'sqlite' as const, readPrefix: async () => events },
      key: sign,
      sign: (bytes: Uint8Array) => sign.sign(bytes),
      verifySignature: (input: CheckpointSignatureInput) => sign.verify(input),
    };
    const first = await createAuditArchiveSegment(checkpoint, options);
    fs.writeFileSync(path.join(archiveRoot, first.record.storageRef), 'tampered');
    await expect(createAuditArchiveSegment(checkpoint, options)).rejects.toMatchObject({ code: 'AUDIT_ARCHIVE_INVALID' });
    expect(store.inserts).toBe(1);
  });

  it('declines a missing archive directory without creating it or writing metadata', async () => {
    const { sign, events, checkpoint } = fixture();
    const store = new MemoryStore();
    const parent = root();
    const missing = path.join(parent, 'missing');
    await expect(createAuditArchiveSegment(checkpoint, {
      archiveRoot: missing,
      store,
      source: { dialect: 'sqlite', readPrefix: async () => events },
      key: sign,
      sign: (bytes) => sign.sign(bytes),
      verifySignature: (input) => sign.verify(input),
    })).rejects.toMatchObject({ code: 'AUDIT_ARCHIVE_DIRECTORY_UNAVAILABLE' });
    expect(fs.existsSync(missing)).toBe(false);
    expect(store.inserts).toBe(0);
  });

  it('refuses a checkpoint whose signature does not verify before reading or writing source rows', async () => {
    const { sign, events, checkpoint } = fixture();
    const store = new MemoryStore();
    const archiveRoot = root();
    let reads = 0;
    await expect(createAuditArchiveSegment(checkpoint, {
      archiveRoot,
      store,
      source: { dialect: 'sqlite', readPrefix: async () => { reads++; return events; } },
      key: sign,
      sign: (bytes) => sign.sign(bytes),
      verifySignature: () => false,
    })).rejects.toMatchObject({ code: 'AUDIT_ARCHIVE_CHECKPOINT_INVALID' });
    expect(reads).toBe(0);
    expect(store.inserts).toBe(0);
    expect(fs.readdirSync(archiveRoot)).toEqual([]);
  });
});
