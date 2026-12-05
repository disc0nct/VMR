import { afterEach, describe, expect, it, vi } from 'vitest';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { chainPayload } from './audit-chain.js';
import {
  AUDIT_ARCHIVE_MANIFEST_FIELDS,
  AuditArchiveError,
  auditArchiveManifestBytes,
  auditArchiveRoot,
  auditArchiveStorageReference,
  buildAuditArchiveArtifacts,
  canonicalAuditArchiveManifest,
  preflightAuditArchiveSource,
  readAuditArchiveFile,
  serializeAuditArchiveEvents,
  writeAuditArchiveFile,
} from './audit-archive.js';
import type {
  AuditArchiveSegmentMetadata,
  AuditArchiveSourceEvent,
  AuditArchiveSigningKey,
} from './audit-archive.js';
import type {
  AuditCheckpointRecord,
  AuditCheckpointTailEvent,
} from './audit-checkpoint-verify.js';
import {
  auditCheckpointCanonicalBytes,
  canonicalCheckpointStatement,
} from './audit-checkpoint.js';

const D0 = '2026-11-22T00:00:00.000Z';
const D1 = '2026-11-23T00:00:00.000Z';

interface MemorySigner extends AuditArchiveSigningKey {
  sign(bytes: Uint8Array): { signature: string; keyId: string; keyFingerprint: string };
  verify(bytes: Uint8Array, signature: string, keyId: string, keyFingerprint: string): boolean;
}

function signer(): MemorySigner {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const pub = publicKey.export({ format: 'jwk' }) as crypto.JsonWebKey;
  const priv = privateKey.export({ format: 'jwk' }) as crypto.JsonWebKey;
  const publicKeyB64 = String(pub.x);
  const privateKeyB64 = String(priv.d);
  const keyId = 'acp-archive-test';
  const keyFingerprint = crypto.createHash('sha256').update(Buffer.from(publicKeyB64, 'base64url')).digest('hex');
  return {
    keyId,
    keyFingerprint,
    sign(bytes) {
      const key = crypto.createPrivateKey({
        key: { kty: 'OKP', crv: 'Ed25519', x: publicKeyB64, d: privateKeyB64 } as crypto.JsonWebKey,
        format: 'jwk',
      });
      return {
        signature: `ed25519:${crypto.sign(null, Buffer.from(bytes), key).toString('base64url')}`,
        keyId,
        keyFingerprint,
      };
    },
    verify(bytes, signature, presentedKeyId, presentedFingerprint) {
      if (presentedKeyId !== keyId || presentedFingerprint !== keyFingerprint) return false;
      try {
        const key = crypto.createPublicKey({
          key: { kty: 'OKP', crv: 'Ed25519', x: publicKeyB64 } as crypto.JsonWebKey,
          format: 'jwk',
        });
        return crypto.verify(null, Buffer.from(bytes), key, Buffer.from(signature.slice(8), 'base64url'));
      } catch {
        return false;
      }
    },
  };
}

function sourceEvent(seq: number, createdAt: string, prevHash: string, beforeJson: unknown = null): AuditArchiveSourceEvent {
  const value: AuditArchiveSourceEvent = {
    id: `evt-${seq}`,
    tenantId: 't_default',
    actorId: null,
    action: 'archive.test',
    targetType: 'system',
    targetId: `target-${seq}`,
    beforeJson,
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
  const e1 = sourceEvent(1, '2026-11-22T01:00:00.000Z', 'genesis', { z: 1, a: 2 });
  const e2 = sourceEvent(2, '2026-11-22T02:00:00.000Z', e1.hashChain);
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
    signature: sign.sign(Buffer.from(statementJson, 'utf8')).signature,
  };
  const events: AuditCheckpointTailEvent[] = [
    { ...e1, seq: 1 },
    { ...e2, seq: 2 },
  ];
  return { sign, e1, e2, checkpoint, events };
}

function tempRoot(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-audit-archive-'));
}

const roots: string[] = [];
function ownedRoot(): string {
  const root = tempRoot();
  roots.push(root);
  return root;
}

afterEach(() => {
  vi.restoreAllMocks();
  for (const root of roots.splice(0)) fs.rmSync(root, { recursive: true, force: true });
});

describe('audit archive format and storage', () => {
  it('emits fixed-order canonical JSONL and a signed fixed-order manifest over the exact bytes', () => {
    const { sign, checkpoint, events } = fixture();
    const archiveBytes = serializeAuditArchiveEvents(events);
    const built = buildAuditArchiveArtifacts(checkpoint, events, {
      keyId: sign.keyId,
      keyFingerprint: sign.keyFingerprint,
      sign: (bytes) => sign.sign(bytes).signature,
    });

    const line = (event: AuditCheckpointTailEvent) => JSON.stringify({
      seq: event.seq,
      id: event.id,
      tenantId: event.tenantId,
      actorId: event.actorId,
      action: event.action,
      targetType: event.targetType,
      targetId: event.targetId,
      beforeJson: event.beforeJson,
      afterJson: event.afterJson,
      createdAt: event.createdAt,
      prevHash: event.prevHash,
      hashChain: event.hashChain,
    });
    expect(archiveBytes.toString('utf8')).toBe(`${line(events[0])}\n${line(events[1])}\n`);
    expect(Object.keys(JSON.parse(built.manifestJson))).toEqual([...AUDIT_ARCHIVE_MANIFEST_FIELDS]);
    expect(built.manifestJson).toBe(JSON.stringify(canonicalAuditArchiveManifest(JSON.parse(built.manifestJson))));
    expect(built.archiveSha256).toBe(crypto.createHash('sha256').update(archiveBytes).digest('hex'));
    expect(built.archiveSizeBytes).toBe(archiveBytes.byteLength);
    expect(built.storageRef).toBe(auditArchiveStorageReference(1));
    expect(sign.verify(auditArchiveManifestBytes(JSON.parse(built.manifestJson)), built.signature, built.keyId, built.keyFingerprint)).toBe(true);
  });

  it('rejects unknown manifest fields instead of silently excluding unsigned data', () => {
    const { checkpoint } = fixture();
    const metadata: AuditArchiveSegmentMetadata = {
      version: 1,
      checkpointSeq: 1,
      windowStart: checkpoint.windowStart,
      windowEnd: checkpoint.windowEnd,
      prevHead: checkpoint.prevHead,
      head: checkpoint.head,
      firstSeq: 1,
      lastSeq: 2,
      firstEventId: 'evt-1',
      lastEventId: 'evt-2',
      eventCount: 2,
      totalEvents: 2,
      chainVersion: '2',
      hashAlgorithm: 'sha256',
      archiveSha256: 'a'.repeat(64),
      manifestSha256: 'b'.repeat(64),
      archiveSizeBytes: 10,
      createdAt: checkpoint.createdAt,
      keyId: checkpoint.keyId,
      keyFingerprint: checkpoint.keyFingerprint,
      manifestJson: '{}',
      signature: `ed25519:${'A'.repeat(86)}`,
      storageRef: auditArchiveStorageReference(1),
    };
    expect(() => canonicalAuditArchiveManifest({ ...JSON.parse(JSON.stringify(metadata)), unsignedExtra: true }))
      .toThrow(/unsupported fields/);
  });

  it('publishes with an atomic rename, refuses overwrite, and leaves no temp files', async () => {
    const root = ownedRoot();
    const { checkpoint, events } = fixture();
    const built = buildAuditArchiveArtifacts(checkpoint, events, {
      keyId: checkpoint.keyId,
      keyFingerprint: checkpoint.keyFingerprint,
      sign: () => `ed25519:${'A'.repeat(86)}`,
    });
    const bytes = serializeAuditArchiveEvents(events);
    await writeAuditArchiveFile(root, built, bytes);
    const storedPath = path.join(root, built.storageRef);
    expect(fs.readFileSync(storedPath)).toEqual(bytes);

    await expect(writeAuditArchiveFile(root, built, Buffer.from('replacement'))).rejects.toMatchObject({
      code: 'AUDIT_ARCHIVE_STORAGE_CONFLICT',
    });
    expect(fs.readFileSync(storedPath)).toEqual(bytes);
    expect(fs.readdirSync(root).filter((name) => name.endsWith('.tmp'))).toEqual([]);
    expect(await readAuditArchiveFile(root, built)).toEqual(bytes);
  });

  it('cleans the temp file when publication fails', async () => {
    const root = ownedRoot();
    const { checkpoint, events } = fixture();
    const built = buildAuditArchiveArtifacts(checkpoint, events, {
      keyId: checkpoint.keyId,
      keyFingerprint: checkpoint.keyFingerprint,
      sign: () => `ed25519:${'A'.repeat(86)}`,
    });
    vi.spyOn(fs, 'renameSync').mockImplementationOnce(() => { throw new Error('injected rename failure'); });
    await expect(writeAuditArchiveFile(root, built, serializeAuditArchiveEvents(events)))
      .rejects.toThrow(/injected rename failure/);
    expect(fs.readdirSync(root)).toEqual([]);
  });

  it('honors the archive-directory seam only in a test process', () => {
    const root = ownedRoot();
    const prior = {
      NODE_ENV: process.env.NODE_ENV,
      VITEST: process.env.VITEST,
      VMR_TEST_ARCHIVE_DIR: process.env.VMR_TEST_ARCHIVE_DIR,
      AUDIT_ARCHIVE_DIR: process.env.AUDIT_ARCHIVE_DIR,
    };
    try {
      process.env.NODE_ENV = 'test';
      process.env.VITEST = 'true';
      process.env.VMR_TEST_ARCHIVE_DIR = root;
      delete process.env.AUDIT_ARCHIVE_DIR;
      expect(auditArchiveRoot()).toBe(path.resolve(root));

      process.env.NODE_ENV = 'production';
      delete process.env.VITEST;
      expect(auditArchiveRoot()).not.toBe(path.resolve(root));
    } finally {
      for (const [key, value] of Object.entries(prior)) {
        if (value === undefined) delete process.env[key];
        else process.env[key] = value;
      }
    }
  });
});

describe('audit archive source preflight', () => {
  it('re-hashes the real source prefix and refuses a forged event before storage', async () => {
    const { checkpoint, e1, e2 } = fixture();
    const forged = { ...e1, afterJson: { seq: 1, forged: true } };
    await expect(preflightAuditArchiveSource(checkpoint, {
      dialect: 'sqlite',
      readPrefix: async () => [forged, e2],
    })).rejects.toMatchObject({ code: 'AUDIT_ARCHIVE_SOURCE_CHAIN_INVALID' });
  });

  it('declines PostgreSQL JSONB key-order drift with a named error instead of writing unverifiable JSONL', async () => {
    const { checkpoint, e1, e2 } = fixture();
    const reordered = { ...e1, beforeJson: { a: 2, z: 1 } };
    await expect(preflightAuditArchiveSource(checkpoint, {
      dialect: 'postgres',
      readPrefix: async () => [reordered, e2],
    })).rejects.toMatchObject({ code: 'AUDIT_ARCHIVE_POSTGRES_JSONB_ORDERING_DRIFT' });
  });

  it('keeps the SQLite refusal named as source-chain invalidity for the same bytes', async () => {
    const { checkpoint, e1, e2 } = fixture();
    await expect(preflightAuditArchiveSource(checkpoint, {
      dialect: 'sqlite',
      readPrefix: async () => [{ ...e1, beforeJson: { a: 2, z: 1 } }, e2],
    })).rejects.toBeInstanceOf(AuditArchiveError);
  });
});
