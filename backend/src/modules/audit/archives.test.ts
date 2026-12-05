import { describe, expect, it } from 'vitest';
import express from 'express';
import request from 'supertest';
import { AuditArchiveError } from '../../lib/audit-archive.js';
import type { AuditArchiveSegmentRecord } from '../../lib/audit-archive.js';
import type { AuditIncrementalVerification } from '../../lib/audit-archive-verify.js';
import { createAuditVerifyHandler, registerAuditArchiveRoutes } from './routes.js';
import type { AuditArchiveRouteDependencies } from './routes.js';

const record: AuditArchiveSegmentRecord = {
  id: 'archive-1',
  version: 1,
  checkpointSeq: 7,
  windowStart: '2026-11-22T00:00:00.000Z',
  windowEnd: '2026-11-23T00:00:00.000Z',
  prevHead: 'genesis',
  head: 'a'.repeat(64),
  firstSeq: 1,
  lastSeq: 1,
  firstEventId: 'evt-1',
  lastEventId: 'evt-1',
  eventCount: 1,
  totalEvents: 1,
  chainVersion: '2',
  hashAlgorithm: 'sha256',
  archiveSha256: 'b'.repeat(64),
  manifestSha256: 'c'.repeat(64),
  archiveSizeBytes: 12,
  keyId: 'acp-test',
  keyFingerprint: 'd'.repeat(64),
  signature: `ed25519:${'A'.repeat(86)}`,
  storageRef: '00000000000000000007.jsonl',
  manifestJson: '{"version":1}',
  createdAt: '2026-11-23T00:00:01.000Z',
  persistedAt: '2026-11-23T00:00:02.000Z',
};

function dependencies(overrides: Partial<AuditArchiveRouteDependencies> = {}): AuditArchiveRouteDependencies {
  return {
    databaseAvailable: async () => true,
    list: async () => [record],
    run: async () => ({ ran: true, declined: null, created: 1, planned: 1, failed: 0, lastCheckpointSeq: 7, failures: [] }),
    download: async (_seq, artifact) => ({ record, artifact, bytes: Buffer.from(artifact === 'manifest' ? record.manifestJson : '{"seq":1}\n') }),
    anchor: async () => ({
      valid: true as const,
      checkpoint: {
        version: 1 as const,
        seq: 7,
        windowStart: record.windowStart,
        windowEnd: record.windowEnd,
        prevHead: record.prevHead,
        head: record.head,
        firstSeq: record.firstSeq,
        lastSeq: record.lastSeq,
        firstEventId: record.firstEventId,
        lastEventId: record.lastEventId,
        eventCount: record.eventCount,
        totalEvents: record.totalEvents,
        chainVersion: '2',
        hashAlgorithm: 'sha256' as const,
        createdAt: record.createdAt,
        keyId: record.keyId,
        keyFingerprint: record.keyFingerprint,
        statementJson: '{"version":1}',
        signature: record.signature,
      },
      archive: record,
      manifest: JSON.parse(record.manifestJson),
      verification: { archiveSegmentsVerified: 1, attestedEvents: 1 },
    }),
    ...overrides,
  };
}

function app(role = 'SuperAdmin', deps = dependencies()) {
  const value = express();
  value.use(express.json());
  value.use((req: any, _res, next) => {
    req.user = { id: 'u1', email: 'u1@example.test', role, tenantId: 't_foreign' };
    next();
  });
  const router = express.Router();
  registerAuditArchiveRoutes(router, deps);
  value.use('/api/v1/audit', router);
  return value;
}

function incremental(overrides: Partial<AuditIncrementalVerification> = {}): AuditIncrementalVerification {
  return {
    valid: true,
    checkpointValid: true,
    sealedPrefixContentVerified: true,
    verificationScope: 'ARCHIVED_PREFIX_AND_UNSEALED_TAIL_CONTENT',
    archiveSegmentsVerified: 7,
    attestedEvents: 100,
    newest: null,
    tailEvents: [],
    failures: [],
    limitations: [{ code: 'EXTERNAL_WORM_RETENTION_NOT_VERIFIED', message: 'external retention not checked' }],
    fallback: null,
    ...overrides,
  };
}

describe('audit archive routes', () => {
  it('lists the global archive stream without applying the caller tenant filter', async () => {
    const response = await request(app('Auditor')).get('/api/v1/audit/archives');
    expect(response.status).toBe(200);
    expect(response.body.chainScope).toBe('global');
    expect(response.body.copyOnWrite).toBe(true);
    expect(response.body.archives).toEqual([expect.objectContaining({ checkpointSeq: 7 })]);
  });

  it('requires SuperAdmin for a manual run and validates its bound', async () => {
    const denied = await request(app('Operator')).post('/api/v1/audit/archives/run').send({});
    expect(denied.status).toBe(403);

    const invalid = await request(app()).post('/api/v1/audit/archives/run').send({ maxPerPass: 0 });
    expect(invalid.status).toBe(400);

    const accepted = await request(app()).post('/api/v1/audit/archives/run').send({ maxPerPass: 2 });
    expect(accepted.status).toBe(200);
    expect(accepted.body).toMatchObject({ ok: true, created: 1, planned: 1 });
  });

  it('returns a non-success manual result when provisioning declines', async () => {
    const deps = dependencies({ run: async () => ({ ran: false, declined: 'archive-dir-unavailable', created: 0, planned: 0, failed: 0, lastCheckpointSeq: null, failures: [] }) });
    const response = await request(app('SuperAdmin', deps)).post('/api/v1/audit/archives/run').send({});
    expect(response.status).toBe(409);
    expect(response.body).toMatchObject({ ok: false, declined: 'archive-dir-unavailable' });
  });

  it('downloads exact archive or manifest bytes with safe headers', async () => {
    const archive = await request(app('Auditor')).get('/api/v1/audit/archives/7/download');
    expect(archive.status).toBe(200);
    expect(archive.text).toBe('{"seq":1}\n');
    expect(archive.headers['content-type']).toContain('application/x-ndjson');
    expect(archive.headers['content-disposition']).toContain('attachment; filename="vmr-audit-archive-00000000000000000007.jsonl"');
    expect(archive.headers['x-content-type-options']).toBe('nosniff');
    expect(archive.headers['cache-control']).toBe('no-store');

    const manifest = await request(app('Auditor')).get('/api/v1/audit/archives/7/download?artifact=manifest');
    expect(manifest.status).toBe(200);
    expect(manifest.text).toBe(record.manifestJson);
    expect(manifest.headers['content-type']).toContain('application/json');
    expect(manifest.headers['content-disposition']).toContain('.manifest.json');
  });

  it('rejects invalid selectors and fails closed on invalid archive bytes', async () => {
    expect((await request(app()).get('/api/v1/audit/archives/not-a-seq/download')).status).toBe(400);
    expect((await request(app()).get('/api/v1/audit/archives/7/download?artifact=exe')).status).toBe(400);
    const deps = dependencies({ download: async () => { throw new AuditArchiveError('AUDIT_ARCHIVE_INVALID', 'archive verification failed'); } });
    const response = await request(app('SuperAdmin', deps)).get('/api/v1/audit/archives/7/download');
    expect(response.status).toBe(409);
    expect(response.body.code).toBe('AUDIT_ARCHIVE_INVALID');
  });

  it('returns a verified signed anchor without event bodies', async () => {
    const response = await request(app('Auditor')).get('/api/v1/audit/archives/7/anchor');
    expect(response.status).toBe(200);
    expect(response.body.valid).toBe(true);
    expect(response.body.checkpoint.signature).toMatch(/^ed25519:/);
    expect(response.body.archive.archiveSha256).toBe(record.archiveSha256);
    expect(response.body.events).toBeUndefined();
  });

  it('uses incremental mode only when explicitly requested and never claims an unverified prefix', async () => {
    const value = express();
    value.use((req: any, _res, next) => { req.user = { role: 'Auditor', tenantId: 't_foreign' }; next(); });
    value.get('/api/v1/audit/verify', createAuditVerifyHandler({
      databaseAvailable: async () => true,
      scopedEventCount: async () => 12,
      verifyIncremental: async () => incremental(),
    }));
    const verified = await request(value).get('/api/v1/audit/verify?mode=incremental');
    expect(verified.status).toBe(200);
    expect(verified.body).toMatchObject({
      mode: 'incremental',
      chainValid: true,
      valid: true,
      sealedPrefixContentVerified: true,
      archiveSegmentsVerified: 7,
      verifiedEvents: 100,
      events: 12,
      chainScope: 'db',
      fallback: null,
    });
    expect(verified.body.tailEvents).toBe(0);

    const missing = express();
    missing.get('/api/v1/audit/verify', createAuditVerifyHandler({
      databaseAvailable: async () => true,
      scopedEventCount: async () => 12,
      verifyIncremental: async () => incremental({
        valid: false,
        sealedPrefixContentVerified: false,
        attestedEvents: 0,
        failures: [{ code: 'ARCHIVE_ANCHOR_UNAVAILABLE', message: 'missing archive' }],
        limitations: [{ code: 'SEALED_PREFIX_CONTENT_NOT_VERIFIED', message: 'not verified' }],
        fallback: 'FULL_CHAIN_VERIFICATION_REQUIRED',
      }),
    }));
    const fallback = await request(missing).get('/api/v1/audit/verify?mode=incremental');
    expect(fallback.status).toBe(200);
    expect(fallback.body.chainValid).toBe(false);
    expect(fallback.body.sealedPrefixContentVerified).toBe(false);
    expect(fallback.body.fallback).toBe('FULL_CHAIN_VERIFICATION_REQUIRED');
  });

  it('rejects unknown verification modes and database unavailability', async () => {
    const value = express();
    value.get('/api/v1/audit/verify', createAuditVerifyHandler({
      databaseAvailable: async () => false,
      scopedEventCount: async () => 0,
      verifyIncremental: async () => incremental(),
    }));
    expect((await request(value).get('/api/v1/audit/verify?mode=surprise')).status).toBe(400);
    const response = await request(value).get('/api/v1/audit/verify?mode=incremental');
    expect(response.status).toBe(503);
    expect(response.body.code).toBe('DB_UNAVAILABLE');
  });
});
