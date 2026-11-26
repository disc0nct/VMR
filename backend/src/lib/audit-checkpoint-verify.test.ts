import { afterEach, describe, expect, it, vi } from 'vitest';
import crypto from 'node:crypto';
import { chainPayload, eventMatches } from './audit-chain.js';
import {
  AuditCheckpointSegment,
  CheckpointStatementV1,
  auditCheckpointCanonicalBytes,
  composeCheckpointStatement,
  planCheckpointWindows,
} from './audit-checkpoint.js';
import {
  AuditCheckpointRecord,
  AuditCheckpointTailEvent,
  CheckpointReader,
  CheckpointSegmentQuery,
  CheckpointSignatureInput,
  verifyAuditCheckpoints,
} from './audit-checkpoint-verify.js';

const D0 = '2026-11-22T00:00:00.000Z';
const D1 = '2026-11-23T00:00:00.000Z';
const D2 = '2026-11-24T00:00:00.000Z';
const D3 = '2026-11-25T00:00:00.000Z';
const PREVIOUS_DEFAULT = '2026-11-21T00:00:00.000Z';

afterEach(() => {
  vi.restoreAllMocks();
});

interface MemorySigner {
  keyId: string;
  keyFingerprint: string;
  sign(bytes: Uint8Array): string;
  verify(input: CheckpointSignatureInput): boolean;
}

function signer(label = 'one'): MemorySigner {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const pub = publicKey.export({ format: 'jwk' }) as crypto.JsonWebKey;
  const priv = privateKey.export({ format: 'jwk' }) as crypto.JsonWebKey;
  const publicKeyB64 = String(pub.x);
  const privateKeyB64 = String(priv.d);
  const keyId = `acp-${label}`;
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
        if (!/^ed25519:[A-Za-z0-9_-]{86}$/.test(input.signature)) return false;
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
    action: 'test.checkpoint',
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

function recordFor(value: CheckpointStatementV1, sign: MemorySigner): AuditCheckpointRecord {
  const statementJson = auditCheckpointCanonicalBytes(value).toString('utf8');
  return {
    ...value,
    statementJson,
    signature: sign.sign(Buffer.from(statementJson, 'utf8')),
  };
}

function firstStatement(sign: MemorySigner, overrides: Partial<CheckpointStatementV1> = {}): CheckpointStatementV1 {
  return {
    version: 1,
    seq: 1,
    windowStart: D0,
    windowEnd: D1,
    prevHead: 'genesis',
    head: 'a'.repeat(64),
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
    ...overrides,
  };
}

class FakeReader implements CheckpointReader {
  readSegmentCalls = 0;
  sealedCountCalls = 0;
  tailReadCalls = 0;
  totalCountCalls = 0;

  constructor(public records: AuditCheckpointRecord[] = [], public events: AuditCheckpointTailEvent[] = []) {}

  checkpoints(): AuditCheckpointRecord[] {
    return this.records;
  }

  readSegment(query: CheckpointSegmentQuery): AuditCheckpointSegment {
    this.readSegmentCalls++;
    const start = Date.parse(query.windowStart);
    const end = Date.parse(query.windowEnd);
    const rows = this.events.filter((row) =>
      (query.afterSeq === null || row.seq > query.afterSeq) && Date.parse(row.createdAt) >= start && Date.parse(row.createdAt) < end,
    );
    if (!rows.length) {
      return { firstSeq: null, lastSeq: null, firstEventId: null, lastEventId: null, eventCount: 0, head: null };
    }
    return {
      firstSeq: rows[0].seq,
      lastSeq: rows[rows.length - 1].seq,
      firstEventId: rows[0].id,
      lastEventId: rows[rows.length - 1].id,
      eventCount: rows.length,
      head: rows[rows.length - 1].hashChain,
    };
  }

  countSealedEvents(throughSeq: number | null): number {
    this.sealedCountCalls++;
    return throughSeq === null ? 0 : this.events.filter((row) => row.seq <= throughSeq).length;
  }

  readTailEvents(afterSeq: number | null): AuditCheckpointTailEvent[] {
    this.tailReadCalls++;
    return this.events.filter((row) => afterSeq === null || row.seq > afterSeq);
  }

  countEvents(): number {
    this.totalCountCalls++;
    return this.events.length;
  }
}

function singleFixture() {
  const sign = signer();
  const e1 = event(1, '2026-11-22T01:00:00.000Z', 'genesis');
  const e2 = event(2, '2026-11-22T02:00:00.000Z', e1.hashChain);
  const e3 = event(3, '2026-11-23T01:00:00.000Z', e2.hashChain);
  const e4 = event(4, '2026-11-23T02:00:00.000Z', e3.hashChain);
  const value = firstStatement(sign, { head: e2.hashChain });
  const reader = new FakeReader([recordFor(value, sign)], [e1, e2, e3, e4]);
  return { sign, reader, value };
}

function twoCheckpointFixture(overrides: Partial<CheckpointStatementV1> = {}) {
  const sign = signer();
  const e1 = event(1, '2026-11-22T01:00:00.000Z', 'genesis');
  const e2 = event(2, '2026-11-22T02:00:00.000Z', e1.hashChain);
  const e3 = event(3, '2026-11-23T01:00:00.000Z', e2.hashChain);
  const first = firstStatement(sign, { head: e2.hashChain });
  const composed = composeCheckpointStatement({
    seq: 2,
    previous: first,
    windowStart: D1,
    windowEnd: D2,
    segment: { firstSeq: 3, lastSeq: 3, firstEventId: 'evt-3', lastEventId: 'evt-3', eventCount: 1, head: e3.hashChain },
    createdAt: '2026-11-24T00:00:01.000Z',
    keyId: sign.keyId,
    keyFingerprint: sign.keyFingerprint,
  });
  const second = { ...composed, ...overrides };
  const reader = new FakeReader([recordFor(first, sign), recordFor(second, sign)], [e1, e2, e3]);
  return { sign, reader, first, second };
}

describe('pure audit checkpoint verifier', () => {
  it('verifies a signed checkpoint and returns only the unsealed tail', async () => {
    const { sign, reader } = singleFixture();
    const result = await verifyAuditCheckpoints(reader, (input) => sign.verify(input));

    expect(result.checkpointValid).toBe(true);
    expect(result.failures).toEqual([]);
    expect(result.attestedEvents).toBe(2);
    expect(result.newest?.seq).toBe(1);
    expect(result.tailEvents.map((row) => row.id)).toEqual(['evt-3', 'evt-4']);
    expect(reader.readSegmentCalls).toBe(1);
    expect(reader.sealedCountCalls).toBe(1);
    expect(reader.tailReadCalls).toBe(1);
    expect(reader.totalCountCalls).toBe(1);
  });

  it('detects a signed-statement tamper', async () => {
    const { sign, reader } = singleFixture();
    reader.records[0].statementJson = reader.records[0].statementJson.replace('"totalEvents":2', '"totalEvents":3');
    const result = await verifyAuditCheckpoints(reader, (input) => sign.verify(input));
    expect(result.checkpointValid).toBe(false);
    expect(result.failures.map((failure) => failure.code)).toContain('SIGNATURE_INVALID');
    expect(result.failures.map((failure) => failure.code)).toContain('STATEMENT_MISMATCH');
  });

  it('detects a column-only edit even when the signed statement bytes are untouched', async () => {
    const { sign, reader } = singleFixture();
    reader.records[0].head = 'c'.repeat(64);
    const result = await verifyAuditCheckpoints(reader, (input) => sign.verify(input));
    expect(result.checkpointValid).toBe(false);
    expect(result.failures.map((failure) => failure.code)).toContain('STATEMENT_MISMATCH');
    expect(result.failures.map((failure) => failure.code)).not.toContain('SIGNATURE_INVALID');
  });

  it('refuses a valid signature made by the wrong key', async () => {
    const { reader } = singleFixture();
    const wrong = signer('wrong');
    const result = await verifyAuditCheckpoints(reader, (input) => wrong.verify(input));
    expect(result.checkpointValid).toBe(false);
    expect(result.failures.map((failure) => failure.code)).toContain('SIGNATURE_INVALID');
  });

  it('does not attest or anchor the tail at a checkpoint whose signature failed', async () => {
    const { sign, reader } = twoCheckpointFixture();
    reader.records[1].signature = `ed25519:${'A'.repeat(86)}`;
    const result = await verifyAuditCheckpoints(reader, (input) => sign.verify(input));
    expect(result.checkpointValid).toBe(false);
    expect(result.attestedEvents).toBe(2);
    expect(result.tailEvents.map((row) => row.id)).toEqual(['evt-3']);
    expect(result.newest?.seq).toBe(2);
  });

  it('detects a checkpoint sequence gap', async () => {
    const { sign, reader } = twoCheckpointFixture({ seq: 3 });
    const result = await verifyAuditCheckpoints(reader, (input) => sign.verify(input));
    expect(result.checkpointValid).toBe(false);
    expect(result.failures.map((failure) => failure.code)).toContain('SEQ_GAP');
  });

  it('detects a sealed event-sequence gap at the first segment', async () => {
    const sign = signer();
    const e2 = event(2, '2026-11-22T01:00:00.000Z', 'genesis');
    const value = firstStatement(sign, {
      head: e2.hashChain,
      firstSeq: 2,
      lastSeq: 2,
      firstEventId: 'evt-2',
      lastEventId: 'evt-2',
      eventCount: 1,
      totalEvents: 1,
    });
    const reader = new FakeReader([recordFor(value, sign)], [e2]);
    const result = await verifyAuditCheckpoints(reader, (input) => sign.verify(input));
    expect(result.checkpointValid).toBe(false);
    expect(result.failures.map((failure) => failure.code)).toContain('EVENT_SEQ_GAP');
  });

  it('detects a sealed event-sequence gap between two segments', async () => {
    const sign = signer();
    const e1 = event(1, '2026-11-22T01:00:00.000Z', 'genesis');
    const e3 = event(3, '2026-11-23T01:00:00.000Z', e1.hashChain);
    const first = firstStatement(sign, {
      head: e1.hashChain,
      firstSeq: 1,
      lastSeq: 1,
      firstEventId: 'evt-1',
      lastEventId: 'evt-1',
      eventCount: 1,
      totalEvents: 1,
    });
    const second = composeCheckpointStatement({
      seq: 2,
      previous: first,
      windowStart: D1,
      windowEnd: D2,
      segment: { firstSeq: 3, lastSeq: 3, firstEventId: 'evt-3', lastEventId: 'evt-3', eventCount: 1, head: e3.hashChain },
      createdAt: '2026-11-24T00:00:01.000Z',
      keyId: sign.keyId,
      keyFingerprint: sign.keyFingerprint,
    });
    const reader = new FakeReader([recordFor(first, sign), recordFor(second, sign)], [e1, e3]);
    const result = await verifyAuditCheckpoints(reader, (input) => sign.verify(input));
    expect(result.checkpointValid).toBe(false);
    expect(result.failures.map((failure) => failure.code)).toContain('EVENT_SEQ_GAP');
  });

  it('detects a window gap', async () => {
    const { sign, reader } = twoCheckpointFixture({ windowStart: '2026-11-23T01:00:00.000Z' });
    const result = await verifyAuditCheckpoints(reader, (input) => sign.verify(input));
    expect(result.checkpointValid).toBe(false);
    expect(result.failures.map((failure) => failure.code)).toContain('WINDOW_GAP');
  });

  it('detects a previous-head fork', async () => {
    const { sign, reader } = twoCheckpointFixture({ prevHead: 'd'.repeat(64) });
    const result = await verifyAuditCheckpoints(reader, (input) => sign.verify(input));
    expect(result.checkpointValid).toBe(false);
    expect(result.failures.map((failure) => failure.code)).toContain('PREV_HEAD_FORK');
  });

  it('detects total-count discontinuity', async () => {
    const { sign, reader } = twoCheckpointFixture({ totalEvents: 4 });
    const result = await verifyAuditCheckpoints(reader, (input) => sign.verify(input));
    expect(result.checkpointValid).toBe(false);
    expect(result.failures.map((failure) => failure.code)).toContain('TOTAL_MISMATCH');
  });

  it('detects impossible segment count arithmetic even when the bytes are signed', async () => {
    const { sign, reader } = singleFixture();
    const raw = { ...reader.records[0], eventCount: 3 };
    const statementJson = JSON.stringify(raw);
    reader.records[0] = { ...raw, statementJson, signature: sign.sign(Buffer.from(statementJson, 'utf8')) } as AuditCheckpointRecord;
    const result = await verifyAuditCheckpoints(reader, (input) => sign.verify(input));
    expect(result.checkpointValid).toBe(false);
    expect(result.failures.map((failure) => failure.code)).toContain('COUNT_ARITHMETIC');
  });

  it('checks the sealed-prefix count without reading sealed event bodies', async () => {
    const { sign, reader } = singleFixture();
    reader.countSealedEvents = () => {
      reader.sealedCountCalls++;
      return 3;
    };
    const result = await verifyAuditCheckpoints(reader, (input) => sign.verify(input));
    expect(result.checkpointValid).toBe(false);
    expect(result.failures.map((failure) => failure.code)).toContain('SEALED_COUNT_MISMATCH');
  });

  it.each([
    ['checkpoint read', (reader: FakeReader) => { reader.checkpoints = () => { throw new Error('checkpoint read failed'); }; }],
    ['segment read', (reader: FakeReader) => { reader.readSegment = () => { throw new Error('segment read failed'); }; }],
    ['sealed-prefix count', (reader: FakeReader) => { reader.countSealedEvents = () => { throw new Error('sealed count failed'); }; }],
    ['tail read', (reader: FakeReader) => { reader.readTailEvents = () => { throw new Error('tail read failed'); }; }],
    ['total count', (reader: FakeReader) => { reader.countEvents = () => { throw new Error('total count failed'); }; }],
  ] as const)('returns limitation metadata when the %s fails', async (_label, breakReader) => {
    const { sign, reader } = singleFixture();
    breakReader(reader);
    const result = await verifyAuditCheckpoints(reader, (input) => sign.verify(input));

    expect(result.checkpointValid).toBe(false);
    expect(result.failures.map((failure) => failure.code)).toContain('READER_ERROR');
    expect(result.verificationScope).toBe('CHECKPOINT_CONTINUITY_AND_UNSEALED_TAIL_CONTENT');
    expect(result.sealedPrefixContentVerified).toBe(false);
    expect(result.limitations).toEqual([{
      code: 'SEALED_PREFIX_CONTENT_NOT_VERIFIED',
      message: 'Sealed event bodies are not read or re-hashed; checkpointValid does not verify sealed-prefix content.',
    }]);
  });

  it('accepts an empty segment that carries the previous head and total', async () => {
    const { sign, reader, value } = singleFixture();
    const e3 = event(3, '2026-11-24T01:00:00.000Z', value.head);
    const e4 = event(4, '2026-11-24T02:00:00.000Z', e3.hashChain);
    reader.events = [reader.events[0], reader.events[1], e3, e4];
    const empty = composeCheckpointStatement({
      seq: 2,
      previous: value,
      windowStart: D1,
      windowEnd: D2,
      segment: { firstSeq: null, lastSeq: null, firstEventId: null, lastEventId: null, eventCount: 0, head: null },
      createdAt: '2026-11-24T00:00:01.000Z',
      keyId: sign.keyId,
      keyFingerprint: sign.keyFingerprint,
    });
    reader.records.push(recordFor(empty, sign));
    const result = await verifyAuditCheckpoints(reader, (input) => sign.verify(input));
    expect(result.checkpointValid).toBe(true);
    expect(result.newest).toMatchObject({ seq: 2, head: value.head, totalEvents: 2, eventCount: 0 });
    expect(result.tailEvents.map((row) => row.id)).toEqual(['evt-3', 'evt-4']);
  });

  it('catches up three days and carries the head through the empty middle day', async () => {
    const sign = signer();
    const previous = firstStatement(sign, {
      seq: 1,
      windowStart: PREVIOUS_DEFAULT,
      windowEnd: D0,
      prevHead: 'genesis',
      head: 'genesis',
      firstSeq: null,
      lastSeq: null,
      firstEventId: null,
      lastEventId: null,
      eventCount: 0,
      totalEvents: 0,
      createdAt: '2026-11-22T00:00:01.000Z',
    });
    const e1 = event(1, '2026-11-22T01:00:00.000Z', 'genesis');
    const e2 = event(2, '2026-11-24T01:00:00.000Z', e1.hashChain);
    const reader = new FakeReader([recordFor(previous, sign)], [e1, e2]);
    const windows = planCheckpointWindows({ previous, now: D3, graceMs: 0 });
    expect(windows).toHaveLength(3);

    let prior = previous;
    let coveredSeq: number | null = null;
    for (const window of windows) {
      const segment = reader.readSegment({ windowStart: window.windowStart, windowEnd: window.windowEnd, afterSeq: coveredSeq });
      const value = composeCheckpointStatement({
        seq: window.seq,
        previous: prior,
        windowStart: window.windowStart,
        windowEnd: window.windowEnd,
        segment,
        createdAt: window.windowEnd.replace('T00:00:00.000Z', 'T00:00:01.000Z'),
        keyId: sign.keyId,
        keyFingerprint: sign.keyFingerprint,
      });
      reader.records.push(recordFor(value, sign));
      prior = value;
      coveredSeq = value.lastSeq;
    }

    expect(reader.records[1].head).toBe(e1.hashChain);
    expect(reader.records[2].head).toBe(e1.hashChain);
    expect(reader.records[2].eventCount).toBe(0);
    const result = await verifyAuditCheckpoints(reader, (input) => sign.verify(input));
    expect(result.checkpointValid).toBe(true);
    expect(result.attestedEvents).toBe(2);
    expect(result.newest?.head).toBe(e2.hashChain);
  });

  it('re-hashes only tail rows, never the sealed prefix', async () => {
    const { sign, reader } = singleFixture();
    const hash = vi.spyOn(crypto, 'createHash');
    const result = await verifyAuditCheckpoints(reader, (input) => sign.verify(input));
    expect(result.checkpointValid).toBe(true);
    expect(hash).toHaveBeenCalledTimes(result.tailEvents.length);
    hash.mockRestore();
  });

  it('documents the sealed-content blind spot and detects the same edit in the tail', async () => {
    const { sign, reader } = singleFixture();
    const sealed = reader.events[0];
    const originalPayload = chainPayload(sealed, sealed.prevHash!);
    const originalHash = sealed.hashChain;
    const boundaryHead = reader.records[0].head;
    sealed.afterJson = { seq: 1, edited: true };

    expect(chainPayload(sealed, sealed.prevHash!)).not.toBe(originalPayload);
    expect(eventMatches(sealed, sealed.prevHash!)).toBeNull();
    expect(sealed.hashChain).toBe(originalHash);
    expect(reader.events[1].hashChain).toBe(boundaryHead);
    expect(reader.records[0].head).toBe(boundaryHead);
    expect(reader.countEvents()).toBe(4);

    const sealedResult = await verifyAuditCheckpoints(reader, (input) => sign.verify(input));
    expect(sealedResult.checkpointValid).toBe(true);
    expect(sealedResult.failures).toEqual([]);
    expect(sealedResult.attestedEvents).toBe(2);
    expect(sealedResult.verificationScope).toBe('CHECKPOINT_CONTINUITY_AND_UNSEALED_TAIL_CONTENT');
    expect(sealedResult.sealedPrefixContentVerified).toBe(false);
    expect(sealedResult.limitations).toEqual([{
      code: 'SEALED_PREFIX_CONTENT_NOT_VERIFIED',
      message: 'Sealed event bodies are not read or re-hashed; checkpointValid does not verify sealed-prefix content.',
    }]);

    const tailFixture = singleFixture();
    const tail = tailFixture.reader.events[2];
    tail.afterJson = { seq: 3, edited: true };
    expect(eventMatches(tail, tail.prevHash!)).toBeNull();
    const tailResult = await verifyAuditCheckpoints(tailFixture.reader, (input) => tailFixture.sign.verify(input));
    expect(tailResult.checkpointValid).toBe(false);
    expect(tailResult.failures).toContainEqual(expect.objectContaining({
      code: 'TAIL_HASH_MISMATCH',
      seq: 3,
    }));
  });

  it('detects a broken link inside the tail', async () => {
    const { sign, reader } = singleFixture();
    reader.events[3].prevHash = 'e'.repeat(64);
    const result = await verifyAuditCheckpoints(reader, (input) => sign.verify(input));
    expect(result.checkpointValid).toBe(false);
    expect(result.failures.map((failure) => failure.code)).toContain('TAIL_CHAIN_BREAK');
  });

  it('refuses a tail row whose timestamp falls inside an already sealed window', async () => {
    const { sign, reader } = singleFixture();
    reader.events[2].createdAt = '2026-11-22T03:00:00.000Z';
    const result = await verifyAuditCheckpoints(reader, (input) => sign.verify(input));
    expect(result.checkpointValid).toBe(false);
    expect(result.failures.map((failure) => failure.code)).toContain('TAIL_WINDOW_OVERLAP');
  });

  it('verifies the whole chain as tail when no checkpoint exists, with zero attested events', async () => {
    const sign = signer();
    const e1 = event(1, '2026-11-22T01:00:00.000Z', 'genesis');
    const reader = new FakeReader([], [e1]);
    const result = await verifyAuditCheckpoints(reader, (input) => sign.verify(input));
    expect(result.checkpointValid).toBe(true);
    expect(result.attestedEvents).toBe(0);
    expect(result.newest).toBeNull();
    expect(result.tailEvents.map((row) => row.id)).toEqual(['evt-1']);
  });
});
