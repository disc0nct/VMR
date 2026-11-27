import { afterEach, describe, expect, it } from 'vitest';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  AUDIT_CHECKPOINT_WINDOW_MS,
  CHECKPOINT_STATEMENT_V1_FIELDS,
  CheckpointStatementV1,
  auditCheckpointCanonicalBytes,
  auditCheckpointCanonicalText,
  canonicalCheckpointStatement,
  composeCheckpointStatement,
  planCheckpointWindows,
} from './audit-checkpoint.js';
import {
  AuditCheckpointKeyringV1,
  auditCheckpointKeyFingerprint,
  ensureAuditCheckpointKeyring,
  getOrCreateCa,
  getOrCreateSigningKey,
  loadAuditCheckpointKeyring,
  loadTrustMaterial,
  signAuditCheckpointBytes,
  verifyAuditCheckpointBytes,
} from './pki.js';

const DAYS = [
  '2026-11-22T00:00:00.000Z',
  '2026-11-23T00:00:00.000Z',
  '2026-11-24T00:00:00.000Z',
  '2026-11-25T00:00:00.000Z',
  '2026-11-26T00:00:00.000Z',
];
const day = (offset: number) => DAYS[offset];
const savedCaDir = process.env.VMR_CA_DIR;
const savedNodeEnv = process.env.NODE_ENV;
const savedVitest = process.env.VITEST;
const roots: string[] = [];

afterEach(() => {
  if (savedCaDir === undefined) delete process.env.VMR_CA_DIR;
  else process.env.VMR_CA_DIR = savedCaDir;
  if (savedNodeEnv === undefined) delete process.env.NODE_ENV;
  else process.env.NODE_ENV = savedNodeEnv;
  if (savedVitest === undefined) delete process.env.VITEST;
  else process.env.VITEST = savedVitest;
  for (const root of roots.splice(0)) fs.rmSync(root, { recursive: true, force: true });
});

function disposableRoot(): string {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-audit-checkpoint-'));
  roots.push(root);
  return root;
}

function testTrustRoot(): string {
  const root = disposableRoot();
  process.env.NODE_ENV = 'test';
  process.env.VITEST = 'true';
  process.env.VMR_CA_DIR = root;
  return root;
}

function statement(overrides: Partial<CheckpointStatementV1> = {}): CheckpointStatementV1 {
  return {
    version: 1,
    seq: 1,
    windowStart: day(0),
    windowEnd: day(1),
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
    keyId: 'acp-test',
    keyFingerprint: 'b'.repeat(64),
    ...overrides,
  };
}

interface Pair {
  publicKeyB64: string;
  privateKeyB64: string;
  keyFingerprint: string;
}

function pair(): Pair {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const pub = publicKey.export({ format: 'jwk' }) as crypto.JsonWebKey;
  const priv = privateKey.export({ format: 'jwk' }) as crypto.JsonWebKey;
  const publicKeyB64 = String(pub.x);
  return {
    publicKeyB64,
    privateKeyB64: String(priv.d),
    keyFingerprint: crypto.createHash('sha256').update(Buffer.from(publicKeyB64, 'base64url')).digest('hex'),
  };
}

function keyring(active: Pair, retired?: Pair): AuditCheckpointKeyringV1 {
  const keys = [{
    version: 1 as const,
    keyId: 'acp-retired',
    ...retired!,
    status: 'retired' as const,
    retiredAt: '2026-11-21T00:00:00.000Z',
  }, {
    version: 1 as const,
    keyId: 'acp-active',
    ...active,
    status: 'active' as const,
    retiredAt: null,
  }];
  return { version: 1, activeKeyId: 'acp-active', keys: retired ? keys : keys.slice(1) };
}

function signatureWith(privateKeyB64: string, publicKeyB64: string, bytes: Uint8Array): string {
  const key = crypto.createPrivateKey({
    key: { kty: 'OKP', crv: 'Ed25519', x: publicKeyB64, d: privateKeyB64 } as crypto.JsonWebKey,
    format: 'jwk',
  });
  return `ed25519:${crypto.sign(null, Buffer.from(bytes), key).toString('base64url')}`;
}

describe('audit checkpoint statement v1', () => {
  it('emits the exact fixed-order UTF-8 JSON bytes with explicit nulls', () => {
    const value = statement({
      firstSeq: null,
      lastSeq: null,
      firstEventId: null,
      lastEventId: null,
      eventCount: 0,
      totalEvents: 0,
      head: 'genesis',
    });
    const expected = '{"version":1,"seq":1,"windowStart":"2026-11-22T00:00:00.000Z","windowEnd":"2026-11-23T00:00:00.000Z","prevHead":"genesis","head":"genesis","firstSeq":null,"lastSeq":null,"firstEventId":null,"lastEventId":null,"eventCount":0,"totalEvents":0,"chainVersion":"2","hashAlgorithm":"sha256","createdAt":"2026-11-23T00:00:01.000Z","keyId":"acp-test","keyFingerprint":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}';

    expect(CHECKPOINT_STATEMENT_V1_FIELDS).toEqual([
      'version', 'seq', 'windowStart', 'windowEnd', 'prevHead', 'head',
      'firstSeq', 'lastSeq', 'firstEventId', 'lastEventId', 'eventCount',
      'totalEvents', 'chainVersion', 'hashAlgorithm', 'createdAt', 'keyId', 'keyFingerprint',
    ]);
    expect(auditCheckpointCanonicalText(value)).toBe(expected);
    expect(auditCheckpointCanonicalBytes(value)).toEqual(Buffer.from(expected, 'utf8'));
  });

  it('null-fills omitted optionals instead of dropping their keys', () => {
    const input = statement({
      firstSeq: null,
      lastSeq: null,
      firstEventId: null,
      lastEventId: null,
      eventCount: 0,
      totalEvents: 0,
      head: 'genesis',
    });
    delete (input as Partial<CheckpointStatementV1>).firstSeq;
    delete (input as Partial<CheckpointStatementV1>).lastSeq;
    delete (input as Partial<CheckpointStatementV1>).firstEventId;
    delete (input as Partial<CheckpointStatementV1>).lastEventId;
    const canonical = canonicalCheckpointStatement(input);
    expect(canonical).toMatchObject({ firstSeq: null, lastSeq: null, firstEventId: null, lastEventId: null });
    expect(() => canonicalCheckpointStatement({ ...canonical, eventCount: 2, totalEvents: 2 })).toThrow();
  });

  it('rejects unsupported fields, non-UTC timestamps, and windows longer than 24h', () => {
    expect(() => canonicalCheckpointStatement({ ...statement(), extra: true } as any)).toThrow();
    expect(() => canonicalCheckpointStatement({ ...statement(), windowStart: '2026-11-22T01:00:00.000+01:00' })).toThrow();
    expect(() => canonicalCheckpointStatement({ ...statement(), windowEnd: day(2) })).toThrow();
    expect(() => canonicalCheckpointStatement({ ...statement(), createdAt: '2026-11-22T23:59:59.999Z' })).toThrow();
    expect(() => canonicalCheckpointStatement({
      ...statement(),
      firstSeq: 1,
      lastSeq: 1,
      firstEventId: 'evt-1',
      lastEventId: 'evt-2',
      eventCount: 1,
    })).toThrow();
  });

  it('carries the previous head and total through an empty segment', () => {
    const previous = statement({ seq: 4, totalEvents: 9, head: 'c'.repeat(64) });
    const sealed = composeCheckpointStatement({
      seq: 5,
      previous,
      windowStart: day(1),
      windowEnd: day(2),
      segment: { firstSeq: null, lastSeq: null, firstEventId: null, lastEventId: null, eventCount: 0, head: null },
      createdAt: '2026-11-24T00:00:01.000Z',
      keyId: previous.keyId,
      keyFingerprint: previous.keyFingerprint,
    });
    expect(sealed).toMatchObject({
      seq: 5,
      prevHead: 'c'.repeat(64),
      head: 'c'.repeat(64),
      firstSeq: null,
      lastSeq: null,
      eventCount: 0,
      totalEvents: 9,
    });
  });
});

describe('audit checkpoint window planner', () => {
  it('plans contiguous UTC windows no longer than 24h through the grace cutoff', () => {
    const previous = statement({ windowStart: day(0), windowEnd: day(1), createdAt: '2026-11-23T00:00:01.000Z' });
    const windows = planCheckpointWindows({ previous, now: '2026-11-25T12:00:00.000Z', graceMs: 60 * 60 * 1000 });
    expect(windows.map(({ seq, windowStart, windowEnd }) => ({ seq, windowStart, windowEnd }))).toEqual([
      { seq: 2, windowStart: day(1), windowEnd: day(2) },
      { seq: 3, windowStart: day(2), windowEnd: day(3) },
      { seq: 4, windowStart: day(3), windowEnd: '2026-11-25T11:00:00.000Z' },
    ]);
    for (const window of windows) {
      expect(Date.parse(window.windowEnd) - Date.parse(window.windowStart)).toBeLessThanOrEqual(AUDIT_CHECKPOINT_WINDOW_MS);
    }
  });

  it('yields no window inside the grace period', () => {
    const previous = statement({ windowStart: day(0), windowEnd: day(1), createdAt: '2026-11-23T00:00:01.000Z' });
    expect(planCheckpointWindows({ previous, now: '2026-11-23T00:30:00.000Z', graceMs: 60 * 60 * 1000 })).toEqual([]);
  });

  it('yields no window when the wall clock rolls back behind the last checkpoint', () => {
    const previous = statement({
      windowStart: day(0),
      windowEnd: day(1),
      createdAt: '2026-11-24T00:00:01.000Z',
    });
    expect(planCheckpointWindows({ previous, now: '2026-11-23T12:00:00.000Z', graceMs: 0 })).toEqual([]);
  });

  it('catches up three full days after downtime', () => {
    const previous = statement({ windowStart: day(0), windowEnd: day(1), createdAt: '2026-11-23T00:00:01.000Z' });
    const windows = planCheckpointWindows({ previous, now: day(4), graceMs: 0 });
    expect(windows).toHaveLength(3);
    expect(windows.map((window) => window.seq)).toEqual([2, 3, 4]);
    expect(windows[2].windowEnd).toBe(day(4));
  });

  it('keeps the ordinal after an empty window, using the cumulative total', () => {
    // A window with no events carries lastSeq = null but still seals everything
    // counted by totalEvents. Deriving the next ordinal from lastSeq would reset
    // it to 1 and disagree with the verifier, which carries the covered sequence.
    const previous = statement({
      windowStart: day(0),
      windowEnd: day(1),
      createdAt: '2026-11-23T00:00:01.000Z',
      firstSeq: null,
      lastSeq: null,
      eventCount: 0,
      totalEvents: 9,
    });
    const [window] = planCheckpointWindows({ previous, now: day(2), graceMs: 0 });
    expect(window).toMatchObject({ seq: 2, afterSeq: 9, totalEvents: 9, prevHead: previous.head });
  });

  it('refuses a negative grace and a window cap above 24h', () => {
    expect(() => planCheckpointWindows({ start: day(0), now: day(1), graceMs: -1 })).toThrow();
    expect(() => planCheckpointWindows({ start: day(0), now: day(1), maxWindowMs: AUDIT_CHECKPOINT_WINDOW_MS + 1 })).toThrow();
  });
});

describe('dedicated audit-checkpoint Ed25519 keyring', () => {
  it('creates once only under Vitest with an explicit VMR_CA_DIR and reuses it', () => {
    const root = testTrustRoot();
    const first = ensureAuditCheckpointKeyring(root);
    const file = path.join(root, 'audit-checkpoint.ed25519.json');
    const before = fs.readFileSync(file, 'utf8');
    const second = ensureAuditCheckpointKeyring(root);

    expect(second.activeKeyId).toBe(first.activeKeyId);
    expect(fs.readFileSync(file, 'utf8')).toBe(before);
    expect(loadAuditCheckpointKeyring(root)).toEqual(first);
    expect(first.keys).toHaveLength(1);
    expect(first.keys[0]).toMatchObject({ status: 'active', retiredAt: null });
  });

  it('refuses creation outside Vitest or without an explicit matching VMR_CA_DIR', () => {
    const root = disposableRoot();
    process.env.NODE_ENV = 'test';
    process.env.VITEST = 'true';
    delete process.env.VMR_CA_DIR;
    expect(() => ensureAuditCheckpointKeyring(root)).toThrow();

    process.env.VMR_CA_DIR = root;
    process.env.NODE_ENV = 'production';
    expect(() => ensureAuditCheckpointKeyring(root)).toThrow();
    expect(fs.existsSync(path.join(root, 'audit-checkpoint.ed25519.json'))).toBe(false);
  });

  it('does not add the checkpoint key to the mandatory boot trio', () => {
    const root = testTrustRoot();
    getOrCreateCa();
    getOrCreateSigningKey();
    const file = path.join(root, 'audit-checkpoint.ed25519.json');
    expect(fs.existsSync(file)).toBe(false);
    expect(() => loadTrustMaterial(root)).not.toThrow();
    ensureAuditCheckpointKeyring(root);
    expect(() => loadTrustMaterial(root)).not.toThrow();
  });

  it('signs with the active key and verifies exact bytes by key id and fingerprint', () => {
    const root = testTrustRoot();
    const ring = ensureAuditCheckpointKeyring(root);
    const bytes = auditCheckpointCanonicalBytes(statement({ keyId: ring.activeKeyId, keyFingerprint: ring.keys[0].keyFingerprint }));
    const signed = signAuditCheckpointBytes(bytes, root);

    expect(signed.keyId).toBe(ring.activeKeyId);
    expect(signed.keyFingerprint).toBe(ring.keys[0].keyFingerprint);
    expect(verifyAuditCheckpointBytes(bytes, signed.signature, signed.keyId, signed.keyFingerprint, root)).toBe(true);
    expect(verifyAuditCheckpointBytes(Buffer.from('changed'), signed.signature, signed.keyId, signed.keyFingerprint, root)).toBe(false);
    expect(verifyAuditCheckpointBytes(bytes, signed.signature, signed.keyId, '0'.repeat(64), root)).toBe(false);
  });

  it('verifies a retired key, but refuses an unknown key and a wrong-key signature', () => {
    const root = testTrustRoot();
    const retired = pair();
    const active = pair();
    const ring = keyring(active, retired);
    ring.keys[0].privateKeyB64 = null;
    fs.writeFileSync(path.join(root, 'audit-checkpoint.ed25519.json'), JSON.stringify(ring), 'utf8');
    const bytes = Buffer.from('historical checkpoint bytes');
    const retiredSignature = signatureWith(retired.privateKeyB64, retired.publicKeyB64, bytes);

    expect(loadAuditCheckpointKeyring(root).keys[0].privateKeyB64).toBeNull();
    expect(verifyAuditCheckpointBytes(bytes, retiredSignature, 'acp-retired', retired.keyFingerprint, root)).toBe(true);
    expect(verifyAuditCheckpointBytes(bytes, retiredSignature, 'acp-missing', retired.keyFingerprint, root)).toBe(false);
    const activeSigned = signAuditCheckpointBytes(bytes, root);
    expect(verifyAuditCheckpointBytes(bytes, activeSigned.signature, 'acp-retired', retired.keyFingerprint, root)).toBe(false);
    expect(auditCheckpointKeyFingerprint(active.publicKeyB64)).toBe(active.keyFingerprint);
  });

  it('refuses a malformed keyring rather than replacing it', () => {
    const root = testTrustRoot();
    const file = path.join(root, 'audit-checkpoint.ed25519.json');
    fs.writeFileSync(file, '{broken', 'utf8');
    expect(() => ensureAuditCheckpointKeyring(root)).toThrow(/TRUST_MATERIAL_MALFORMED/);
    expect(fs.readFileSync(file, 'utf8')).toBe('{broken');
  });

  it('normalizes malformed public-key material to TRUST_MATERIAL_MALFORMED', () => {
    const root = testTrustRoot();
    const ring = ensureAuditCheckpointKeyring(root);
    ring.keys[0].publicKeyB64 = 'not-an-ed25519-key';
    fs.writeFileSync(path.join(root, 'audit-checkpoint.ed25519.json'), JSON.stringify(ring), 'utf8');
    expect(() => loadAuditCheckpointKeyring(root)).toThrow(/TRUST_MATERIAL_MALFORMED/);
  });
});
