import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import crypto from 'node:crypto';
import {
  SecretOpeningError,
  envelopeKeyId,
  isEnvelope,
  loadVaultKeyRing,
  openEnvelope,
  rewrap,
  sealEnvelope,
  type SecretOpeningErrorCode,
  type VaultKeyRing,
} from './secret-box.js';
import {
  clearVaultCache,
  deleteSecret,
  getSecret,
  isVaultConfigured,
  open,
  rewrapAllSecrets,
  seal,
  setSecret,
  __setVaultStoreForTests,
} from './vault.js';

const KEY_1 = '11'.repeat(32);
const KEY_2 = '22'.repeat(32);
const KEY_3 = '33'.repeat(32);
const PRODUCTION_KEY_1 = crypto.randomBytes(32).toString('hex');
const PRODUCTION_KEY_2 = crypto.randomBytes(32).toString('hex');
const PLAINTEXT = 'integration-secret-that-must-never-appear-in-an-error';

const fakeDb = vi.hoisted(() => {
  const state = {
    rows: new Map<string, string>(),
    available: true,
    beforeUpdate: null as null | ((key: string) => void),
    failUpdate: null as null | string,
    failUpsert: null as null | string,
    failFind: null as null | string,
    beforeUpsert: null as null | (() => Promise<void> | void),
    beforeFind: null as null | ((key: string) => Promise<void> | void),
  };
  return {
    state,
    findMany: async () => [...state.rows].map(([key, value]) => ({ key, value })),
    findUnique: async ({ where }: { where: { key: string } }) => {
      if (state.failFind === where.key) throw new Error('injected find failure');
      const value = state.rows.get(where.key);
      const snapshot = value === undefined ? null : { key: where.key, value };
      await state.beforeFind?.(where.key);
      return snapshot;
    },
    upsert: async ({ create, update }: { create: { key: string; value: string }; update: { value: string } }) => {
      await state.beforeUpsert?.();
      if (state.failUpsert === create.key) throw new Error('injected upsert failure');
      state.rows.set(create.key, update.value);
      return { key: create.key, value: update.value };
    },
    updateMany: async ({ where, data }: { where: { key: string; value: string }; data: { value: string } }) => {
      if (state.failUpdate === where.key) throw new Error('injected update failure');
      state.beforeUpdate?.(where.key);
      if (state.rows.get(where.key) !== where.value) return { count: 0 };
      state.rows.set(where.key, data.value);
      return { count: 1 };
    },
    deleteMany: async ({ where }: { where: { key: string } }) => ({
      count: state.rows.delete(where.key) ? 1 : 0,
    }),
  };
});

const fakeRedis = vi.hoisted(() => {
  const values = new Map<string, string>();
  const failures = {
    setex: null as null | string,
    del: null as null | string,
    scan: false,
  };
  return {
    values,
    failures,
    available: true,
    get: async (key: string) => values.get(key) ?? null,
    setex: async (key: string, _ttl: number, value: string) => {
      if (failures.setex === key) throw new Error('injected Redis SETEX failure');
      values.set(key, value);
      return 'OK';
    },
    del: async (...keys: string[]) => {
      if (failures.del && keys.includes(failures.del)) throw new Error('injected Redis DEL failure');
      let count = 0;
      for (const key of keys) if (values.delete(key)) count += 1;
      return count;
    },
    scan: async (_cursor: string, _match: string, _count: number) => {
      if (failures.scan) throw new Error('injected Redis SCAN failure');
      return ['0', [...values.keys()]];
    },
  };
});

vi.mock('./redis-shared.js', () => ({
  getSharedRedis: async () => fakeRedis.available ? fakeRedis : null,
}));

const MANAGED_ENV = [
  'NODE_ENV',
  'VAULT_KEYS',
  'VAULT_ACTIVE_KEY_ID',
  'VAULT_MASTER_KEY',
  'JWT_SECRET',
  'DATABASE_URL',
  'REDIS_URL',
  'INTEGRATION_VAULT_FAIL_CLOSED',
  'INTEGRATION_VAULT_MISSING',
  'INTEGRATION_VAULT_DB_UNAVAILABLE',
  'INTEGRATION_VAULT_DB_READ_FAILED',
] as const;
const savedEnv = new Map(MANAGED_ENV.map((key) => [key, process.env[key]]));

beforeEach(async () => {
  for (const key of MANAGED_ENV) delete process.env[key];
  process.env.NODE_ENV = 'test';
  process.env.DATABASE_URL = 'file:./test.db';
  process.env.VAULT_KEYS = `1:${KEY_1},2:${KEY_2}`;
  process.env.VAULT_ACTIVE_KEY_ID = '1';
  __setVaultStoreForTests({
    available: async () => fakeDb.state.available,
    db: {
      secretVault: fakeDb,
      aiCredential: { findMany: async () => [] },
      // Rotation also walks sealed thread titles/messages; the double returns
      // no rows so the keyset assertions below stay about SecretVault.
      aiThread: { findMany: async () => [] },
      aiThreadMessage: { findMany: async () => [] },
    },
  });
  fakeDb.state.rows.clear();
  fakeDb.state.available = true;
  fakeDb.state.beforeUpdate = null;
  fakeDb.state.failUpdate = null;
  fakeDb.state.failUpsert = null;
  fakeDb.state.failFind = null;
  fakeDb.state.beforeUpsert = null;
  fakeDb.state.beforeFind = null;
  fakeRedis.values.clear();
  fakeRedis.failures.setex = null;
  fakeRedis.failures.del = null;
  fakeRedis.failures.scan = false;
  fakeRedis.available = true;
  await clearVaultCache();
});

afterEach(async () => {
  __setVaultStoreForTests(null);
  for (const key of MANAGED_ENV) {
    const value = savedEnv.get(key);
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
  fakeDb.state.rows.clear();
  fakeDb.state.available = true;
  fakeDb.state.beforeUpdate = null;
  fakeDb.state.failUpdate = null;
  fakeDb.state.failUpsert = null;
  fakeDb.state.failFind = null;
  fakeDb.state.beforeUpsert = null;
  fakeDb.state.beforeFind = null;
  fakeRedis.values.clear();
  fakeRedis.failures.setex = null;
  fakeRedis.failures.del = null;
  fakeRedis.failures.scan = false;
  fakeRedis.available = true;
  await clearVaultCache();
});

function ring(activeKeyId = '1', entries: Array<[string, string]> = [['1', KEY_1], ['2', KEY_2]]): VaultKeyRing {
  return {
    activeKeyId,
    keys: new Map(entries.map(([id, hex]) => [id, Buffer.from(hex, 'hex')])),
  };
}

function decodeEnvelope(envelope: string) {
  const [version, kid, payload, wrapped] = envelope.split('.');
  const [payloadIv, payloadCiphertext, payloadTag] = payload.split('/');
  const [wrappedIv, wrappedCiphertext, wrappedTag] = wrapped.split('/');
  return { version, kid, payloadIv, payloadCiphertext, payloadTag, wrappedIv, wrappedCiphertext, wrappedTag };
}

function flipHex(hex: string): string {
  return `${hex[0] === '0' ? '1' : '0'}${hex.slice(1)}`;
}

function unwrapDek(envelope: string, keyHex: string, kid: string): Buffer {
  const decoded = decodeEnvelope(envelope);
  const decipher = crypto.createDecipheriv('aes-256-gcm', Buffer.from(keyHex, 'hex'), Buffer.from(decoded.wrappedIv, 'hex'));
  decipher.setAAD(Buffer.from(`vmr:secret-box:v2:dek:${kid}`, 'utf8'));
  decipher.setAuthTag(Buffer.from(decoded.wrappedTag, 'hex'));
  return Buffer.concat([decipher.update(Buffer.from(decoded.wrappedCiphertext, 'hex')), decipher.final()]);
}

function decryptPayloadIndependently(envelope: string, dek: Buffer, keyName: string): string {
  const decoded = decodeEnvelope(envelope);
  const decipher = crypto.createDecipheriv('aes-256-gcm', dek, Buffer.from(decoded.payloadIv, 'hex'));
  decipher.setAAD(Buffer.from(`vmr:secret-box:v2:payload:${keyName}`, 'utf8'));
  decipher.setAuthTag(Buffer.from(decoded.payloadTag, 'hex'));
  return Buffer.concat([decipher.update(Buffer.from(decoded.payloadCiphertext, 'hex')), decipher.final()]).toString('utf8');
}

function legacyCiphertext(plaintext: string, keyHex = KEY_1): string {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', Buffer.from(keyHex, 'hex'), iv);
  const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  return `${iv.toString('hex')}:${ciphertext.toString('hex')}:${cipher.getAuthTag().toString('hex')}`;
}

function expectOpeningError<T>(run: () => T, code: SecretOpeningErrorCode, plaintext = PLAINTEXT, ciphertext?: string): void {
  let caught: unknown;
  try {
    run();
  } catch (error) {
    caught = error;
  }
  expect(caught).toBeInstanceOf(SecretOpeningError);
  expect((caught as SecretOpeningError).code).toBe(code);
  expect(String(caught)).not.toContain(plaintext);
  expect(JSON.stringify(caught)).not.toContain(plaintext);
  if (ciphertext !== undefined) {
    expect(String(caught)).not.toContain(ciphertext);
    expect(JSON.stringify(caught)).not.toContain(ciphertext);
  }
}

async function expectOpeningErrorAsync(run: () => Promise<unknown>, code: SecretOpeningErrorCode, plaintext = PLAINTEXT, ciphertext?: string): Promise<void> {
  let caught: unknown;
  try {
    await run();
  } catch (error) {
    caught = error;
  }
  expect(caught).toBeInstanceOf(SecretOpeningError);
  expect((caught as SecretOpeningError).code).toBe(code);
  expect(String(caught)).not.toContain(plaintext);
  expect(JSON.stringify(caught)).not.toContain(plaintext);
  if (ciphertext !== undefined) {
    expect(String(caught)).not.toContain(ciphertext);
    expect(JSON.stringify(caught)).not.toContain(ciphertext);
  }
}

describe('secret-box — v2 envelope contract', () => {
  it('round-trips the exact v2.<kid>.<payload>.<wrapped-DEK> shape', () => {
    const envelope = sealEnvelope(PLAINTEXT, 'integration:jira', ring());

    expect(envelope).toMatch(/^v2\.1\.[0-9a-f]{24}\/[0-9a-f]+\/[0-9a-f]{32}\.[0-9a-f]{24}\/[0-9a-f]{64}\/[0-9a-f]{32}$/);
    expect(envelope).not.toContain(PLAINTEXT);
    expect(isEnvelope(envelope)).toBe(true);
    expect(envelopeKeyId(envelope)).toBe('1');
    expect(openEnvelope(envelope, 'integration:jira', ring())).toBe(PLAINTEXT);
  });

  it.each(['', 'unicode: café — 東京 🔐'])('round-trips empty and Unicode plaintext', (plaintext) => {
    const envelope = sealEnvelope(plaintext, 'integration:unicode', ring());
    expect(openEnvelope(envelope, 'integration:unicode', ring())).toBe(plaintext);
  });

  it('generates a fresh random DEK for every seal, even for identical plaintext and context', () => {
    const first = sealEnvelope(PLAINTEXT, 'integration:jira', ring());
    const second = sealEnvelope(PLAINTEXT, 'integration:jira', ring());

    expect(first).not.toBe(second);
    const firstDek = unwrapDek(first, KEY_1, '1');
    const secondDek = unwrapDek(second, KEY_1, '1');
    expect(firstDek).toHaveLength(32);
    expect(secondDek).toHaveLength(32);
    expect(firstDek.equals(secondDek)).toBe(false);
    expect(decryptPayloadIndependently(first, firstDek, 'integration:jira')).toBe(PLAINTEXT);

    const firstParts = decodeEnvelope(first);
    const secondParts = decodeEnvelope(second);
    expect(firstParts.payloadIv).not.toBe(secondParts.payloadIv);
    expect(firstParts.wrappedIv).not.toBe(secondParts.wrappedIv);
  });

  it('rejects tampering in every envelope part, with a live positive control', () => {
    const original = sealEnvelope(PLAINTEXT, 'integration:jira', ring());
    expect(openEnvelope(original, 'integration:jira', ring())).toBe(PLAINTEXT);
    expect(isEnvelope(original)).toBe(true);
    expect(envelopeKeyId(original)).toBe('1');

    const d = decodeEnvelope(original);
    const mutations: Array<[string, string, SecretOpeningErrorCode]> = [
      ['version', ['v3', d.kid, `${d.payloadIv}/${d.payloadCiphertext}/${d.payloadTag}`, `${d.wrappedIv}/${d.wrappedCiphertext}/${d.wrappedTag}`].join('.'), 'MALFORMED'],
      ['missing segment', ['v2', d.kid, `${d.payloadIv}/${d.payloadCiphertext}/${d.payloadTag}`].join('.'), 'MALFORMED'],
      ['extra segment', `${original}.extra`, 'MALFORMED'],
      ['empty kid', original.replace('v2.1.', 'v2..'), 'MALFORMED'],
      ['unknown kid', original.replace('v2.1.', 'v2.9.'), 'UNKNOWN_KEY_ID'],
      ['unknown kid with malformed payload', `v2.9.bad/00/00.${d.wrappedIv}/${d.wrappedCiphertext}/${d.wrappedTag}`, 'MALFORMED'],
      ['payload iv', ['v2', d.kid, `${flipHex(d.payloadIv)}/${d.payloadCiphertext}/${d.payloadTag}`, `${d.wrappedIv}/${d.wrappedCiphertext}/${d.wrappedTag}`].join('.'), 'TAMPERED'],
      ['payload ciphertext', ['v2', d.kid, `${d.payloadIv}/${flipHex(d.payloadCiphertext)}/${d.payloadTag}`, `${d.wrappedIv}/${d.wrappedCiphertext}/${d.wrappedTag}`].join('.'), 'TAMPERED'],
      ['payload tag', ['v2', d.kid, `${d.payloadIv}/${d.payloadCiphertext}/${flipHex(d.payloadTag)}`, `${d.wrappedIv}/${d.wrappedCiphertext}/${d.wrappedTag}`].join('.'), 'TAMPERED'],
      ['wrapped-DEK iv', ['v2', d.kid, `${d.payloadIv}/${d.payloadCiphertext}/${d.payloadTag}`, `${flipHex(d.wrappedIv)}/${d.wrappedCiphertext}/${d.wrappedTag}`].join('.'), 'TAMPERED'],
      ['wrapped-DEK ciphertext', ['v2', d.kid, `${d.payloadIv}/${d.payloadCiphertext}/${d.payloadTag}`, `${d.wrappedIv}/${flipHex(d.wrappedCiphertext)}/${d.wrappedTag}`].join('.'), 'TAMPERED'],
      ['wrapped-DEK tag', ['v2', d.kid, `${d.payloadIv}/${d.payloadCiphertext}/${d.payloadTag}`, `${d.wrappedIv}/${d.wrappedCiphertext}/${flipHex(d.wrappedTag)}`].join('.'), 'TAMPERED'],
      ['short payload iv', ['v2', d.kid, `${d.payloadIv.slice(2)}/${d.payloadCiphertext}/${d.payloadTag}`, `${d.wrappedIv}/${d.wrappedCiphertext}/${d.wrappedTag}`].join('.'), 'MALFORMED'],
      ['short payload tag', ['v2', d.kid, `${d.payloadIv}/${d.payloadCiphertext}/${d.payloadTag.slice(2)}`, `${d.wrappedIv}/${d.wrappedCiphertext}/${d.wrappedTag}`].join('.'), 'MALFORMED'],
      ['short wrapped DEK', ['v2', d.kid, `${d.payloadIv}/${d.payloadCiphertext}/${d.payloadTag}`, `${d.wrappedIv}/${d.wrappedCiphertext.slice(2)}/${d.wrappedTag}`].join('.'), 'MALFORMED'],
      ['short wrapped iv', ['v2', d.kid, `${d.payloadIv}/${d.payloadCiphertext}/${d.payloadTag}`, `${d.wrappedIv.slice(2)}/${d.wrappedCiphertext}/${d.wrappedTag}`].join('.'), 'MALFORMED'],
      ['short wrapped tag', ['v2', d.kid, `${d.payloadIv}/${d.payloadCiphertext}/${d.payloadTag}`, `${d.wrappedIv}/${d.wrappedCiphertext}/${d.wrappedTag.slice(2)}`].join('.'), 'MALFORMED'],
      ['non-hex payload', ['v2', d.kid, `${d.payloadIv}/g${d.payloadCiphertext.slice(1)}/${d.payloadTag}`, `${d.wrappedIv}/${d.wrappedCiphertext}/${d.wrappedTag}`].join('.'), 'MALFORMED'],
      ['non-hex wrapped DEK', ['v2', d.kid, `${d.payloadIv}/${d.payloadCiphertext}/${d.payloadTag}`, `${d.wrappedIv}/g${d.wrappedCiphertext.slice(1)}/${d.wrappedTag}`].join('.'), 'MALFORMED'],
    ];

    for (const [label, mutated, code] of mutations) {
      expectOpeningError(() => openEnvelope(mutated, 'integration:jira', ring()), code, PLAINTEXT, mutated);
      expect(isEnvelope(mutated), `${label}: only structural corruption is detectable without opening`).toBe(code !== 'MALFORMED');
      if (code === 'MALFORMED') {
        expect(() => envelopeKeyId(mutated), `${label}: malformed input has no readable kid`).toThrow(SecretOpeningError);
      }
      expect(openEnvelope(original, 'integration:jira', ring()), `${label}: the positive control must still open`).toBe(PLAINTEXT);
    }
  });

  it('binds payload authentication to the SecretVault key name', () => {
    const envelope = sealEnvelope(PLAINTEXT, 'integration:jira', ring());

    expect(openEnvelope(envelope, 'integration:jira', ring())).toBe(PLAINTEXT);
    expectOpeningError(() => openEnvelope(envelope, 'integration:servicenow', ring()), 'TAMPERED', PLAINTEXT, envelope);
    expect(openEnvelope(envelope, 'integration:jira', ring())).toBe(PLAINTEXT);
  });

  it('binds DEK-wrap authentication to the kid even when both ring keys have identical bytes', () => {
    const sameBytes = ring('1', [['1', KEY_1], ['2', KEY_1]]);
    const original = sealEnvelope(PLAINTEXT, 'integration:jira', sameBytes);
    const relocated = original.replace('v2.1.', 'v2.2.');

    expect(openEnvelope(original, 'integration:jira', sameBytes)).toBe(PLAINTEXT);
    expect(envelopeKeyId(relocated)).toBe('2');
    expectOpeningError(() => openEnvelope(relocated, 'integration:jira', sameBytes), 'TAMPERED', PLAINTEXT, relocated);
    expect(openEnvelope(original, 'integration:jira', sameBytes)).toBe(PLAINTEXT);
  });

  it('rewraps an old-kid envelope under the active kid and leaves an active envelope byte-identical', () => {
    const oldRing = ring('1');
    const newRing = ring('2');
    const original = sealEnvelope(PLAINTEXT, 'integration:jira', oldRing);

    const rotated = rewrap(original, 'integration:jira', newRing);
    expect(rotated.rewrapped).toBe(true);
    expect(rotated.keyId).toBe('2');
    expect(rotated.ciphertext).not.toBe(original);
    expect(envelopeKeyId(rotated.ciphertext)).toBe('2');
    expect(openEnvelope(rotated.ciphertext, 'integration:jira', newRing)).toBe(PLAINTEXT);
    expect(openEnvelope(original, 'integration:jira', oldRing)).toBe(PLAINTEXT);

    const alreadyActive = rewrap(rotated.ciphertext, 'integration:jira', newRing);
    expect(alreadyActive).toEqual({ ciphertext: rotated.ciphertext, keyId: '2', rewrapped: false });
    expect(openEnvelope(alreadyActive.ciphertext, 'integration:jira', newRing)).toBe(PLAINTEXT);
    const activeParts = decodeEnvelope(rotated.ciphertext);
    const tamperedActive = `v2.2.${activeParts.payloadIv}/${activeParts.payloadCiphertext}/${flipHex(activeParts.payloadTag)}.${activeParts.wrappedIv}/${activeParts.wrappedCiphertext}/${activeParts.wrappedTag}`;
    expectOpeningError(() => rewrap(tamperedActive, 'integration:jira', newRing), 'TAMPERED');
    expectOpeningError(() => rewrap(original.replace('v2.1.', 'v2.9.'), 'integration:jira', newRing), 'UNKNOWN_KEY_ID');
  });
});

describe('secret-box — versioned key ring', () => {
  it('parses a whitespace-tolerant ring and selects the configured active key', () => {
    const parsed = loadVaultKeyRing({
      NODE_ENV: 'production',
      VAULT_KEYS: ` 1:${PRODUCTION_KEY_1.toUpperCase()} , 2:${PRODUCTION_KEY_2} `,
      VAULT_ACTIVE_KEY_ID: '2',
    });

    expect(parsed.activeKeyId).toBe('2');
    expect(parsed.keys.get('1')).toEqual(Buffer.from(PRODUCTION_KEY_1, 'hex'));
    expect(parsed.keys.get('2')).toEqual(Buffer.from(PRODUCTION_KEY_2, 'hex'));
  });

  it('maps a legacy 64-hex VAULT_MASTER_KEY to kid 1 byte-identically', () => {
    const parsed = loadVaultKeyRing({ NODE_ENV: 'production', VAULT_MASTER_KEY: PRODUCTION_KEY_1.toUpperCase() });
    expect(parsed.activeKeyId).toBe('1');
    expect(parsed.keys.get('1')).toEqual(Buffer.from(PRODUCTION_KEY_1, 'hex'));

    const envelope = sealEnvelope(PLAINTEXT, 'legacy', parsed);
    expect(unwrapDek(envelope, PRODUCTION_KEY_1, '1')).toHaveLength(32);
    expect(openEnvelope(envelope, 'legacy', parsed)).toBe(PLAINTEXT);
  });

  it('preserves the legacy raw-string SHA-256 derivation outside the 64-hex form', () => {
    const raw = 'legacy raw lab key';
    const parsed = loadVaultKeyRing({ NODE_ENV: 'development', VAULT_MASTER_KEY: raw });
    expect(parsed.keys.get('1')).toEqual(crypto.createHash('sha256').update(raw).digest());
  });

  it('preserves the development JWT_SECRET fallback and refuses it in production', () => {
    const dev = loadVaultKeyRing({ NODE_ENV: 'development', JWT_SECRET: 'lab-jwt-secret' });
    expect(dev.keys.get('1')).toEqual(crypto.createHash('sha256').update('lab-jwt-secret').digest());
    expect(() => loadVaultKeyRing({ NODE_ENV: 'production', JWT_SECRET: 'lab-jwt-secret' }))
      .toThrow(/VAULT_MASTER_KEY is required in production/);
  });

  it.each([1, 2])('checks production placeholders on ring entry %s, not only the active entry', (placeholderId) => {
    const entries = placeholderId === 1
      ? `1:change_me_generate_with_openssl_rand_hex_32,2:${PRODUCTION_KEY_2}`
      : `1:${PRODUCTION_KEY_1},2:change_me_generate_with_openssl_rand_hex_32`;

    expect(() => loadVaultKeyRing({ NODE_ENV: 'production', VAULT_KEYS: entries, VAULT_ACTIVE_KEY_ID: '2' }))
      .toThrow(/placeholder/i);
    expect(() => loadVaultKeyRing({ NODE_ENV: 'production', VAULT_KEYS: `1:${PRODUCTION_KEY_1},2:${PRODUCTION_KEY_2}`, VAULT_ACTIVE_KEY_ID: '2' }))
      .not.toThrow();
  });

  it.each(['00', '11', 'a5', 'ff'])('rejects a production ring entry made from repeated byte %s without echoing it', (byte) => {
    const lowEntropy = byte.repeat(32);
    let caught: unknown;
    try {
      loadVaultKeyRing({
        NODE_ENV: 'production',
        VAULT_KEYS: `1:${PRODUCTION_KEY_1},2:${lowEntropy}`,
        VAULT_ACTIVE_KEY_ID: '1',
        VAULT_MASTER_KEY: PRODUCTION_KEY_2,
      });
    } catch (error) {
      caught = error;
    }

    expect(caught).toBeInstanceOf(Error);
    expect(String(caught)).toMatch(/low-entropy/i);
    expect(String(caught)).not.toContain(lowEntropy);
    expect(() => loadVaultKeyRing({
      NODE_ENV: 'production',
      VAULT_KEYS: `1:${PRODUCTION_KEY_1},2:${PRODUCTION_KEY_2}`,
      VAULT_ACTIVE_KEY_ID: '1',
    })).not.toThrow();
    expect(() => loadVaultKeyRing({
      NODE_ENV: 'development',
      VAULT_KEYS: `1:${lowEntropy}`,
      VAULT_ACTIVE_KEY_ID: '1',
    }), 'the lab-only ring contract remains permissive').not.toThrow();
  });

  it.each(['00'.repeat(32), 'z'.repeat(64)])('rejects obvious low-entropy production legacy key material', (material) => {
    let caught: unknown;
    try {
      loadVaultKeyRing({ NODE_ENV: 'production', VAULT_MASTER_KEY: material });
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(Error);
    expect(String(caught)).toMatch(/low-entropy/i);
    expect(String(caught)).not.toContain(material);
    expect(() => loadVaultKeyRing({ NODE_ENV: 'production', VAULT_MASTER_KEY: 'legacy-strong-random-material-2026-11-26' })).not.toThrow();
  });

  it('treats VAULT_KEYS as authoritative so a stale legacy placeholder cannot block ring cutover', () => {
    const parsed = loadVaultKeyRing({
      NODE_ENV: 'production',
      VAULT_KEYS: `1:${PRODUCTION_KEY_1},2:${PRODUCTION_KEY_2}`,
      VAULT_ACTIVE_KEY_ID: '2',
      VAULT_MASTER_KEY: 'change_me_generate_with_openssl_rand_hex_32',
    });
    expect(parsed.activeKeyId).toBe('2');
    expect(parsed.keys.get('1')).toEqual(Buffer.from(PRODUCTION_KEY_1, 'hex'));
  });

  it.each([
    ['missing active id', { VAULT_KEYS: `1:${KEY_1}` }],
    ['unknown active id', { VAULT_KEYS: `1:${KEY_1}`, VAULT_ACTIVE_KEY_ID: '2' }],
    ['duplicate id', { VAULT_KEYS: `1:${KEY_1},1:${KEY_2}`, VAULT_ACTIVE_KEY_ID: '1' }],
    ['empty entry', { VAULT_KEYS: `1:${KEY_1},`, VAULT_ACTIVE_KEY_ID: '1' }],
    ['missing colon', { VAULT_KEYS: `1${KEY_1}`, VAULT_ACTIVE_KEY_ID: '1' }],
    ['invalid id', { VAULT_KEYS: `1.bad:${KEY_1}`, VAULT_ACTIVE_KEY_ID: '1.bad' }],
    ['short key', { VAULT_KEYS: `1:${KEY_1.slice(2)}`, VAULT_ACTIVE_KEY_ID: '1' }],
    ['non-hex key', { VAULT_KEYS: `1:${'g'.repeat(64)}`, VAULT_ACTIVE_KEY_ID: '1' }],
    ['active id without a ring', { VAULT_ACTIVE_KEY_ID: '2' }],
  ])('refuses %s without echoing key material', (_label, env) => {
    let caught: unknown;
    try {
      loadVaultKeyRing({ NODE_ENV: 'development', ...env });
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(Error);
    expect(String(caught)).not.toContain(KEY_1);
    expect(String(caught)).not.toContain(KEY_2);
    expect(() => loadVaultKeyRing({ NODE_ENV: 'development', VAULT_KEYS: `1:${KEY_1}`, VAULT_ACTIVE_KEY_ID: '1' }))
      .not.toThrow();
  });
});

describe('vault — v2 and legacy compatibility', () => {
  it('keeps the existing one-argument seal/open API working with a stable default context', async () => {
    const envelope = await seal(PLAINTEXT);
    expect(isEnvelope(envelope)).toBe(true);
    expect(await open(envelope)).toBe(PLAINTEXT);
  });

  it('carries the supplied key name as payload AAD', async () => {
    const envelope = await seal(PLAINTEXT, 'integration:jira');
    expect(await open(envelope, 'integration:jira')).toBe(PLAINTEXT);
    await expect(open(envelope, 'integration:servicenow')).rejects.toMatchObject({ code: 'TAMPERED' });
    expect(await open(envelope, 'integration:jira')).toBe(PLAINTEXT);
  });

  it('opens legacy iv:ciphertext:tag rows under kid 1 without inventing AAD they never had', async () => {
    const legacy = legacyCiphertext(PLAINTEXT);
    expect(legacy.split(':')).toHaveLength(3);
    expect(await open(legacy, 'integration:jira')).toBe(PLAINTEXT);
    expect(await open(legacy, 'a-different-row-key')).toBe(PLAINTEXT);
  });

  it('reports malformed and tampered legacy rows through the typed opening error', async () => {
    const legacy = legacyCiphertext(PLAINTEXT);
    const [iv, ciphertext, tag] = legacy.split(':');
    expect(await open(legacy)).toBe(PLAINTEXT);
    const malformed = `${iv}:${ciphertext}`;
    const tamperedIv = `${flipHex(iv)}:${ciphertext}:${tag}`;
    const tamperedCiphertext = `${iv}:${flipHex(ciphertext)}:${tag}`;
    const tamperedTag = `${iv}:${ciphertext}:${flipHex(tag)}`;
    await expectOpeningErrorAsync(() => open(malformed), 'MALFORMED', PLAINTEXT, malformed);
    await expectOpeningErrorAsync(() => open(tamperedIv), 'TAMPERED', PLAINTEXT, tamperedIv);
    await expectOpeningErrorAsync(() => open(tamperedCiphertext), 'TAMPERED', PLAINTEXT, tamperedCiphertext);
    await expectOpeningErrorAsync(() => open(tamperedTag), 'TAMPERED', PLAINTEXT, tamperedTag);
    expect(await open(legacy)).toBe(PLAINTEXT);
  });

  it('reports UNKNOWN_KEY_ID for a legacy row when kid 1 is absent from the ring', async () => {
    const legacy = legacyCiphertext(PLAINTEXT);
    expect(await open(legacy), 'positive control: kid 1 is present before removal').toBe(PLAINTEXT);
    process.env.VAULT_KEYS = `2:${KEY_2}`;
    process.env.VAULT_ACTIVE_KEY_ID = '2';
    await expectOpeningErrorAsync(() => open(legacy), 'UNKNOWN_KEY_ID', PLAINTEXT, legacy);
  });

  it('binds setSecret ciphertext to the actual SecretVault key and clears a requested cache entry', async () => {
    await setSecret('integration:jira', PLAINTEXT);
    const stored = fakeDb.state.rows.get('integration:jira');
    expect(stored).toBeDefined();
    expect(isEnvelope(stored!)).toBe(true);
    expectOpeningError(() => openEnvelope(stored!, 'integration:servicenow', ring()), 'TAMPERED');
    expect(openEnvelope(stored!, 'integration:jira', ring())).toBe(PLAINTEXT);
    expect(await getSecret('integration:jira')).toBe(PLAINTEXT);

    fakeDb.state.rows.delete('integration:jira');
    expect(await getSecret('integration:jira'), 'positive control: the plaintext cache is live').toBe(PLAINTEXT);
    await clearVaultCache('integration:jira');
    expect(fakeRedis.values.has('vmr:vault:integration:jira')).toBe(false);
    expect(await getSecret('integration:jira')).toBeNull();
  });

  it.each([
    ['malformed', 'MALFORMED', (_envelope: string): string => 'not-a-vault-ciphertext'],
    ['tampered', 'TAMPERED', (envelope: string): string => {
      const d = decodeEnvelope(envelope);
      return `v2.${d.kid}.${d.payloadIv}/${d.payloadCiphertext}/${flipHex(d.payloadTag)}.${d.wrappedIv}/${d.wrappedCiphertext}/${d.wrappedTag}`;
    }],
    ['unknown-key', 'UNKNOWN_KEY_ID', (envelope: string): string => envelope.replace('v2.1.', 'v2.9.')],
  ] as const)('fails closed for a persisted %s row instead of returning or caching the env fallback', async (_label, code, corrupt) => {
    const key = 'INTEGRATION_VAULT_FAIL_CLOSED';
    const valid = await seal(PLAINTEXT, key);
    fakeDb.state.rows.set(key, valid);
    expect(await getSecret(key), 'positive control: the valid persisted row opens before corruption').toBe(PLAINTEXT);
    await clearVaultCache(key);

    const corrupted = corrupt(valid);
    process.env[key] = 'env-fallback-must-not-replace-a-persisted-secret';
    fakeDb.state.rows.set(key, corrupted);
    await expectOpeningErrorAsync(() => getSecret(key), code, PLAINTEXT, corrupted);
    delete process.env[key];
    await expectOpeningErrorAsync(() => getSecret(key), code, PLAINTEXT, corrupted);
    expect(fakeRedis.values.has(`vmr:vault:${key}`), 'the rejected row must not cache plaintext or the env fallback').toBe(false);
  });

  it('fails closed for an unopenable no-database fallback instead of returning the env value', async () => {
    delete process.env.DATABASE_URL;
    fakeDb.state.available = false;
    const key = 'INTEGRATION_VAULT_FAIL_CLOSED';
    process.env[key] = 'env-fallback-must-not-replace-a-fallback-secret';
    await setSecret(key, PLAINTEXT);
    expect(await getSecret(key), 'positive control: the fallback row opens before its key is removed').toBe(PLAINTEXT);
    await clearVaultCache(key);

    process.env.VAULT_KEYS = `2:${KEY_2}`;
    process.env.VAULT_ACTIVE_KEY_ID = '2';
    try {
      await expectOpeningErrorAsync(() => getSecret(key), 'UNKNOWN_KEY_ID');
      delete process.env[key];
      await expectOpeningErrorAsync(() => getSecret(key), 'UNKNOWN_KEY_ID');
      expect(fakeRedis.values.has(`vmr:vault:${key}`)).toBe(false);
    } finally {
      await deleteSecret(key);
    }
  });

  it('still uses the env fallback when no persisted or fallback row exists', async () => {
    const key = 'INTEGRATION_VAULT_MISSING';
    process.env[key] = 'env-fallback-for-a-missing-row';
    expect(fakeDb.state.rows.has(key), 'positive control: there is no persisted row to prefer').toBe(false);
    expect(await getSecret(key)).toBe('env-fallback-for-a-missing-row');
  });

  it('clears Redis-only cache entries when the whole cache is cleared', async () => {
    fakeRedis.values.set('vmr:vault:cold-process-entry', 'cold-cache-value');
    expect(fakeRedis.values.has('vmr:vault:cold-process-entry')).toBe(true);
    await clearVaultCache();
    expect(fakeRedis.values.has('vmr:vault:cold-process-entry')).toBe(false);
  });

  it('refuses to report deletion when Redis DEL fails and keeps the durable row consistent', async () => {
    const key = 'integration:delete-del-failure';
    const secret = 'delete-del-secret';
    const redisKey = `vmr:vault:${key}`;
    await setSecret(key, secret);
    expect(await getSecret(key), 'positive control: the secret is cached before DEL fails').toBe(secret);
    expect(fakeRedis.values.get(redisKey)).toBe(secret);

    fakeRedis.failures.del = redisKey;
    let caught: unknown;
    try {
      await deleteSecret(key);
    } catch (error) {
      caught = error;
    }

    expect(caught).toBeInstanceOf(Error);
    expect(String(caught)).toMatch(/vault cache/i);
    expect(String(caught)).not.toContain(secret);
    expect(fakeDb.state.rows.has(key), 'a failed invalidation must abort before the durable delete').toBe(true);
    expect(fakeRedis.values.get(redisKey)).toBe(secret);
    expect(await getSecret(key)).toBe(secret);

    fakeRedis.failures.del = null;
    await deleteSecret(key);
    expect(fakeDb.state.rows.has(key)).toBe(false);
    expect(fakeRedis.values.has(redisKey)).toBe(false);
    expect(await getSecret(key), 'positive control: deletion succeeds once Redis recovers').toBeNull();
  });

  it('does not report a rotated secret cached when Redis SETEX fails after the durable commit', async () => {
    const key = 'integration:rotate-setex-failure';
    const oldSecret = 'old-setex-secret';
    const newSecret = 'new-setex-secret';
    const redisKey = `vmr:vault:${key}`;
    await setSecret(key, oldSecret);
    expect(fakeRedis.values.get(redisKey), 'positive control: the old plaintext is cached before rotation').toBe(oldSecret);

    fakeRedis.failures.setex = redisKey;
    let caught: unknown;
    try {
      await setSecret(key, newSecret);
    } catch (error) {
      caught = error;
    }

    expect(caught).toBeInstanceOf(Error);
    expect(String(caught)).toMatch(/vault cache/i);
    expect(String(caught)).not.toContain(oldSecret);
    expect(String(caught)).not.toContain(newSecret);
    const stored = fakeDb.state.rows.get(key);
    expect(stored, 'the committed row is the new value even though cache publication failed').toBeDefined();
    expect(openEnvelope(stored!, key, ring())).toBe(newSecret);
    expect(fakeRedis.values.has(redisKey), 'the old Redis plaintext must be gone before the durable write starts').toBe(false);

    fakeRedis.failures.setex = null;
    expect(await getSecret(key), 'a cold read must observe the committed new value, not stale Redis plaintext').toBe(newSecret);
    expect(fakeRedis.values.get(redisKey)).toBe(newSecret);
  });

  it('refuses whole-cache invalidation when Redis SCAN fails instead of claiming a partial clear', async () => {
    const knownKey = 'integration:scan-known';
    const coldRedisKey = 'vmr:vault:cold-scan-entry';
    await setSecret(knownKey, 'scan-known-secret');
    fakeRedis.values.set(coldRedisKey, 'cold-scan-secret');

    fakeRedis.failures.scan = true;
    await expect(clearVaultCache()).rejects.toThrow(/vault cache/i);
    expect(fakeRedis.values.has(coldRedisKey), 'an unknown Redis key cannot be declared invalidated after SCAN fails').toBe(true);
    expect(await getSecret(knownKey), 'positive control: the known entry remains readable while invalidation is refused').toBe('scan-known-secret');

    fakeRedis.failures.scan = false;
    await clearVaultCache();
    expect(fakeRedis.values.has(coldRedisKey)).toBe(false);
    expect(fakeRedis.values.has(`vmr:vault:${knownKey}`)).toBe(false);
  });

  it('refuses whole-cache invalidation when Redis DEL fails for a SCAN-discovered key', async () => {
    const coldRedisKey = 'vmr:vault:cold-del-entry';
    fakeRedis.values.set(coldRedisKey, 'cold-del-secret');

    fakeRedis.failures.del = coldRedisKey;
    await expect(clearVaultCache()).rejects.toThrow(/vault cache/i);
    expect(fakeRedis.values.has(coldRedisKey)).toBe(true);

    fakeRedis.failures.del = null;
    await clearVaultCache();
    expect(fakeRedis.values.has(coldRedisKey), 'positive control: the same key is removed after Redis recovers').toBe(false);
  });

  it('does not rotate a durable row when its cache invalidation fails', async () => {
    const key = 'integration:rewrap-del-failure';
    const redisKey = `vmr:vault:${key}`;
    process.env.VAULT_ACTIVE_KEY_ID = '2';
    const before = sealEnvelope('rewrap-secret', key, ring('1'));
    fakeDb.state.rows.set(key, before);
    expect(await getSecret(key)).toBe('rewrap-secret');
    expect(fakeRedis.values.has(redisKey)).toBe(true);

    fakeRedis.failures.del = redisKey;
    expect(await rewrapAllSecrets()).toEqual({ scanned: 1, rewrapped: 0, alreadyActive: 0, conflicts: 0, failed: 1 });
    expect(fakeDb.state.rows.get(key)).toBe(before);
    expect(fakeRedis.values.get(redisKey)).toBe('rewrap-secret');

    fakeRedis.failures.del = null;
    expect(await rewrapAllSecrets()).toEqual({ scanned: 1, rewrapped: 1, alreadyActive: 0, conflicts: 0, failed: 0 });
    expect(envelopeKeyId(fakeDb.state.rows.get(key)!)).toBe('2');
    expect(fakeRedis.values.has(redisKey)).toBe(false);
    expect(await getSecret(key), 'positive control: the rotated row remains readable').toBe('rewrap-secret');
  });

  it('fails closed for durable cache mutations when configured Redis is unavailable', async () => {
    process.env.REDIS_URL = 'redis://cache.invalid:6379';
    fakeRedis.available = false;

    await expect(setSecret('redis-unavailable-write', 'redis-unavailable-secret')).rejects.toThrow(/vault cache/i);
    expect(fakeDb.state.rows.has('redis-unavailable-write')).toBe(false);
    await expect(deleteSecret('redis-unavailable-delete')).rejects.toThrow(/vault cache/i);

    fakeRedis.available = true;
    await setSecret('redis-recovered-write', 'redis-recovered-secret');
    expect(await getSecret('redis-recovered-write'), 'positive control: durable writes resume when Redis recovers').toBe('redis-recovered-secret');
  });

  it('preserves no-database demo set/get/delete when Redis is unavailable', async () => {
    delete process.env.DATABASE_URL;
    process.env.REDIS_URL = 'redis://cache.invalid:6379';
    fakeRedis.available = false;

    await setSecret('integration:demo-without-redis', 'demo-without-redis-secret');
    expect(fakeDb.state.rows.has('integration:demo-without-redis'), 'the demo must not write to the configured-store test double').toBe(false);
    expect(await getSecret('integration:demo-without-redis')).toBe('demo-without-redis-secret');
    await clearVaultCache('integration:demo-without-redis');
    expect(await getSecret('integration:demo-without-redis'), 'a cold demo read must reopen the in-memory fallback row').toBe('demo-without-redis-secret');
    await deleteSecret('integration:demo-without-redis');
    expect(await getSecret('integration:demo-without-redis')).toBeNull();
  });

  it('refuses stale environment plaintext when a configured database is unavailable', async () => {
    const key = 'INTEGRATION_VAULT_DB_UNAVAILABLE';
    const stale = 'stale-env-secret';
    process.env[key] = stale;
    fakeDb.state.available = false;

    let caught: unknown;
    try {
      await getSecret(key);
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(Error);
    expect(String(caught)).toMatch(/Database unavailable/);
    expect(String(caught)).not.toContain(stale);
    expect(fakeRedis.values.has(`vmr:vault:${key}`)).toBe(false);

    fakeDb.state.available = true;
    expect(await getSecret(key), 'positive control: a genuinely missing row may use the environment after recovery').toBe(stale);
    delete process.env[key];
  });

  it('refuses stale environment plaintext when the configured database read throws', async () => {
    const key = 'INTEGRATION_VAULT_DB_READ_FAILED';
    const durable = 'durable-read-secret';
    const stale = 'stale-env-after-read-failure';
    await setSecret(key, durable);
    await clearVaultCache(key);
    process.env[key] = stale;
    fakeDb.state.failFind = key;

    let caught: unknown;
    try {
      await getSecret(key);
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(Error);
    expect(String(caught)).toMatch(/Database read failed/);
    expect(String(caught)).not.toContain(durable);
    expect(String(caught)).not.toContain(stale);
    expect(fakeRedis.values.has(`vmr:vault:${key}`)).toBe(false);

    fakeDb.state.failFind = null;
    expect(await getSecret(key), 'positive control: the durable row wins after the read recovers').toBe(durable);
    fakeDb.state.rows.delete(key);
    await clearVaultCache(key);
    expect(await getSecret(key), 'only a genuine missing row may use the environment value').toBe(stale);
    delete process.env[key];
  });

  it('refuses delete and rewrap success when the configured SecretVault model is missing', async () => {
    process.env.INTEGRATION_VAULT_MISSING = 'stale-env-without-model';
    __setVaultStoreForTests({ available: async () => true, db: {} });

    await expect(getSecret('INTEGRATION_VAULT_MISSING')).rejects.toThrow(/SecretVault model/);
    await expect(deleteSecret('missing-model')).rejects.toThrow(/SecretVault model/);
    await expect(rewrapAllSecrets()).rejects.toThrow(/SecretVault model/);

    __setVaultStoreForTests({
      available: async () => true,
      db: { secretVault: fakeDb, aiCredential: { findMany: async () => [] } },
    });
    await setSecret('model-control', 'model-control-secret');
    expect(await getSecret('model-control'), 'positive control: operations resume with a real model').toBe('model-control-secret');
    delete process.env.INTEGRATION_VAULT_MISSING;
  });

  it('refuses rotation before writing any SecretVault row when thread models are missing', async () => {
    process.env.VAULT_ACTIVE_KEY_ID = '2';
    const key = 'integration:guard-before-write';
    const before = sealEnvelope('guard-secret', key, ring('1'));
    fakeDb.state.rows.set(key, before);
    let updates = 0;
    fakeDb.state.beforeUpdate = () => { updates += 1; };

    __setVaultStoreForTests({
      available: async () => true,
      db: { secretVault: fakeDb, aiCredential: { findMany: async () => [] } },
    });

    await expect(rewrapAllSecrets()).rejects.toThrow(/AiCredential\/AiThread models/);
    expect(fakeDb.state.rows.get(key), 'a missing AI model must not partially rotate the generic vault')
      .toBe(before);
    expect(updates, 'the guard fires before the first SecretVault write').toBe(0);
    expect(fakeRedis.values.has(`vmr:vault:${key}`)).toBe(false);
  });

  it('refuses to cache or memory-fallback a durable write when the configured database is unavailable', async () => {
    process.env.DATABASE_URL = 'file:./dev.db';
    fakeDb.state.available = false;

    await expect(setSecret('durable-unavailable', PLAINTEXT)).rejects.toThrow(/Database unavailable/);
    expect(fakeDb.state.rows.has('durable-unavailable')).toBe(false);
    expect(fakeRedis.values.has('vmr:vault:durable-unavailable')).toBe(false);
    await expect(getSecret('durable-unavailable')).rejects.toThrow(/Database unavailable/);

    fakeDb.state.available = true;
    await setSecret('durable-control', 'control-secret');
    expect(await getSecret('durable-control'), 'positive control: an available database still accepts writes').toBe('control-secret');
  });

  it('does not cache or memory-fallback a failed durable upsert', async () => {
    process.env.DATABASE_URL = 'file:./dev.db';
    fakeDb.state.failUpsert = 'failed-upsert';

    await expect(setSecret('failed-upsert', PLAINTEXT)).rejects.toThrow(/injected upsert failure/);
    expect(fakeDb.state.rows.has('failed-upsert')).toBe(false);
    expect(fakeRedis.values.has('vmr:vault:failed-upsert')).toBe(false);
    fakeDb.state.available = false;
    await expect(getSecret('failed-upsert'), 'a configured but unavailable database must not expose a memory or environment fallback').rejects.toThrow(/Database unavailable/);
    fakeDb.state.available = true;

    await setSecret('upsert-control', 'control-secret');
    expect(await getSecret('upsert-control'), 'positive control: the next durable write succeeds').toBe('control-secret');
  });

  it('does not expose plaintext in memory or Redis until the durable upsert commits', async () => {
    let releaseUpsert!: () => void;
    let markStarted!: () => void;
    const upsertGate = new Promise<void>((resolve) => { releaseUpsert = resolve; });
    const upsertStarted = new Promise<void>((resolve) => { markStarted = resolve; });
    fakeDb.state.beforeUpsert = async () => {
      markStarted();
      await upsertGate;
    };

    const pendingWrite = setSecret('gated-upsert', PLAINTEXT);
    await upsertStarted;
    const pendingRead = getSecret('gated-upsert');
    let readSettled = false;
    pendingRead.then(() => { readSettled = true; }, () => { readSettled = true; });
    let assertionFailure: unknown;
    try {
      expect(fakeDb.state.rows.has('gated-upsert')).toBe(false);
      expect(fakeRedis.values.has('vmr:vault:gated-upsert')).toBe(false);
      await new Promise<void>((resolve) => setImmediate(resolve));
      expect(readSettled, 'a serialized reader must wait for the in-flight durable write').toBe(false);
    } catch (error) {
      assertionFailure = error;
    }
    releaseUpsert();
    await pendingWrite;
    const read = await pendingRead;
    if (assertionFailure) throw assertionFailure;

    expect(fakeDb.state.rows.has('gated-upsert')).toBe(true);
    expect(read, 'positive control: the waiting reader observes plaintext only after commit').toBe(PLAINTEXT);
  });

  it('serializes a cold reader with a concurrent writer so stale plaintext cannot repopulate the cache', async () => {
    const key = 'integration:reader-writer-race';
    await setSecret(key, 'old-secret');
    expect(await getSecret(key), 'positive control: the original persisted row is readable').toBe('old-secret');
    await clearVaultCache(key);

    let releaseRead!: () => void;
    let markReadStarted!: () => void;
    const readGate = new Promise<void>((resolve) => { releaseRead = resolve; });
    const readStarted = new Promise<void>((resolve) => { markReadStarted = resolve; });
    let releaseUpsert!: () => void;
    let markUpsertStarted!: () => void;
    const upsertGate = new Promise<void>((resolve) => { releaseUpsert = resolve; });
    const upsertStarted = new Promise<void>((resolve) => { markUpsertStarted = resolve; });
    let writerReachedUpsert = false;
    fakeDb.state.beforeFind = async (foundKey) => {
      if (foundKey === key) {
        markReadStarted();
        await readGate;
      }
    };
    fakeDb.state.beforeUpsert = async () => {
      writerReachedUpsert = true;
      markUpsertStarted();
      await upsertGate;
    };

    const pendingRead = getSecret(key);
    await readStarted;
    const pendingWrite = setSecret(key, 'new-secret');
    let assertionFailure: unknown;
    try {
      // Drain the promise chain: before the fix the writer reaches its upsert
      // gate; after the fix it waits behind the reader's per-key lock.
      await new Promise<void>((resolve) => setImmediate(resolve));
      expect(writerReachedUpsert, 'the writer must not start its durable upsert while the reader holds the lock').toBe(false);
    } catch (error) {
      assertionFailure = error;
    }
    releaseRead();
    await upsertStarted;
    releaseUpsert();
    const [read] = await Promise.all([pendingRead, pendingWrite]);
    if (assertionFailure) throw assertionFailure;

    expect(read, 'the in-flight reader may return the row it snapshotted').toBe('old-secret');
    expect(await getSecret(key), 'the writer must own the final cache entry').toBe('new-secret');
  });

  it('serializes a cold reader with a concurrent delete so deleted plaintext cannot repopulate the cache', async () => {
    const key = 'integration:reader-delete-race';
    const secret = 'reader-delete-secret';
    await setSecret(key, secret);
    expect(await getSecret(key), 'positive control: the original persisted row is readable').toBe(secret);
    await clearVaultCache(key);

    let releaseRead!: () => void;
    let markReadStarted!: () => void;
    const readGate = new Promise<void>((resolve) => { releaseRead = resolve; });
    const readStarted = new Promise<void>((resolve) => { markReadStarted = resolve; });
    fakeDb.state.beforeFind = async (foundKey) => {
      if (foundKey === key) {
        markReadStarted();
        await readGate;
      }
    };

    const pendingRead = getSecret(key);
    await readStarted;
    const pendingDelete = deleteSecret(key);
    // Before the fix deletion and cache invalidation finish while the reader is
    // gated; after the fix deletion waits behind that reader's per-key lock.
    await new Promise<void>((resolve) => setImmediate(resolve));
    releaseRead();
    await Promise.all([pendingRead, pendingDelete]);

    expect(fakeDb.state.rows.has(key)).toBe(false);
    expect(await getSecret(key), 'deleted plaintext must not survive in either cache tier').toBeNull();
  });

  it('deletes the durable row, fallback copy, and cached plaintext without deleting sibling secrets', async () => {
    await setSecret('integration:delete-me', PLAINTEXT);
    await setSecret('integration:keep-me', 'keep-this-secret');
    expect(await getSecret('integration:delete-me')).toBe(PLAINTEXT);
    expect(await getSecret('integration:keep-me')).toBe('keep-this-secret');

    await deleteSecret('integration:delete-me');
    expect(fakeDb.state.rows.has('integration:delete-me')).toBe(false);
    expect(fakeRedis.values.has('vmr:vault:integration:delete-me')).toBe(false);
    expect(await getSecret('integration:delete-me')).toBeNull();
    expect(await getSecret('integration:keep-me'), 'positive control: sibling secret survived').toBe('keep-this-secret');
  });

  it('supports set/get/delete in the no-database development fallback', async () => {
    delete process.env.DATABASE_URL;
    fakeDb.state.available = false;
    await setSecret('integration:fallback', PLAINTEXT);
    expect(await getSecret('integration:fallback')).toBe(PLAINTEXT);
    await deleteSecret('integration:fallback');
    expect(await getSecret('integration:fallback')).toBeNull();
  });

  it('refuses to report deletion or rotation when a configured database is unavailable', async () => {
    await setSecret('durable-secret', PLAINTEXT);
    process.env.DATABASE_URL = 'file:./dev.db';
    fakeDb.state.available = false;

    await expect(deleteSecret('durable-secret')).rejects.toThrow(/Database unavailable/);
    await expect(rewrapAllSecrets()).rejects.toThrow(/Database unavailable/);
    expect(fakeDb.state.rows.get('durable-secret'), 'positive control: the durable row was not lost').toBeDefined();
  });

  it('reports a valid ring as configured and an invalid or absent configuration as not configured', () => {
    expect(isVaultConfigured()).toBe(true);
    process.env.VAULT_ACTIVE_KEY_ID = '9';
    expect(isVaultConfigured()).toBe(false);
    delete process.env.VAULT_KEYS;
    delete process.env.VAULT_ACTIVE_KEY_ID;
    expect(isVaultConfigured(), 'the dev fallback is usable but is not an operator-configured vault').toBe(false);
  });
});

describe('vault — keyset rewrap', () => {
  it('rewraps legacy and old-kid rows, leaves active rows byte-identical, and counts malformed rows as failed', async () => {
    process.env.VAULT_ACTIVE_KEY_ID = '2';
    const legacy = legacyCiphertext('legacy-secret');
    const oldKid = sealEnvelope('old-kid-secret', 'old-kid', ring('1'));
    const active = sealEnvelope('active-secret', 'active', ring('2'));
    fakeDb.state.rows.set('legacy', legacy);
    fakeDb.state.rows.set('old-kid', oldKid);
    fakeDb.state.rows.set('active', active);
    fakeDb.state.rows.set('malformed', 'not-a-vault-ciphertext');

    expect(await rewrapAllSecrets()).toEqual({ scanned: 4, rewrapped: 2, alreadyActive: 1, conflicts: 0, failed: 1 });
    expect(fakeDb.state.rows.get('active')).toBe(active);
    expect(fakeDb.state.rows.get('malformed')).toBe('not-a-vault-ciphertext');
    expect(envelopeKeyId(fakeDb.state.rows.get('legacy')!)).toBe('2');
    expect(envelopeKeyId(fakeDb.state.rows.get('old-kid')!)).toBe('2');
    expectOpeningError(() => openEnvelope(fakeDb.state.rows.get('legacy')!, 'wrong-row-key', ring('2')), 'TAMPERED');
    expect(await getSecret('legacy')).toBe('legacy-secret');
    expect(await getSecret('old-kid')).toBe('old-kid-secret');
    expect(await getSecret('active')).toBe('active-secret');
  });

  it('authenticates active-kid rows instead of silently counting a tampered envelope as already active', async () => {
    process.env.VAULT_ACTIVE_KEY_ID = '2';
    const valid = sealEnvelope('valid-active-secret', 'valid-active', ring('2'));
    const tamperedBefore = sealEnvelope('tampered-active-secret', 'tampered-active', ring('2'));
    const d = decodeEnvelope(tamperedBefore);
    const tampered = `v2.2.${d.payloadIv}/${d.payloadCiphertext}/${flipHex(d.payloadTag)}.${d.wrappedIv}/${d.wrappedCiphertext}/${d.wrappedTag}`;
    fakeDb.state.rows.set('valid-active', valid);
    fakeDb.state.rows.set('tampered-active', tampered);

    expect(await rewrapAllSecrets()).toEqual({ scanned: 2, rewrapped: 0, alreadyActive: 1, conflicts: 0, failed: 1 });
    expect(fakeDb.state.rows.get('valid-active')).toBe(valid);
    expect(fakeDb.state.rows.get('tampered-active')).toBe(tampered);
    expect(await getSecret('valid-active'), 'positive control: the valid active row remains readable').toBe('valid-active-secret');
  });

  it('uses ciphertext compare-and-set so a concurrent writer is never overwritten', async () => {
    process.env.VAULT_ACTIVE_KEY_ID = '2';
    const stableBefore = sealEnvelope('stable-secret', 'stable', ring('1'));
    const raceBefore = sealEnvelope('stale-secret', 'race', ring('1'));
    const concurrent = sealEnvelope('concurrent-secret', 'race', ring('2'));
    fakeDb.state.rows.set('stable', stableBefore);
    fakeDb.state.rows.set('race', raceBefore);
    fakeDb.state.beforeUpdate = (key) => {
      if (key === 'race') fakeDb.state.rows.set(key, concurrent);
    };

    expect(await rewrapAllSecrets()).toEqual({ scanned: 2, rewrapped: 1, alreadyActive: 0, conflicts: 1, failed: 0 });
    expect(envelopeKeyId(fakeDb.state.rows.get('stable')!)).toBe('2');
    expect(fakeDb.state.rows.get('race')).toBe(concurrent);
    expect(await getSecret('stable')).toBe('stable-secret');
    expect(await getSecret('race'), 'positive control: the concurrent value remains readable').toBe('concurrent-secret');
  });

  it('counts a failed compare-and-set write as failed and leaves the ciphertext untouched', async () => {
    process.env.VAULT_ACTIVE_KEY_ID = '2';
    const before = sealEnvelope('unchanged-secret', 'broken-write', ring('1'));
    fakeDb.state.rows.set('broken-write', before);
    fakeDb.state.failUpdate = 'broken-write';

    expect(await rewrapAllSecrets()).toEqual({ scanned: 1, rewrapped: 0, alreadyActive: 0, conflicts: 0, failed: 1 });
    expect(fakeDb.state.rows.get('broken-write')).toBe(before);
    expect(await getSecret('broken-write')).toBe('unchanged-secret');
  });

  it('rewraps the no-database fallback keyset and remains readable afterward', async () => {
    delete process.env.DATABASE_URL;
    fakeDb.state.available = false;
    await setSecret('fallback-rotate', PLAINTEXT);
    process.env.VAULT_ACTIVE_KEY_ID = '2';

    expect(await rewrapAllSecrets()).toEqual({ scanned: 1, rewrapped: 1, alreadyActive: 0, conflicts: 0, failed: 0 });
    expect(await getSecret('fallback-rotate')).toBe(PLAINTEXT);
    await deleteSecret('fallback-rotate');
  });
});
