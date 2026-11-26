import crypto from 'node:crypto';

export type SecretOpeningErrorCode = 'MALFORMED' | 'UNKNOWN_KEY_ID' | 'TAMPERED';

/** A secret could not be opened. Messages deliberately carry no plaintext or ciphertext. */
export class SecretOpeningError extends Error {
  readonly code: SecretOpeningErrorCode;

  constructor(code: SecretOpeningErrorCode) {
    super({
      MALFORMED: 'Invalid secret envelope format',
      UNKNOWN_KEY_ID: 'Secret envelope references an unknown key id',
      TAMPERED: 'Secret envelope authentication failed',
    }[code]);
    this.name = 'SecretOpeningError';
    this.code = code;
  }
}

export interface VaultKeyRing {
  readonly activeKeyId: string;
  readonly keys: ReadonlyMap<string, Buffer>;
}

export interface SecretRewrapResult {
  ciphertext: string;
  keyId: string;
  rewrapped: boolean;
}

interface ParsedEnvelope {
  kid: string;
  payloadIv: Buffer;
  payloadCiphertext: Buffer;
  payloadTag: Buffer;
  wrappedIv: Buffer;
  wrappedCiphertext: Buffer;
  wrappedTag: Buffer;
}

const KEY_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;
const PAYLOAD_IV_HEX = /^[0-9a-f]{24}$/i;
const PAYLOAD_TAG_HEX = /^[0-9a-f]{32}$/i;
const PAYLOAD_CIPHERTEXT_HEX = /^(?:[0-9a-f]{2})*$/i;
const WRAPPED_IV_HEX = /^[0-9a-f]{24}$/i;
const WRAPPED_CIPHERTEXT_HEX = /^[0-9a-f]{64}$/i;
const WRAPPED_TAG_HEX = /^[0-9a-f]{32}$/i;
const SECRET_PLACEHOLDER_PREFIXES = ['dev_', 'change_me', 'dev_only', '(dry-run)'];

function isShippedPlaceholder(value: string): boolean {
  const trimmed = value.trim().toLowerCase();
  return !trimmed || SECRET_PLACEHOLDER_PREFIXES.some((prefix) => trimmed.startsWith(prefix));
}

/** A 32-byte key made from one repeated byte has only eight bits of entropy. */
function isSingleRepeatedByteKey(material: string): boolean {
  const bytes = Buffer.from(material, 'hex');
  return bytes.length === 32 && bytes.every((byte) => byte === bytes[0]);
}

function isObviouslyLowEntropyMaterial(material: string): boolean {
  const trimmed = material.trim();
  return trimmed.length > 0 && [...trimmed].every((character) => character === trimmed[0]);
}

function deriveLegacyMasterKey(master: string): Buffer {
  if (/^[0-9a-f]{64}$/i.test(master)) return Buffer.from(master, 'hex');
  return crypto.createHash('sha256').update(master).digest();
}

/**
 * Read the ring lazily so rotation does not require a process restart in tests
 * and so a bad production configuration fails at the operation that needs it.
 * VAULT_KEYS is authoritative when present; VAULT_MASTER_KEY remains the
 * byte-identical legacy source for kid 1 when it is not. Production ring entries
 * must be random 64-hex material, not placeholders or one repeated byte.
 */
export function loadVaultKeyRing(env: NodeJS.ProcessEnv = process.env): VaultKeyRing {
  const configuredKeys = env.VAULT_KEYS?.trim();
  if (configuredKeys) {
    const keys = new Map<string, Buffer>();
    for (const rawEntry of configuredKeys.split(',')) {
      const entry = rawEntry.trim();
      const separator = entry.indexOf(':');
      if (!entry || separator <= 0 || separator === entry.length - 1) {
        throw new Error('VAULT_KEYS entries must use <kid>:<64-hex-key>');
      }
      const kid = entry.slice(0, separator).trim();
      const material = entry.slice(separator + 1).trim();
      if (!KEY_ID_PATTERN.test(kid)) {
        throw new Error('VAULT_KEYS contains an invalid key id');
      }
      if (keys.has(kid)) {
        throw new Error(`VAULT_KEYS contains duplicate key id ${kid}`);
      }
      if (env.NODE_ENV === 'production' && isShippedPlaceholder(material)) {
        throw new Error(`VAULT_KEYS entry ${kid} is a shipped placeholder. Generate a real 64-hex key before starting in production.`);
      }
      if (!/^[0-9a-f]{64}$/i.test(material)) {
        throw new Error(`VAULT_KEYS entry ${kid} must be exactly 64 hex characters`);
      }
      if (env.NODE_ENV === 'production' && isSingleRepeatedByteKey(material)) {
        throw new Error(`VAULT_KEYS entry ${kid} is low-entropy (one repeated byte). Generate a random 64-hex key before starting in production.`);
      }
      keys.set(kid, Buffer.from(material, 'hex'));
    }

    const activeKeyId = env.VAULT_ACTIVE_KEY_ID?.trim();
    if (!activeKeyId) {
      throw new Error('VAULT_ACTIVE_KEY_ID is required when VAULT_KEYS is configured');
    }
    if (!KEY_ID_PATTERN.test(activeKeyId) || !keys.has(activeKeyId)) {
      throw new Error('VAULT_ACTIVE_KEY_ID must name an entry in VAULT_KEYS');
    }
    return { activeKeyId, keys };
  }

  const configuredActiveId = env.VAULT_ACTIVE_KEY_ID?.trim();
  if (configuredActiveId && configuredActiveId !== '1') {
    throw new Error('VAULT_ACTIVE_KEY_ID requires VAULT_KEYS unless it is 1; the legacy key is always kid 1');
  }

  const master = env.VAULT_MASTER_KEY;
  if (master) {
    if (env.NODE_ENV === 'production' && isShippedPlaceholder(master)) {
      throw new Error(
        'VAULT_MASTER_KEY is a shipped placeholder. Generate a real one (`openssl rand -hex 32`) before starting in production — refusing to seal secrets under a published value.',
      );
    }
    if (env.NODE_ENV === 'production' && (isSingleRepeatedByteKey(master) || isObviouslyLowEntropyMaterial(master))) {
      throw new Error('VAULT_MASTER_KEY is low-entropy. Generate a random 64-hex key before starting in production.');
    }
    return { activeKeyId: '1', keys: new Map([['1', deriveLegacyMasterKey(master)]]) };
  }

  if (env.NODE_ENV === 'production') {
    throw new Error('VAULT_MASTER_KEY is required in production (64-hex). Refusing to derive vault key from JWT_SECRET.');
  }

  const raw = env.JWT_SECRET || 'dev_only_change_me_32_chars_min_for_local';
  const warnedGlobal = globalThis as typeof globalThis & { __vmrVaultWarned?: boolean };
  if (!warnedGlobal.__vmrVaultWarned) {
    warnedGlobal.__vmrVaultWarned = true;
    try {
      console.warn('[vault] VAULT_MASTER_KEY not set — deriving lab key from JWT_SECRET. Set VAULT_MASTER_KEY in production.');
    } catch {}
  }
  return { activeKeyId: '1', keys: new Map([['1', crypto.createHash('sha256').update(raw).digest()]]) };
}

function parseEnvelope(value: string): ParsedEnvelope {
  if (typeof value !== 'string') throw new SecretOpeningError('MALFORMED');
  const segments = value.split('.');
  if (segments.length !== 4 || segments[0] !== 'v2') throw new SecretOpeningError('MALFORMED');
  const kid = segments[1];
  if (!KEY_ID_PATTERN.test(kid)) throw new SecretOpeningError('MALFORMED');

  const payload = segments[2].split('/');
  const wrapped = segments[3].split('/');
  if (payload.length !== 3 || wrapped.length !== 3) throw new SecretOpeningError('MALFORMED');
  const [payloadIv, payloadCiphertext, payloadTag] = payload;
  const [wrappedIv, wrappedCiphertext, wrappedTag] = wrapped;
  if (
    !PAYLOAD_IV_HEX.test(payloadIv) ||
    !PAYLOAD_CIPHERTEXT_HEX.test(payloadCiphertext) ||
    !PAYLOAD_TAG_HEX.test(payloadTag) ||
    !WRAPPED_IV_HEX.test(wrappedIv) ||
    !WRAPPED_CIPHERTEXT_HEX.test(wrappedCiphertext) ||
    !WRAPPED_TAG_HEX.test(wrappedTag)
  ) {
    throw new SecretOpeningError('MALFORMED');
  }

  return {
    kid,
    payloadIv: Buffer.from(payloadIv, 'hex'),
    payloadCiphertext: Buffer.from(payloadCiphertext, 'hex'),
    payloadTag: Buffer.from(payloadTag, 'hex'),
    wrappedIv: Buffer.from(wrappedIv, 'hex'),
    wrappedCiphertext: Buffer.from(wrappedCiphertext, 'hex'),
    wrappedTag: Buffer.from(wrappedTag, 'hex'),
  };
}

function payloadAad(keyName: string): Buffer {
  return Buffer.from(`vmr:secret-box:v2:payload:${keyName}`, 'utf8');
}

function dekWrapAad(kid: string): Buffer {
  return Buffer.from(`vmr:secret-box:v2:dek:${kid}`, 'utf8');
}

function requireKeyName(keyName: string): void {
  if (typeof keyName !== 'string' || keyName.length === 0) {
    throw new TypeError('A non-empty SecretVault key name is required');
  }
}

/** Seal plaintext under a fresh DEK, then wrap that DEK with the active KEK. */
export function sealEnvelope(plaintext: string, keyName: string, ring: VaultKeyRing = loadVaultKeyRing()): string {
  requireKeyName(keyName);
  const kek = ring.keys.get(ring.activeKeyId);
  if (!kek) throw new SecretOpeningError('UNKNOWN_KEY_ID');

  const dek = crypto.randomBytes(32);
  try {
    const payloadIv = crypto.randomBytes(12);
    const payloadCipher = crypto.createCipheriv('aes-256-gcm', dek, payloadIv);
    payloadCipher.setAAD(payloadAad(keyName));
    const payloadCiphertext = Buffer.concat([payloadCipher.update(plaintext, 'utf8'), payloadCipher.final()]);
    const payloadTag = payloadCipher.getAuthTag();

    const wrappedIv = crypto.randomBytes(12);
    const wrapCipher = crypto.createCipheriv('aes-256-gcm', kek, wrappedIv);
    wrapCipher.setAAD(dekWrapAad(ring.activeKeyId));
    const wrappedCiphertext = Buffer.concat([wrapCipher.update(dek), wrapCipher.final()]);
    const wrappedTag = wrapCipher.getAuthTag();

    return `v2.${ring.activeKeyId}.${payloadIv.toString('hex')}/${payloadCiphertext.toString('hex')}/${payloadTag.toString('hex')}.${wrappedIv.toString('hex')}/${wrappedCiphertext.toString('hex')}/${wrappedTag.toString('hex')}`;
  } finally {
    dek.fill(0);
  }
}

/** Open a v2 envelope. Structural, key-id, and authentication failures are distinct and typed. */
export function openEnvelope(ciphertext: string, keyName: string, ring: VaultKeyRing = loadVaultKeyRing()): string {
  requireKeyName(keyName);
  const parsed = parseEnvelope(ciphertext);
  const kek = ring.keys.get(parsed.kid);
  if (!kek) throw new SecretOpeningError('UNKNOWN_KEY_ID');

  let dek: Buffer | null = null;
  try {
    try {
      const unwrap = crypto.createDecipheriv('aes-256-gcm', kek, parsed.wrappedIv);
      unwrap.setAAD(dekWrapAad(parsed.kid));
      unwrap.setAuthTag(parsed.wrappedTag);
      dek = Buffer.concat([unwrap.update(parsed.wrappedCiphertext), unwrap.final()]);
    } catch {
      throw new SecretOpeningError('TAMPERED');
    }
    if (dek.length !== 32) throw new SecretOpeningError('TAMPERED');

    try {
      const decipher = crypto.createDecipheriv('aes-256-gcm', dek, parsed.payloadIv);
      decipher.setAAD(payloadAad(keyName));
      decipher.setAuthTag(parsed.payloadTag);
      return Buffer.concat([decipher.update(parsed.payloadCiphertext), decipher.final()]).toString('utf8');
    } catch {
      throw new SecretOpeningError('TAMPERED');
    }
  } finally {
    dek?.fill(0);
  }
}

/** Structural predicate only; authentication is proved by openEnvelope. */
export function isEnvelope(ciphertext: string): boolean {
  try {
    parseEnvelope(ciphertext);
    return true;
  } catch {
    return false;
  }
}

/** Return the envelope's kid without needing that key to be present. */
export function envelopeKeyId(ciphertext: string): string {
  return parseEnvelope(ciphertext).kid;
}

/** Re-seal an old-kid envelope under the active key. Active envelopes are returned byte-identically. */
export function rewrap(ciphertext: string, keyName: string, ring: VaultKeyRing = loadVaultKeyRing()): SecretRewrapResult {
  requireKeyName(keyName);
  const currentKeyId = envelopeKeyId(ciphertext);
  if (currentKeyId === ring.activeKeyId) {
    openEnvelope(ciphertext, keyName, ring);
    return { ciphertext, keyId: currentKeyId, rewrapped: false };
  }
  const plaintext = openEnvelope(ciphertext, keyName, ring);
  return { ciphertext: sealEnvelope(plaintext, keyName, ring), keyId: ring.activeKeyId, rewrapped: true };
}
