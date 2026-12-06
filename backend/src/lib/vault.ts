import 'dotenv/config';
import crypto from 'node:crypto';
import { prisma, isDbAvailable } from './prisma.js';
import {
  SecretOpeningError,
  envelopeKeyId,
  isEnvelope,
  loadVaultKeyRing,
  openEnvelope,
  sealEnvelope,
  type VaultKeyRing,
} from './secret-box.js';

/**
 * Vault — versioned AES-256-GCM envelope encryption for SecretVault rows.
 * - New rows: v2.<kid>.<payload iv/ct/tag>.<wrapped-DEK iv/ct/tag>, with the
 *   SecretVault key bound as payload AAD and the kid bound as DEK-wrap AAD.
 * - Legacy rows: iv:cipher:tag hex under VAULT_MASTER_KEY (kid 1), still readable
 *   until rewrapAllSecrets() migrates them without a schema change.
 * - Keys: VAULT_KEYS + VAULT_ACTIVE_KEY_ID, or byte-identical legacy
 *   VAULT_MASTER_KEY, or the unchanged lab-only JWT_SECRET derivation.
 * - Persisted in SecretVault (key @id, value ciphertext); plaintext cache is 5m.
 * - Never logs plaintext.
 */

const VAULT_CACHE_TTL_MS = 5 * 60 * 1000; // 5m per spec
const DEFAULT_SECRET_CONTEXT = 'vault:default';

/**
 * OP-009: report only an operator-configured, valid key source. The lab fallback
 * remains usable but is deliberately not reported as a configured vault.
 */
export function isVaultConfigured(): boolean {
  if (!process.env.VAULT_KEYS?.trim() && !process.env.VAULT_MASTER_KEY?.trim()) return false;
  try {
    loadVaultKeyRing();
    return true;
  } catch {
    return false;
  }
}

/** Lazy, fail-closed secret readers — never capture at import time. */
export function getJwtSecret(): string {
  const s = process.env.JWT_SECRET;
  if (!s || s.startsWith('dev_only') || s.startsWith('change_me') || s.length < 32) {
    if (process.env.NODE_ENV === 'production') throw new Error('JWT_SECRET must be set to 32+ random chars in production');
    return s || 'dev_only_change_me_32_chars_min';
  }
  return s;
}

export function getEnrollSecret(): string {
  const s = process.env.ENROLL_TOKEN_SECRET;
  if (!s || s.startsWith('dev_') || s.startsWith('change_me') || s.length < 16) {
    if (process.env.NODE_ENV === 'production') throw new Error('ENROLL_TOKEN_SECRET must be set in production');
    return s || 'dev_enroll_secret_change_me';
  }
  return s;
}

export function getWebhookSecret(): string | null {
  const s = process.env.WEBHOOK_SECRET;
  if (!s || s === 'dev_webhook_secret') {
    if (process.env.NODE_ENV === 'production') throw new Error('WEBHOOK_SECRET is REQUIRED in production');
    return s || null;
  }
  return s;
}

function openLegacyCiphertext(ciphertext: string, ring: VaultKeyRing): string {
  const parts = ciphertext.split(':');
  if (
    parts.length !== 3 ||
    !/^[0-9a-f]{24}$/i.test(parts[0]) ||
    !/^(?:[0-9a-f]{2})*$/i.test(parts[1]) ||
    !/^[0-9a-f]{32}$/i.test(parts[2])
  ) {
    throw new SecretOpeningError('MALFORMED');
  }
  const key = ring.keys.get('1');
  if (!key) throw new SecretOpeningError('UNKNOWN_KEY_ID');

  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(parts[0], 'hex'));
    decipher.setAuthTag(Buffer.from(parts[2], 'hex'));
    return Buffer.concat([decipher.update(Buffer.from(parts[1], 'hex')), decipher.final()]).toString('utf8');
  } catch {
    throw new SecretOpeningError('TAMPERED');
  }
}

function openWithRing(ciphertext: string, keyName: string, ring: VaultKeyRing): string {
  if (isEnvelope(ciphertext)) return openEnvelope(ciphertext, keyName, ring);
  // Legacy rows predate AAD and cannot be relocated-checked until rewrap.
  return openLegacyCiphertext(ciphertext, ring);
}

/** Seal a new v2 envelope. keyName is the SecretVault row key and is bound as AAD. */
export async function seal(plaintext: string, keyName = DEFAULT_SECRET_CONTEXT): Promise<string> {
  return sealEnvelope(plaintext, keyName, loadVaultKeyRing());
}

/** Open either a v2 envelope or a legacy iv:ciphertext:tag row. */
export async function open(ciphertext: string, keyName = DEFAULT_SECRET_CONTEXT): Promise<string> {
  return openWithRing(ciphertext, keyName, loadVaultKeyRing());
}

// --- Cache (Redis 5m else memory) — consolidated on shared client (1 conn, not 3) ---
const vaultMemCache = new Map<string, { value: string; exp: number }>();

type VaultCacheOperation = 'read' | 'write' | 'invalidate';

/** Fixed text only: Redis errors and cache values must never disclose a secret. */
class VaultCacheError extends Error {
  readonly code = 'VAULT_CACHE_UNAVAILABLE';

  constructor(operation: VaultCacheOperation) {
    super(`Vault cache ${operation} failed; refusing to risk stale plaintext`);
    this.name = 'VaultCacheError';
  }
}

async function getVaultRedis(): Promise<any> {
  try {
    const { getSharedRedis } = await import('./redis-shared.js');
    return await getSharedRedis();
  } catch { return null; }
}

/**
 * Redis is optional for the no-database demo and for explicitly single-instance
 * deployments that do not configure it. Once a durable database and REDIS_URL
 * are both configured, an unavailable shared cache is not silently replaced by
 * process-local state: a mutation could otherwise leave stale shared plaintext.
 */
async function getVaultRedisForCache(operation: VaultCacheOperation): Promise<any> {
  const redis = await getVaultRedis();
  if (!redis && process.env.DATABASE_URL?.trim() && process.env.REDIS_URL?.trim()) {
    throw new VaultCacheError(operation);
  }
  return redis;
}

async function cacheGet(key: string): Promise<string | null> {
  const redis = await getVaultRedisForCache('read');
  const mem = vaultMemCache.get(key);
  if (mem && Date.now() < mem.exp) return mem.value;
  if (mem) vaultMemCache.delete(key);
  if (redis) {
    try {
      const v: string | null = await redis.get(`vmr:vault:${key}`);
      if (v !== null) {
        vaultMemCache.set(key, { value: v, exp: Date.now() + VAULT_CACHE_TTL_MS });
        return v;
      }
    } catch {
      throw new VaultCacheError('read');
    }
  }
  return null;
}

async function cacheSet(key: string, value: string): Promise<void> {
  const redis = await getVaultRedisForCache('write');
  if (redis) {
    try {
      await redis.setex(`vmr:vault:${key}`, 300, value);
    } catch {
      vaultMemCache.delete(key);
      throw new VaultCacheError('write');
    }
  }
  // Publish locally only after Redis acknowledges the same plaintext. A failed
  // SETEX must not leave either tier serving a value the other tier lacks.
  vaultMemCache.set(key, { value, exp: Date.now() + VAULT_CACHE_TTL_MS });
  if (vaultMemCache.size > 1000) {
    const now = Date.now();
    for (const [k, v] of vaultMemCache.entries()) if (v.exp < now) vaultMemCache.delete(k);
  }
}

/** Clear one known cache entry, or the whole vault cache namespace, in Redis and memory. */
export async function clearVaultCache(key?: string): Promise<void> {
  if (key !== undefined) {
    vaultMemCache.delete(key);
    const redis = await getVaultRedisForCache('invalidate');
    if (redis) {
      try {
        await redis.del(`vmr:vault:${key}`);
      } catch {
        throw new VaultCacheError('invalidate');
      }
    }
    return;
  }

  vaultMemCache.clear();
  const redis = await getVaultRedisForCache('invalidate');
  if (!redis) return;
  if (typeof redis.scan !== 'function') {
    // Without SCAN there is no way to prove the namespace is empty. A partial
    // clear must not be reported as a successful whole-cache invalidation.
    throw new VaultCacheError('invalidate');
  }
  try {
    let cursor = '0';
    do {
      const [next, keys] = await redis.scan(cursor, 'MATCH', 'vmr:vault:*', 'COUNT', 100);
      if (Array.isArray(keys) && keys.length > 0) await redis.del(...keys);
      cursor = String(next);
    } while (cursor !== '0');
  } catch {
    throw new VaultCacheError('invalidate');
  }
}

// fallback in-memory when no database is configured (explicit demo mode)
const fallbackStore = new Map<string, string>();

/**
 * Test-only store seam. A static ESM import cannot be replaced reliably by a
 * late `vi.mock` in this repo's module graph (the suite measured the real
 * Prisma client being called), so the vault exposes the same narrow seam shape
 * used by the transport and worker tests. It is a no-op outside a test run.
 */
type VaultStoreForTests = { available(): Promise<boolean>; db: any };
let vaultStoreOverrideForTests: VaultStoreForTests | null = null;
export function __setVaultStoreForTests(store: VaultStoreForTests | null): void {
  if (store && process.env.NODE_ENV !== 'test' && !process.env.VITEST) return;
  vaultStoreOverrideForTests = store;
}
async function vaultDbAvailable(): Promise<boolean> {
  if (!process.env.DATABASE_URL?.trim()) return false;
  return vaultStoreOverrideForTests ? vaultStoreOverrideForTests.available() : isDbAvailable();
}
function vaultDb(): any {
  return vaultStoreOverrideForTests ? vaultStoreOverrideForTests.db : (prisma as any);
}

/**
 * Per-key serialization within ONE process. Without this, a reader can decrypt
 * a row, a writer can delete/replace it and clear the cache, and the reader can
 * then repopulate the cache with old plaintext. This lock is single-instance
 * only: it does not serialize multiple backend processes. Multi-instance
 * deployments rely on the shared Redis cache and fail closed when configured
 * Redis is unavailable; they still need a distributed lock or versioned cache
 * keys to eliminate cross-process read/write races completely.
 *
 * Every operation that touches a row or its plaintext cache takes this lock.
 */
const vaultLocks = new Map<string, Promise<void>>();
async function withVaultLock<T>(key: string, fn: () => Promise<T>): Promise<T> {
  const previous = vaultLocks.get(key) || Promise.resolve();
  let release!: () => void;
  const current = new Promise<void>((resolve) => { release = resolve; });
  vaultLocks.set(key, current);
  await previous;
  try {
    return await fn();
  } finally {
    release();
    if (vaultLocks.get(key) === current) vaultLocks.delete(key);
  }
}

/**
 * Persist secret at rest (encrypt then upsert SecretVault)
 */
export async function setSecret(key: string, plaintext: string): Promise<void> {
  return withVaultLock(key, async () => {
    const enc = await seal(plaintext, key);
    const dbConfigured = Boolean(process.env.DATABASE_URL?.trim());
    if (dbConfigured) {
      if (!(await vaultDbAvailable())) {
        await clearVaultCache(key);
        throw new Error('Database unavailable; refusing to store a durable secret only in memory');
      }
      const db: any = vaultDb();
      if (!db.secretVault) throw new Error('SecretVault model is unavailable');
      // Invalidate before the durable mutation. If DEL fails, the old row and
      // old cache remain consistent; if the later write fails, the cache is
      // merely cold and the authoritative row can safely repopulate it.
      await clearVaultCache(key);
      await db.secretVault.upsert({
        where: { key },
        update: { value: enc },
        create: { key, value: enc },
      });
      fallbackStore.delete(key);
      await cacheSet(key, plaintext);
      return;
    }

    await clearVaultCache(key);
    fallbackStore.set(key, enc);
    await cacheSet(key, plaintext);
  });
}

/**
 * Retrieve secret: tries DB (decrypt) → env fallback, caches 5m in Redis/memory.
 * On a cache miss, a configured database that is unavailable, unreadable, or
 * missing its model fails closed; only a genuinely missing row may use the
 * environment fallback. Never logs plaintext.
 */
export async function getSecret(key: string): Promise<string | null> {
  return withVaultLock(key, async () => {
    const cached = await cacheGet(key);
    if (cached !== null) return cached;

    const dbConfigured = Boolean(process.env.DATABASE_URL?.trim());
    if (dbConfigured) {
      if (!(await vaultDbAvailable())) {
        throw new Error('Database unavailable; refusing to read a durable secret from environment or memory fallback');
      }
      const db: any = vaultDb();
      if (!db.secretVault) throw new Error('SecretVault model is unavailable');
      let row: any = null;
      try {
        row = await db.secretVault.findUnique({ where: { key } });
      } catch {
        throw new Error('Database read failed; refusing to read a durable secret from environment fallback');
      }
      if (row) {
        const plain = await open(row.value, key);
        await cacheSet(key, plain);
        return plain;
      }
    } else {
      const enc = fallbackStore.get(key);
      if (enc) {
        const plain = await open(enc, key);
        await cacheSet(key, plain);
        return plain;
      }
    }

    // Env fallback
    const envVal = process.env[key];
    if (envVal !== undefined) {
      await cacheSet(key, envVal);
      return envVal;
    }
    return null;
  });
}

export interface SecretRewrapCounts {
  scanned: number;
  rewrapped: number;
  alreadyActive: number;
  conflicts: number;
  failed: number;
}

/** Delete a SecretVault row (or demo fallback) and invalidate its plaintext cache. */
export async function deleteSecret(key: string): Promise<void> {
  return withVaultLock(key, async () => {
    const dbConfigured = Boolean(process.env.DATABASE_URL?.trim());
    const dbAvailable = dbConfigured && await vaultDbAvailable();
    if (dbConfigured && !dbAvailable) {
      throw new Error('Database unavailable; refusing to report a durable secret as deleted');
    }

    const db: any = dbAvailable ? vaultDb() : null;
    if (dbAvailable && !db.secretVault) throw new Error('SecretVault model is unavailable');

    let writeFailure: unknown;
    // Prove invalidation before deleting the authoritative row. A failed DEL
    // aborts the operation, so Redis cannot outlive a successfully deleted row.
    await clearVaultCache(key);
    if (dbAvailable) {
      try {
        await db.secretVault.deleteMany({ where: { key } });
      } catch (error) {
        writeFailure = error;
      }
    }
    fallbackStore.delete(key);
    if (writeFailure) throw writeFailure;
  });
}

/**
 * A security-relevant vault mutation can commit its audit row in the SAME
 * database transaction. The shape is intentionally local to this module (the
 * audit module imports lib/db, so a static import here would create a cycle).
 */
export interface VaultAuditEntry {
  action: string;
  targetType: string;
  targetId?: string;
  actorId?: string | null;
  beforeJson?: any;
  afterJson?: any;
  tenantId?: string;
}

async function appendVaultAudit(tx: any, audit: VaultAuditEntry): Promise<void> {
  const mod: any = await import('../modules/audit/routes.js');
  await mod.appendAuditDurable(tx, audit);
}

/** Set a secret and its audit event in ONE database transaction. */
export async function setSecretAudited(key: string, plaintext: string, audit: VaultAuditEntry): Promise<void> {
  return withVaultLock(key, async () => {
    const enc = await seal(plaintext, key);
    if (!process.env.DATABASE_URL?.trim()) {
      throw new Error('Audited vault writes require a configured database');
    }
    if (!(await vaultDbAvailable())) {
      throw new Error('Database unavailable; refusing an unaudited vault write');
    }
    const db: any = vaultDb();
    if (!db.secretVault) throw new Error('SecretVault model is unavailable');
    await clearVaultCache(key);
    await db.$transaction(async (tx: any) => {
      await tx.secretVault.upsert({ where: { key }, update: { value: enc }, create: { key, value: enc } });
      await appendVaultAudit(tx, audit);
    }, { timeout: 15000 });
    fallbackStore.delete(key);
    await cacheSet(key, plaintext);
  });
}

/** Delete a secret and record the cleared state in ONE database transaction. */
export async function deleteSecretAudited(key: string, audit: VaultAuditEntry): Promise<void> {
  return withVaultLock(key, async () => {
    if (!process.env.DATABASE_URL?.trim()) {
      throw new Error('Audited vault writes require a configured database');
    }
    if (!(await vaultDbAvailable())) {
      throw new Error('Database unavailable; refusing to report a durable secret as deleted');
    }
    const db: any = vaultDb();
    if (!db.secretVault) throw new Error('SecretVault model is unavailable');
    await clearVaultCache(key);
    await db.$transaction(async (tx: any) => {
      const removed = await tx.secretVault.deleteMany({ where: { key } });
      // A clear of a field that was never stored changes no state and must not
      // claim a deletion in the chain. The earlier code audited unconditionally,
      // so a repeated empty PUT produced a second `credential_cleared` event.
      if (removed.count > 0) await appendVaultAudit(tx, audit);
    }, { timeout: 15000 });
    fallbackStore.delete(key);
  });
}

function rewrapCiphertext(
  ciphertext: string,
  keyName: string,
  ring: VaultKeyRing,
): { ciphertext: string; alreadyActive: boolean } {
  if (isEnvelope(ciphertext) && envelopeKeyId(ciphertext) === ring.activeKeyId) {
    // Rotation is also an integrity pass: a structurally valid but tampered
    // active envelope must be counted as failed, not silently skipped.
    openEnvelope(ciphertext, keyName, ring);
    return { ciphertext, alreadyActive: true };
  }
  return {
    ciphertext: sealEnvelope(openWithRing(ciphertext, keyName, ring), keyName, ring),
    alreadyActive: false,
  };
}

/**
 * Re-encrypt every SecretVault value under the active key. The update predicate
 * includes the ciphertext that was read, so a concurrent setSecret wins instead
 * of being overwritten. No schema column is needed: the kid lives in the value.
 */
export async function rewrapAllSecrets(): Promise<SecretRewrapCounts> {
  const ring = loadVaultKeyRing();
  const counts: SecretRewrapCounts = { scanned: 0, rewrapped: 0, alreadyActive: 0, conflicts: 0, failed: 0 };
  const dbConfigured = Boolean(process.env.DATABASE_URL?.trim());
  const dbAvailable = await vaultDbAvailable();
  if (dbConfigured && !dbAvailable) {
    throw new Error('Database unavailable; refusing to report a secret keyset as rotated');
  }
  const db: any = vaultDb();
  if (dbConfigured && dbAvailable && !db.secretVault) {
    throw new Error('SecretVault model is unavailable');
  }

  if (!dbAvailable) {
    for (const key of [...fallbackStore.keys()]) {
      counts.scanned += 1;
      try {
        await withVaultLock(key, async () => {
          const value = fallbackStore.get(key);
          if (value === undefined) {
            counts.conflicts += 1;
            return;
          }
          const next = rewrapCiphertext(value, key, ring);
          if (next.alreadyActive) {
            counts.alreadyActive += 1;
            return;
          }
          await clearVaultCache(key);
          fallbackStore.set(key, next.ciphertext);
          counts.rewrapped += 1;
        });
      } catch {
        counts.failed += 1;
      }
    }
    return counts;
  }

  // Refuse BEFORE the first SecretVault write. Rotation is one verdict across
  // several ciphertext stores: if the AI/thread delegates are missing we cannot
  // know the keyset is complete, so a partial pass must not look like progress.
  // The old placement (after the generic-vault loop) rewrapped and cached rows
  // and only then threw, leaving the route a 500 over a half-applied pass.
  if (!db.aiCredential || !db.aiThread || !db.aiThreadMessage) {
    throw new Error('AiCredential/AiThread models are unavailable');
  }

  const rows: Array<{ key: string; value: string }> = await db.secretVault.findMany({
    select: { key: true, value: true },
  });
  for (const row of rows) {
    counts.scanned += 1;
    try {
      await withVaultLock(row.key, async () => {
        const next = rewrapCiphertext(row.value, row.key, ring);
        if (next.alreadyActive) {
          counts.alreadyActive += 1;
          return;
        }
        await clearVaultCache(row.key);
        const updated = await db.secretVault.updateMany({
          where: { key: row.key, value: row.value },
          data: { value: next.ciphertext },
        });
        if (updated.count === 1) {
          counts.rewrapped += 1;
        } else {
          counts.conflicts += 1;
        }
      });
    } catch {
      counts.failed += 1;
    }
  }

  // AI credentials use their own AAD and never enter the plaintext vault cache,
  // but they share the same KEK ring. Dynamic import avoids vault <-> AI crypto
  // runtime cycle; per-row AI failures/conflicts join the same incomplete verdict.
  // Thread titles and messages do the same, so a half-rotated keyset cannot be
  // reported as complete. The delegate guard above already proved both models
  // exist before the first SecretVault write.
  const ai = await import('../modules/ai/crypto.js');
  const aiCounts = await ai.rewrapAiCredentials(ring, db);
  const threadCounts = await ai.rewrapAiThreadMessages(ring, db);
  for (const partial of [aiCounts, threadCounts]) {
    counts.scanned += partial.scanned;
    counts.rewrapped += partial.rewrapped;
    counts.alreadyActive += partial.alreadyActive;
    counts.conflicts += partial.conflicts;
    counts.failed += partial.failed;
  }
  return counts;
}
