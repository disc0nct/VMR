import 'dotenv/config';
import crypto from 'node:crypto';
import { prisma, isDbAvailable } from './prisma.js';

/**
 * Vault — AES-GCM-256 at rest for secrets (WEBHOOK_SECRET, JWT_SECRET, ENROLL_TOKEN_SECRET, etc.)
 * - Key from VAULT_MASTER_KEY (hex 64 or raw) else derive from JWT_SECRET via sha256 for lab
 * - Storage format iv:cipher:tag hex (iv 12 bytes, tag 16 bytes)
 * - Persisted in SecretVault table (key @id, value ciphertext) with isSqlite String guard (value is String already)
 * - getSecret tries DB (decrypt), then env fallback, caches in Redis 5m (or memory)
 * - Never logs plaintext
 */

const VAULT_CACHE_TTL_MS = 5 * 60 * 1000; // 5m per spec

function getVaultKey(): Buffer {
  const master = process.env.VAULT_MASTER_KEY;
  if (master) {
    // hex64 → 32 bytes
    if (/^[0-9a-fA-F]{64}$/.test(master)) return Buffer.from(master, 'hex');
    // otherwise hash to 32 bytes (lab / raw string)
    return crypto.createHash('sha256').update(master).digest();
  }
  // Fail-closed in production: deriving the vault key from JWT_SECRET means
  // one leaked JWT secret decrypts the entire SecretVault.
  if (process.env.NODE_ENV === 'production') {
    throw new Error('VAULT_MASTER_KEY is required in production (64-hex). Refusing to derive vault key from JWT_SECRET.');
  }
  const raw = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min_for_local';
  // Lab/dev only: warn once so operators notice weak key separation.
  if (!(globalThis as any).__vmrVaultWarned) {
    (globalThis as any).__vmrVaultWarned = true;
    try { console.warn('[vault] VAULT_MASTER_KEY not set — deriving lab key from JWT_SECRET. Set VAULT_MASTER_KEY in production.'); } catch {}
  }
  return crypto.createHash('sha256').update(raw).digest();
}

export function isVaultConfigured(): boolean {
  return !!process.env.VAULT_MASTER_KEY;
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

export async function seal(plaintext: string): Promise<string> {
  const key = getVaultKey();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const enc = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString('hex')}:${enc.toString('hex')}:${tag.toString('hex')}`;
}

export async function open(ciphertext: string): Promise<string> {
  const key = getVaultKey();
  const parts = ciphertext.split(':');
  if (parts.length !== 3) throw new Error('Invalid vault ciphertext format');
  const [ivHex, encHex, tagHex] = parts;
  const iv = Buffer.from(ivHex, 'hex');
  const enc = Buffer.from(encHex, 'hex');
  const tag = Buffer.from(tagHex, 'hex');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);
  const dec = Buffer.concat([decipher.update(enc), decipher.final()]);
  return dec.toString('utf8');
}

// --- Cache (Redis 5m else memory) — consolidated on shared client (1 conn, not 3) ---
const vaultMemCache = new Map<string, { value: string; exp: number }>();

async function getVaultRedis(): Promise<any> {
  try {
    const { getSharedRedis } = await import('./redis-shared.js');
    return await getSharedRedis();
  } catch { return null; }
}

async function cacheGet(key: string): Promise<string | null> {
  const mem = vaultMemCache.get(key);
  if (mem && Date.now() < mem.exp) return mem.value;
  if (mem) vaultMemCache.delete(key);
  const redis = await getVaultRedis();
  if (redis) {
    try {
      const v: string | null = await redis.get(`vmr:vault:${key}`);
      if (v !== null) {
        vaultMemCache.set(key, { value: v, exp: Date.now() + VAULT_CACHE_TTL_MS });
        return v;
      }
    } catch {}
  }
  return null;
}

async function cacheSet(key: string, value: string): Promise<void> {
  vaultMemCache.set(key, { value, exp: Date.now() + VAULT_CACHE_TTL_MS });
  // prune if large
  if (vaultMemCache.size > 1000) {
    const now = Date.now();
    for (const [k, v] of vaultMemCache.entries()) if (v.exp < now) vaultMemCache.delete(k);
  }
  const redis = await getVaultRedis();
  if (redis) {
    try {
      await redis.setex(`vmr:vault:${key}`, 300, value);
    } catch {}
  }
}

export function clearVaultCache(): void {
  vaultMemCache.clear();
}

// fallback in-memory when DB unavailable
const fallbackStore = new Map<string, string>();

/**
 * Persist secret at rest (encrypt then upsert SecretVault)
 */
export async function setSecret(key: string, plaintext: string): Promise<void> {
  const enc = await seal(plaintext);
  await cacheSet(key, plaintext);
  if (await isDbAvailable()) {
    try {
      const db: any = prisma as any;
      if (db.secretVault) {
        await db.secretVault.upsert({
          where: { key },
          update: { value: enc },
          create: { key, value: enc },
        });
        return;
      }
      // if model missing, fall through to fallback
    } catch {}
  }
  fallbackStore.set(key, enc);
}

/**
 * Retrieve secret: tries DB (decrypt) → env fallback, caches 5m in Redis/memory
 * Never logs plaintext
 */
export async function getSecret(key: string): Promise<string | null> {
  const cached = await cacheGet(key);
  if (cached !== null) return cached;

  // Try DB
  if (await isDbAvailable()) {
    try {
      const db: any = prisma as any;
      if (db.secretVault) {
        const row: any = await db.secretVault.findUnique({ where: { key } });
        if (row?.value) {
          try {
            const plain = await open(row.value);
            await cacheSet(key, plain);
            return plain;
          } catch {
            // decrypt fail → treat as missing
          }
        }
      }
    } catch {}
  } else {
    const enc = fallbackStore.get(key);
    if (enc) {
      try {
        const plain = await open(enc);
        await cacheSet(key, plain);
        return plain;
      } catch {}
    }
  }

  // Env fallback
  const envVal = process.env[key];
  if (envVal !== undefined) {
    await cacheSet(key, envVal);
    return envVal;
  }
  return null;
}
