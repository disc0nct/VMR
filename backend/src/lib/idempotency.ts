import crypto from 'node:crypto';
import { prisma, isDbAvailable } from './prisma.js';
import { isSqliteUrl, parseJsonField } from './db.js';

/**
 * IdempotencyKey header handling (key+hash(payload) 24h, 409 duplicate)
 * Air-gapped: DB primary with in-memory fallback. Windows sqlite String guard.
 */

const TTL_MS = 24 * 60 * 60 * 1000;

type StoreEntry = { payloadHash: string; createdAt: number; expiresAt: number; responseJson?: any; key: string };

const memStore = new Map<string, StoreEntry>();

function hashPayload(payload: any): string {
  const str = typeof payload === 'string' ? payload : JSON.stringify(payload ?? {});
  return crypto.createHash('sha256').update(str).digest('hex').slice(0, 16);
}

function compositeId(key: string, payloadHash: string): string {
  return `${key}:${payloadHash}`;
}

function isExpired(e: StoreEntry): boolean {
  return Date.now() > e.expiresAt;
}

export async function checkIdempotency(key: string, payload: any): Promise<{ duplicate: boolean; existing?: StoreEntry; payloadHash: string; composite: string }> {
  if (!key) return { duplicate: false, payloadHash: hashPayload(payload), composite: '' };
  const payloadHash = hashPayload(payload);
  const id = compositeId(key, payloadHash);
  // Try DB first
  if (await isDbAvailable()) {
    try {
      const row: any = await prisma.$queryRaw`SELECT * FROM "IdempotencyKey" WHERE id = ${id} LIMIT 1` as any;
      // Prisma raw returns array
      // Fallback to findUnique if raw fails
    } catch {}
    try {
      // Use Prisma model if exists - else catch
      const found: any = await (prisma as any).idempotencyKey?.findUnique?.({ where: { id } });
      if (found) {
        const exp = found.expiresAt ? new Date(found.expiresAt).getTime() : 0;
        if (Date.now() < exp) {
          return { duplicate: true, existing: { payloadHash, createdAt: new Date(found.createdAt).getTime(), expiresAt: exp, responseJson: parseJsonField(found.responseJson), key }, payloadHash, composite: id };
        } else {
          // expired -> clean
          try { await (prisma as any).idempotencyKey.delete({ where: { id } }); } catch {}
        }
      }
    } catch {
      // model may not exist -> fallback to mem
    }
  }
  // memory fallback
  const mem = memStore.get(id);
  if (mem && !isExpired(mem)) {
    return { duplicate: true, existing: mem, payloadHash, composite: id };
  }
  if (mem && isExpired(mem)) memStore.delete(id);
  return { duplicate: false, payloadHash, composite: id };
}

export async function storeIdempotency(key: string, payload: any, responseJson?: any): Promise<void> {
  if (!key) return;
  const payloadHash = hashPayload(payload);
  const id = compositeId(key, payloadHash);
  const now = Date.now();
  const entry: StoreEntry = { key, payloadHash, createdAt: now, expiresAt: now + TTL_MS, responseJson };
  // memory
  memStore.set(id, entry);
  // prune expired
  for (const [k, v] of memStore.entries()) if (isExpired(v)) memStore.delete(k);
  if (memStore.size > 1000) {
    // keep only last 800
    const keys = Array.from(memStore.keys()).slice(0, 200);
    for (const k of keys) memStore.delete(k);
  }
  if (await isDbAvailable()) {
    try {
      const isSqlite = isSqliteUrl();
      const data: any = {
        id,
        key,
        payloadHash,
        createdAt: new Date(now),
        expiresAt: new Date(now + TTL_MS),
        responseJson: responseJson == null ? null : (isSqlite ? JSON.stringify(responseJson) : responseJson),
      };
      // Upsert if model exists
      if ((prisma as any).idempotencyKey) {
        await (prisma as any).idempotencyKey.upsert({
          where: { id },
          update: { expiresAt: data.expiresAt, responseJson: data.responseJson },
          create: data,
        });
      }
    } catch (e) {
      // ignore DB errors (model missing etc)
    }
  }
}

export function getIdempotencyKeyFromReq(req: any): string | null {
  const h = req.headers['idempotency-key'] || req.headers['x-idempotency-key'] || req.headers['Idempotency-Key'] || req.headers['X-Idempotency-Key'];
  if (typeof h === 'string' && h.trim()) return h.trim();
  if (Array.isArray(h) && h[0]) return String(h[0]).trim();
  return null;
}

export function extractPayloadForIdempotency(req: any): any {
  return req.body ?? {};
}

// Periodic cleanup (optional, called by cron)
export function cleanupMemStore(): void {
  for (const [k, v] of memStore.entries()) if (isExpired(v)) memStore.delete(k);
}
