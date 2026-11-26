/**
 * ONE shared lazy Redis client for the backend process.
 *
 * - Created on first use, only when REDIS_URL is set. REDIS_URL absent →
 *   every accessor returns null immediately (today's single-instance behavior).
 * - Connect timeout ~2s; unreachable Redis → null so callers fall back to
 *   in-memory behavior. Failures are logged once per outage episode and never
 *   thrown into requests.
 * - No new required env vars. Only REDIS_URL (already wired by docker-compose).
 *
 * NOTE: realtime pub/sub gets a dedicated `duplicate()` subscriber connection
 * via getSharedSubscriber(). That is a Redis protocol requirement — a
 * connection in subscriber mode cannot run regular commands — not a second
 * pool: there is exactly one command connection + one subscriber connection,
 * both process-wide singletons. (cache.ts keeps its own pre-existing client;
 * see task notes — it was verified working and left untouched.)
 */
import { Redis } from 'ioredis';
import pino from 'pino';

const logger = pino({ level: process.env.LOG_LEVEL || 'info' });

const CONNECT_TIMEOUT_MS = 2000;
const NEGATIVE_CACHE_MS = 30000;

let client: any = null;
let subscriber: any = null;
let readyWait: Promise<unknown> | null = null;
let subscriberWait: Promise<any | null> | null = null;
let warned = false;
let negativeUntil = 0;
let negativeUrl = '';

function logWarnOnce(msg: string): void {
  if (warned) return;
  warned = true;
  logger.warn(msg);
}

function createClient(url: string): any {
  const c: any = new Redis(url, {
    connectTimeout: CONNECT_TIMEOUT_MS,
    maxRetriesPerRequest: 1,
    enableOfflineQueue: false, // fail fast — callers fall back to memory
    retryStrategy: () => null, // no endless reconnects — fail back to memory
    // Connect EXPLICITLY in getSharedRedis and await readiness. `lazyConnect:false`
    // plus an immediate PING was a permanent failure: with enableOfflineQueue off,
    // ioredis rejects a command issued while the socket is still `connecting`, so a
    // perfectly healthy Redis was reported unreachable and callers fell back to
    // memory. The vault turns that fallback into a fail-closed 503, so every
    // configured-Redis deployment could not store a secret.
    lazyConnect: true,
  });
  // 'error' must always have a listener or Node throws on disconnects.
  c.on('error', () => {
    logWarnOnce('[redis] Redis error — degraded to in-memory fallbacks (single instance mode)');
  });
  return c;
}

function dropClient(): void {
  if (client) {
    try { client.disconnect(); } catch { /* already gone */ }
    client = null;
  }
  readyWait = null;
}

function dropSubscriber(): void {
  if (subscriber) {
    try { subscriber.disconnect(); } catch { /* already gone */ }
    subscriber = null;
  }
  subscriberWait = null;
}

/**
 * Async accessor: resolves to a READY shared client, or null when Redis is
 * absent/unreachable (callers must use in-memory behavior). Never throws.
 */
export async function getSharedRedis(): Promise<any | null> {
  const url = process.env.REDIS_URL;
  if (!url) return null;
  if (client && client.status === 'ready') return client;
  if (client && (client.status === 'end' || client.status === 'close')) dropClient();
  // The negative cache is keyed to the URL that failed. Switching REDIS_URL must
  // not inherit a refusal from the previous endpoint.
  if (Date.now() < negativeUntil && negativeUrl === url) return null;
  try {
    if (!client) client = createClient(url);
    if (client.status !== 'ready') {
      // One shared connect() promise: concurrent first callers must not each call
      // connect() on the same socket (ioredis rejects the second as "already
      // connecting"). Resolves when the client is READY; rejects on refusal.
      if (!readyWait) {
        readyWait = Promise.resolve(client.connect()).finally(() => { readyWait = null; });
      }
      await readyWait;
    }
    if (!client || client.status !== 'ready') throw new Error('redis did not reach ready');
    warned = false; // healthy again — a future outage may log once more
    negativeUntil = 0;
    negativeUrl = '';
    return client;
  } catch {
    logWarnOnce('[redis] REDIS_URL set but unreachable — using in-memory fallbacks (single instance mode)');
    negativeUntil = Date.now() + NEGATIVE_CACHE_MS;
    negativeUrl = url;
    dropClient();
    return null;
  }
}

/**
 * Dedicated subscriber-mode connection for realtime pub/sub (see module note).
 * Resolves to a READY subscriber, or null when Redis is absent/unreachable.
 * Message routing stays in realtime.ts — this only manages the connection.
 * Never throws.
 */
export async function getSharedSubscriber(): Promise<any | null> {
  if (subscriber && subscriber.status === 'ready') return subscriber;
  // A concurrent caller must join the in-flight attempt. Assigning `subscriber`
  // only after readiness meant every poller that arrived before that point
  // created its own duplicate(), and only the last one was stored — the losers
  // stayed connected (and later psubscribed) as orphan consumers.
  if (subscriberWait) return subscriberWait;
  if (subscriber) dropSubscriber();
  const pending = (async () => {
    const shared = await getSharedRedis();
    if (!shared || typeof shared.duplicate !== 'function') return null;
    let sub: any = null;
    try {
      sub = shared.duplicate();
      sub.on('error', () => { /* non-fatal; waiters fall back to timeout + DB re-check */ });
      // duplicate() inherits lazyConnect, so the copy starts in `wait` and would
      // otherwise never connect (the old polling loop only waited for `ready`).
      if (sub.status === 'wait') await sub.connect();
      await Promise.race([
        (async () => {
          for (;;) {
            const st = sub.status;
            if (st === 'ready') return;
            if (st === 'end' || st === 'close') throw new Error('subscriber closed');
            await new Promise((r) => setTimeout(r, 50));
          }
        })(),
        new Promise((_, rej) => setTimeout(() => rej(new Error('subscriber timeout')), CONNECT_TIMEOUT_MS)),
      ]);
      subscriber = sub;
      return sub;
    } catch {
      if (sub) { try { sub.disconnect(); } catch { /* already gone */ } }
      return null;
    }
  })();
  subscriberWait = pending;
  try {
    return await pending;
  } finally {
    if (subscriberWait === pending) subscriberWait = null;
  }
}

/** Test hook: drop cached connections/state. Not used in production. */
export function __resetSharedRedisForTests(): void {
  dropSubscriber();
  dropClient();
  warned = false;
  negativeUntil = 0;
  negativeUrl = '';
}
