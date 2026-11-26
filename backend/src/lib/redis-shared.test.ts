/**
 * `getSharedRedis` must resolve a HEALTHY Redis, not merely a configured one.
 *
 * THE DEFECT. The client was created with `lazyConnect: false` and the accessor
 * immediately sent `PING`. ioredis was still in `connecting`, and because
 * `enableOfflineQueue` is deliberately off, it rejected that command with
 * "Stream isn't writeable and enableOfflineQueue options is false". The accessor
 * treated the rejection as "unreachable" and returned null for the lifetime of
 * the negative cache, so a perfectly healthy Redis was never used.
 *
 * WHY IT MATTERED BEYOND A MISSED CACHE. `lib/vault.ts` treats a CONFIGURED but
 * unavailable shared cache as fatal: with both DATABASE_URL and REDIS_URL set, a
 * vault mutation answers 503 `VAULT_WRITE_FAILED` rather than risk stale shared
 * plaintext. So the defect made every integration-credential write impossible in
 * exactly the deployment shape the cache exists for.
 *
 * THE TEST IS BEHAVIOURAL. It runs a real TCP listener that speaks enough RESP
 * for ioredis, so the assertion covers the actual client state machine rather
 * than a mock that cannot reproduce "command sent before ready".
 */
import { describe, it, expect, afterEach, beforeEach, vi } from 'vitest';
import { createServer, type Server, type Socket } from 'node:net';
import type { AddressInfo } from 'node:net';
import {
  getSharedRedis,
  getSharedSubscriber,
  __resetSharedRedisForTests,
} from './redis-shared.js';

const priorRedisUrl = process.env.REDIS_URL;
let fake: FakeRedis | null = null;

interface FakeRedis {
  url: string;
  commands: string[][];
  connections: number;
  close(): Promise<void>;
}

/** Parse one complete RESP array command; null when more bytes are needed. */
function readCommand(buf: Buffer): { args: string[]; consumed: number } | null {
  let at = 0;
  const line = (): string | null => {
    const end = buf.indexOf('\r\n', at);
    if (end < 0) return null;
    const text = buf.subarray(at, end).toString('utf8');
    at = end + 2;
    return text;
  };
  const header = line();
  if (header === null) return null;
  if (!header.startsWith('*')) return null;
  const count = Number(header.slice(1));
  if (!Number.isInteger(count) || count < 1) return null;
  const args: string[] = [];
  for (let i = 0; i < count; i++) {
    const lenLine = line();
    if (lenLine === null) return null;
    if (!lenLine.startsWith('$')) return null;
    const length = Number(lenLine.slice(1));
    if (!Number.isInteger(length) || length < 0) return null;
    if (buf.length < at + length + 2) return null;
    args.push(buf.subarray(at, at + length).toString('utf8'));
    at += length + 2;
  }
  return { args, consumed: at };
}

function startFakeRedis(port = 0): Promise<FakeRedis> {
  const commands: string[][] = [];
  const sockets = new Set<Socket>();
  let connections = 0;
  const server: Server = createServer((socket) => {
    connections += 1;
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
    let pending = Buffer.alloc(0);
    socket.on('data', (chunk) => {
      pending = Buffer.concat([pending, chunk]);
      for (;;) {
        const parsed = readCommand(pending);
        if (!parsed) return;
        pending = pending.subarray(parsed.consumed);
        commands.push(parsed.args);
        const name = (parsed.args[0] || '').toUpperCase();
        socket.write(name === 'PING' ? '+PONG\r\n' : '+OK\r\n');
      }
    });
  });
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, '127.0.0.1', () => {
      const bound = (server.address() as AddressInfo).port;
      resolve({
        url: `redis://127.0.0.1:${bound}`,
        commands,
        get connections() { return connections; },
        close: () => new Promise<void>((done) => {
          for (const socket of sockets) socket.destroy();
          server.close(() => done());
        }),
      });
    });
  });
}

beforeEach(() => {
  __resetSharedRedisForTests();
});

afterEach(async () => {
  __resetSharedRedisForTests();
  if (fake) {
    await fake.close();
    fake = null;
  }
  if (priorRedisUrl === undefined) delete process.env.REDIS_URL;
  else process.env.REDIS_URL = priorRedisUrl;
});

describe('the shared Redis accessor reports readiness, not configuration', () => {
  it('resolves a healthy server as READY and can run a command on it', async () => {
    fake = await startFakeRedis();
    process.env.REDIS_URL = fake.url;

    const redis = await getSharedRedis();

    // The regression: the old accessor returned null here on every call.
    expect(redis).not.toBeNull();
    expect(redis.status).toBe('ready');
    // Positive control: the client is genuinely serving commands, not merely
    // reporting a status. The server records what it actually received.
    expect(await redis.ping()).toBe('PONG');
    expect(fake.commands.some((args) => args[0]?.toUpperCase() === 'PING')).toBe(true);
  });

  it('reuses the ready client instead of reconnecting per call', async () => {
    fake = await startFakeRedis();
    process.env.REDIS_URL = fake.url;

    const first = await getSharedRedis();
    const second = await getSharedRedis();

    expect(first).not.toBeNull();
    expect(second).toBe(first);
  });

  it('returns null for an unreachable server, then recovers once it is reachable', async () => {
    // Reserve and release a port so the refusal target is a real closed port,
    // not a guess that another process might be listening on.
    const closed = await startFakeRedis();
    const closedUrl = closed.url;
    await closed.close();
    process.env.REDIS_URL = closedUrl;

    expect(await getSharedRedis()).toBeNull();

    // The recovery half is the positive control: the same accessor that just
    // failed must succeed against a listener, so `null` above cannot pass for
    // "the accessor never connects to anything".
    __resetSharedRedisForTests();
    fake = await startFakeRedis();
    process.env.REDIS_URL = fake.url;
    expect(await getSharedRedis()).not.toBeNull();
  });

  it('hands out a READY subscriber connection', async () => {
    fake = await startFakeRedis();
    process.env.REDIS_URL = fake.url;

    const subscriber = await getSharedSubscriber();

    // duplicate() inherits lazyConnect; without an explicit connect it stays in
    // `wait` forever and the old polling loop timed out and returned null.
    expect(subscriber).not.toBeNull();
    expect(subscriber.status).toBe('ready');
  });

  it('deduplicates concurrent first clients and concurrent subscriber attempts', async () => {
    fake = await startFakeRedis();
    process.env.REDIS_URL = fake.url;

    const [first, second] = await Promise.all([getSharedRedis(), getSharedRedis()]);
    expect(first).not.toBeNull();
    expect(second).toBe(first);
    expect(fake.connections).toBe(1);

    const [subA, subB] = await Promise.all([getSharedSubscriber(), getSharedSubscriber()]);
    expect(subA).not.toBeNull();
    expect(subB).toBe(subA);
    // One shared command connection plus exactly one subscriber duplicate. The
    // pre-dedup code created one duplicate per concurrent caller and leaked all
    // but the last.
    expect(fake.connections).toBe(2);
  });

  it('does not carry a negative cache across a changed REDIS_URL', async () => {
    const closed = await startFakeRedis();
    const closedUrl = closed.url;
    await closed.close();
    process.env.REDIS_URL = closedUrl;
    expect(await getSharedRedis()).toBeNull();

    // No reset and no clock advance: a different endpoint must be attempted.
    fake = await startFakeRedis();
    process.env.REDIS_URL = fake.url;
    expect(await getSharedRedis()).not.toBeNull();
  });

  it('retries the same URL after the negative-cache window', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    try {
      const first = await startFakeRedis();
      const port = Number(new URL(first.url).port);
      const url = first.url;
      await first.close();
      process.env.REDIS_URL = url;
      expect(await getSharedRedis()).toBeNull();

      // Same URL, still inside the 30 s window: the refusal is reused.
      fake = await startFakeRedis(port);
      process.env.REDIS_URL = fake.url;
      expect(await getSharedRedis()).toBeNull();

      vi.setSystemTime(Date.now() + 31_000);
      expect(await getSharedRedis()).not.toBeNull();
    } finally {
      vi.useRealTimers();
    }
  });
});
