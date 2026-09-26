/**
 * P2 Task 22 - what the command bus does when the transport is unavailable.
 *
 * THE QUESTION THIS FILE ANSWERS. Four outcomes are easy to confuse on this
 * path, and the previous body could produce two of them while reporting the
 * third:
 *   1. accepted locally but never published
 *   2. published to a transport that is down
 *   3. published, and the device never acknowledged
 *   4. a negative cache that makes "transport down" look like "nothing to do"
 *
 * MEASURED BEHAVIOUR BEFORE THE FIX (broker reachable enough to accept a
 * buffer write, no local long-poll waiter):
 *   publishCommand -> { via: 'nats', delivered: true }
 * ...while `pushCommands` was never called, so no device was handed anything.
 * `nc.publish()` appends to the client's outbound buffer and returns undefined;
 * it cannot fail for a down broker, so "did not throw" was read as "delivered".
 * The harm is not cosmetic - `scan/routes.ts` gates `status:'running'` AND a
 * hashed `scan.delivered` audit on that flag, and `collectCommands` suppresses
 * re-delivery of a `running` scan for 30 minutes. So the platform recorded a
 * durable delivery that never happened and switched off the recovery path that
 * would have actually run the scan. The test below asserts the durable
 * consequence through the real route, not the return value alone.
 *
 * WHY THERE IS A SEAM. The `nats` package is an OPTIONAL dependency loaded via
 * `Function('return import("nats")')`, and vitest's module runner rejects that
 * indirection ("A dynamic import callback was not specified") - documented in
 * lib/nats-negative-cache.test.ts. Without a seam the broker-UP branch is
 * unreachable from a test, which is exactly how the original defect shipped.
 * The seam THROWS outside a test run, so it can never become a production
 * redirection (the rule the VMR_TEST_* seams follow), and one test below proves
 * it refuses.
 *
 * Hermetic: no live NATS, no Redis, no broker. DB use is confined to the
 * single route test, which uses the provisioned per-run database like every
 * other route suite.
 */
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import jwt from "jsonwebtoken";
import request from "supertest";
import { app } from "../main.js";
import { prisma } from "../lib/prisma.js";
import {
  natsFanInDrops,
  natsFanInSubscribed,
  resubscribeDelayMs,
  __resetNatsForTests,
  __setNatsConnectionForTests,
} from "../lib/nats.js";
import { publishCommand, ensureCommandBus } from "./command-bus.js";
import { hasWaiter, waitForCommands } from "../lib/realtime.js";
import { signCommandEnvelope, verifyCommandEnvelope } from "../lib/command-envelope.js";
import { serverPublicKeyB64 } from "../lib/pki.js";

const SAVED_NATS_URL = process.env.NATS_URL;
const DEV = 't22-bus-device';

/**
 * A REAL signed CommandEnvelopeV1, so the bus's own AG-001 assertion
 * (assertSignedEnvelope) is genuinely satisfied rather than warned about. An
 * unsigned fixture would make every test here measure a command the bus has
 * already flagged as not fit to send.
 */
function signedCommand(deviceId: string) {
  const now = Date.now();
  return signCommandEnvelope({
    version: 1,
    taskId: 't22-cmd-1',
    deviceId,
    tenantId: null,
    action: 'pkg_update',
    params: { pkg: 'openssl' },
    dryRun: false,
    artifacts: [],
    nonce: 't22-nonce-1',
    issuedAt: new Date(now).toISOString(),
    expiresAt: new Date(now + 300_000).toISOString(),
  });
}

const command = signedCommand(DEV);

/**
 * A stand-in for a nats.js connection. `publish` always succeeds (a buffer
 * write), and only `flush` - the round trip that makes the broker actually
 * answer - can fail. That split is the whole point: it is what lets a test
 * reproduce "the write was accepted and the broker is gone".
 */
function fakeBroker(opts: { ackPublish?: boolean } = {}) {
  const published: { subject: string; data: Uint8Array }[] = [];
  // Each subscribe() gets its OWN subscription with its own liveness flag, the
  // way a real broker hands back a live subscription after a reconnect. A
  // shared flag would make every resubscribe die instantly.
  let live: { deliver: ((m: any) => void) | null; ended: boolean } | null = null;
  const broker = {
    published,
    subscribeCalls: 0,
    publish(subject: string, data: Uint8Array) {
      published.push({ subject, data });
    },
    async flush() {
      if (opts.ackPublish === false) throw new Error('CONNECTION_CLOSED: broker unreachable');
    },
    subscribe(_subject: string) {
      broker.subscribeCalls += 1;
      const sub = { deliver: null as ((m: any) => void) | null, ended: false };
      live = sub;
      return {
        [Symbol.asyncIterator]() {
          return {
            next(): Promise<IteratorResult<any>> {
              return new Promise((resolve) => {
                if (sub.ended) return resolve({ value: undefined, done: true });
                sub.deliver = (m: any) => resolve({ value: m, done: false });
              });
            },
            return(): Promise<IteratorResult<any>> {
              sub.ended = true;
              const p = sub.deliver;
              sub.deliver = null;
              if (p) p(undefined);
              return Promise.resolve({ value: undefined, done: true });
            },
          };
        },
      };
    },
    /** Simulate the broker delivering one command to the fan-in subscriber. */
    emit(subject: string, payload: unknown) {
      live?.deliver?.({ subject, data: new TextEncoder().encode(JSON.stringify(payload)) });
    },
    /** Simulate a broker restart: the current subscription ends. */
    drop() {
      const sub = live;
      live = null;
      if (!sub) return;
      sub.ended = true;
      const p = sub.deliver;
      sub.deliver = null;
      if (p) p(undefined);
    },
    close() { broker.drop(); },
  };
  return broker;
}

beforeEach(() => {
  process.env.NATS_URL = 'nats://127.0.0.1:4299';
  __resetNatsForTests();
});

afterEach(() => {
  __resetNatsForTests();
  if (SAVED_NATS_URL === undefined) delete process.env.NATS_URL;
  else process.env.NATS_URL = SAVED_NATS_URL;
});

describe('command bus: a transport is never evidence of a delivery', () => {
  it('is handed a command the bus is willing to publish in the first place', () => {
    // Positive control for the whole file: the fixture verifies against the
    // active server key, so nothing below is measuring a command the bus would
    // have refused (assertSignedEnvelope only warns, so this cannot fail by
    // accident on a later refactor).
    expect(verifyCommandEnvelope(command, serverPublicKeyB64())).toBe(true);
  });

  it('reports NOT delivered when the broker acks but no device is long-polling', async () => {
    // Positive control: the broker really is there and really did take the write.
    const broker = fakeBroker();
    __setNatsConnectionForTests(broker);
    expect(hasWaiter(DEV)).toBe(false);

    const res = await publishCommand(DEV, command);

    expect(broker.published.map((p) => p.subject)).toEqual([`commands.${DEV}`]);
    // The broker accepted bytes. No device took them. That is not a delivery.
    expect(res.delivered).toBe(false);
    expect(res.outcome).not.toBe('nats-acked-local-delivered');
  });

  it('reports NOT delivered when the write is buffered but the broker is gone', async () => {
    // The measured defect: publish() succeeded into the buffer, flush() failed.
    const broker = fakeBroker({ ackPublish: false });
    __setNatsConnectionForTests(broker);

    const res = await publishCommand(DEV, command);

    expect(broker.published).toHaveLength(1); // the write really was accepted
    expect(res.delivered).toBe(false);
    expect(res.outcome).toBe('nats-unavailable-local-queued');
  });

  it('still hands a waiting device its command when the broker is gone', async () => {
    // The local push is the delivery; the broker is only a second hop. This is
    // the case the old body got backwards by publishing first and returning.
    const broker = fakeBroker({ ackPublish: false });
    __setNatsConnectionForTests(broker);
    const waiter = waitForCommands(DEV, 1_000);
    expect(hasWaiter(DEV)).toBe(true);

    const res = await publishCommand(DEV, command);

    expect(res.delivered).toBe(true);
    expect(await waiter).toEqual([command]);
  });

  it('serves the local long-poll even when the broker accepts the publish', async () => {
    // Both transports healthy: the local waiter must still be woken. The old
    // body returned on the NATS ack and never called pushCommands at all.
    const broker = fakeBroker();
    __setNatsConnectionForTests(broker);
    const waiter = waitForCommands(DEV, 1_000);

    const res = await publishCommand(DEV, command);

    expect(broker.published).toHaveLength(1);
    expect(res.delivered).toBe(true);
    expect(res.outcome).toBe('nats-acked-local-delivered');
    expect(await waiter).toEqual([command]);
  });

  it('never reports a delivery for a command it would not re-issue after a drop', async () => {
    // A no-waiter publish is a QUEUE state, not a loss: the row stays pending
    // and collectCommands re-delivers on the next heartbeat. The bus must say
    // queued, so a caller can tell "handed over" from "waiting for the agent".
    // NATS is configured in this file's beforeEach and no broker exists, so the
    // outcome must ALSO name the transport as unavailable rather than quietly
    // reading as a completed hand-off.
    const res = await publishCommand('t22-bus-nobody', command);
    expect(res.delivered).toBe(false);
    expect(res.outcome).toBe('nats-unavailable-local-queued');
  });
});

describe('command bus: the negative cache does not fake a delivery', () => {
  it('falls back to the local path when NATS is configured and the dial is latched off', async () => {
    // No broker is installed and the `nats` package is absent, so the dial
    // cannot succeed. Two directions, same test: a device waiting is served,
    // and a device not waiting is NOT reported delivered. The latch must not
    // turn "transport down" into "nothing to do".
    const waiting = waitForCommands(DEV, 1_000);
    const served = await publishCommand(DEV, command);
    expect(served.via).toBe('local');
    expect(served.delivered).toBe(true);
    expect(await waiting).toEqual([command]);

    const absent = await publishCommand('t22-bus-nobody', command);
    expect(absent.delivered).toBe(false);
    expect(absent.outcome).toBe('nats-unavailable-local-queued');
  });

  it('keeps the NATS fan-out off entirely when NATS_URL is unset', async () => {
    delete process.env.NATS_URL;
    const res = await publishCommand('t22-bus-nobody', command);
    expect(res.via).toBe('local');
    expect(res.outcome).toBe('local-queued');
    await expect(ensureCommandBus()).resolves.toBe(false);
  });
});

describe('command bus: fan-in liveness and bounded recovery', () => {
  it('records a dropped subscription and re-arms it', async () => {
    const broker = fakeBroker();
    __setNatsConnectionForTests(broker);

    // Positive control first: the fan-in really is live before the drop is
    // claimed, so "not subscribed" afterwards cannot pass for "never was".
    await expect(ensureCommandBus()).resolves.toBe(true);
    expect(natsFanInSubscribed()).toBe(true);
    expect(natsFanInDrops()).toBe(0);

    broker.drop();
    // The loop observes the end of the subscription; wait for that microtask.
    await new Promise((r) => setTimeout(r, 20));
    expect(natsFanInSubscribed()).toBe(false);
    expect(natsFanInDrops()).toBe(1);

    await expect(ensureCommandBus()).resolves.toBe(true);
    expect(natsFanInSubscribed()).toBe(true);
    expect(broker.subscribeCalls).toBe(2);
  });

  it('routes a broker-delivered command to the waiting device', async () => {
    const broker = fakeBroker();
    __setNatsConnectionForTests(broker);
    await ensureCommandBus();
    const waiter = waitForCommands(DEV, 1_000);

    // The fan-in is the only thing that turns a broker message into a hand-off,
    // so it is the second half of the delivery story and has to work.
    broker.emit(`commands.${DEV}`, command);
    expect(await waiter).toEqual([command]);
  });

  it('bounds the resubscribe backoff so a down broker is not hot-looped', () => {
    expect(resubscribeDelayMs(1)).toBe(1_000);
    expect(resubscribeDelayMs(2)).toBe(2_000);
    expect(resubscribeDelayMs(3)).toBe(4_000);
    // Bounded: it grows, and it stops growing.
    expect(resubscribeDelayMs(50)).toBe(60_000);
    expect(resubscribeDelayMs(500)).toBe(60_000);
  });

  it('refuses to install a stand-in broker outside a test run', () => {
    // The seam must not be a production redirection. A silent no-op here would
    // let a test believe it had a broker while the code under test had none.
    const saved = process.env.NODE_ENV;
    const savedVitest = process.env.VITEST;
    try {
      process.env.NODE_ENV = 'production';
      delete process.env.VITEST;
      expect(() => __setNatsConnectionForTests(fakeBroker())).toThrow(/test-only seam/);
    } finally {
      if (saved === undefined) delete process.env.NODE_ENV; else process.env.NODE_ENV = saved;
      if (savedVitest === undefined) delete process.env.VITEST; else process.env.VITEST = savedVitest;
    }
  });
});

describe('a down transport can never read as a delivered command (durable consequence)', () => {
  const secret = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
  const ids = { tenant: 't22-scan-tenant', device: 't22-scan-device', fingerprint: 'c'.repeat(64), user: 't22-scan-user' };
  let scanIds: string[] = [];

  function auth() {
    return `Bearer ${jwt.sign({ sub: ids.user, email: 't22@test.local', role: 'Operator', tenantId: ids.tenant, ver: 1 }, secret, { expiresIn: '1h' })}`;
  }

  beforeEach(async () => {
    scanIds = [];
    await prisma.tenant.upsert({ where: { id: ids.tenant }, update: {}, create: { id: ids.tenant, name: ids.tenant } });
    await prisma.user.upsert({ where: { id: ids.user }, update: { role: 'Operator', enabled: true, sessionVersion: 1 }, create: { id: ids.user, email: 't22@test.local', passwordHash: 'fixture', role: 'Operator', tenantId: ids.tenant, enabled: true, sessionVersion: 1 } });
    await prisma.device.upsert({ where: { id: ids.device }, update: {}, create: { id: ids.device, tenantId: ids.tenant, hostname: 't22-scan-host', os: 'Linux', osVersion: '1', arch: 'amd64', group: 'servers', certFingerprint: ids.fingerprint } as any });
  });

  afterEach(async () => {
    for (const id of scanIds) await prisma.scan.deleteMany({ where: { id } }).catch(() => {});
    await prisma.agent.deleteMany({ where: { deviceId: ids.device } }).catch(() => {});
    await prisma.device.deleteMany({ where: { id: ids.device } }).catch(() => {});
    await prisma.user.deleteMany({ where: { id: ids.user } }).catch(() => {});
    await prisma.tenant.deleteMany({ where: { id: ids.tenant } }).catch(() => {});
  });

  it('leaves a trigger undelivered-but-recoverable when the broker is down', async () => {
    // The transport accepts the write, then the broker round trip fails.
    __setNatsConnectionForTests(fakeBroker({ ackPublish: false }));

    const res = await request(app).post('/api/v1/scans/trigger').set('Authorization', auth()).send({ deviceId: ids.device });
    expect(res.status).toBe(201);
    for (const s of res.body.scans || []) scanIds.push(String(s.id));
    expect(scanIds).toHaveLength(1);

    // `running` suppresses the 30-minute re-delivery in collectCommands, so a
    // false 'running' here is a lost scan, not a cosmetic label.
    const row: any = await prisma.scan.findUnique({ where: { id: scanIds[0] } });
    expect(row.status).toBe('requested');

    // And nothing in the hashed audit chain may claim it was delivered.
    const delivered = await prisma.auditEvent.count({ where: { action: 'scan.delivered', targetId: scanIds[0] } }).catch(() => -1);
    if (delivered >= 0) expect(delivered).toBe(0);
  }, 60_000);

  it('still marks it running and audited when a device really is long-polling', async () => {
    // The positive control for the test above: the route DOES mark running and
    // DOES audit a delivery when a hand-off really happened, so the assertion
    // above is not passing because the code stopped working.
    __setNatsConnectionForTests(fakeBroker());
    const waiter = waitForCommands(ids.device, 5_000);

    const res = await request(app).post('/api/v1/scans/trigger').set('Authorization', auth()).send({ deviceId: ids.device });
    expect(res.status).toBe(201);
    for (const s of res.body.scans || []) scanIds.push(String(s.id));
    const got = await waiter;
    expect((got || []).some((c: any) => c.action === 'run_scan')).toBe(true);

    const row: any = await prisma.scan.findUnique({ where: { id: scanIds[0] } });
    expect(row.status).toBe('running');

    // The audit really is written on a real hand-off, which is what makes the
    // 'no scan.delivered row' assertion above meaningful.
    const delivered = await prisma.auditEvent.count({ where: { action: 'scan.delivered', targetId: scanIds[0] } });
    expect(delivered).toBe(1);
  }, 60_000);
});
