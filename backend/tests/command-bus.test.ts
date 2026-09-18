import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';

// Task 6 Phase A — NATS command bus with Redis/in-process fallback.
// Hermetic: NO DB, NO server, NO live NATS/Redis. NATS_URL unset =>
// publishCommand must behave byte-identically to pushCommands.
// NATS path is skipped (not failed) when NATS_URL is unset.

const SAVED_NATS_URL = process.env.NATS_URL;

beforeEach(() => {
  vi.resetModules();
  delete process.env.NATS_URL;
});

afterEach(() => {
  if (SAVED_NATS_URL === undefined) delete process.env.NATS_URL;
  else process.env.NATS_URL = SAVED_NATS_URL;
  vi.resetModules();
});

describe('nats transport helpers', () => {
  it('subject naming is commands.{deviceId} (spec L53)', async () => {
    const { natsSubject } = await import('../src/lib/nats.js');
    expect(natsSubject('dev_123')).toBe('commands.dev_123');
    expect(natsSubject('abc')).toBe('commands.abc');
  });

  it('serialize round-trips a command envelope, null-safe', async () => {
    const { serializeNatsCommand } = await import('../src/lib/nats.js');
    const cmd = { id: 't1', action: 'pkg_update', params: { pkg: 'openssl' } };
    expect(JSON.parse(serializeNatsCommand(cmd))).toEqual(cmd);
    expect(JSON.parse(serializeNatsCommand(null))).toBeNull();
  });

  it('disabled by default (NATS_URL unset), enabled when set', async () => {
    const { isNatsEnabled } = await import('../src/lib/nats.js');
    expect(isNatsEnabled()).toBe(false);
    process.env.NATS_URL = 'nats://127.0.0.1:4222';
    expect(isNatsEnabled()).toBe(true);
  });

  it('natsPublish is a safe no-op false without a broker (never throws)', async () => {
    process.env.NATS_URL = 'nats://127.0.0.1:4229';
    const { natsPublish } = await import('../src/lib/nats.js');
    await expect(natsPublish('dev_x', { id: 'c1' })).resolves.toBe(false);
  });
});

describe('publishCommand fallback contract (no NATS)', () => {
  it('falls back to the local waiter path byte-identically when NATS_URL unset', async () => {
    const { waitForCommands, hasWaiter } = await import('../src/lib/realtime.js');
    const { publishCommand } = await import('../src/worker/command-bus.js');
    const pending = waitForCommands('dev_bus_1', 2000);
    expect(hasWaiter('dev_bus_1')).toBe(true);
    const res = await publishCommand('dev_bus_1', { id: 'c1', action: 'run_scan' });
    expect(res.via).toBe('local');
    expect(res.delivered).toBe(true);
    await expect(pending).resolves.toEqual([{ id: 'c1', action: 'run_scan' }]);
    expect(hasWaiter('dev_bus_1')).toBe(false);
  });

  it('NATS path skipped when NATS_URL unset (reports local, no throw)', async () => {
    const { publishCommand } = await import('../src/worker/command-bus.js');
    const res = await publishCommand('dev_bus_nobody', { id: 'c9' });
    expect(res.via).toBe('local');
    expect(res.delivered).toBe(false);
  });

  it('unreachable NATS_URL degrades to local delivery (never throws)', async () => {
    process.env.NATS_URL = 'nats://127.0.0.1:4229';
    const { waitForCommands } = await import('../src/lib/realtime.js');
    const { publishCommand } = await import('../src/worker/command-bus.js');
    const pending = waitForCommands('dev_bus_2', 2000);
    const res = await publishCommand('dev_bus_2', { id: 'c2' });
    expect(res.via).toBe('local');
    expect(res.delivered).toBe(true);
    await expect(pending).resolves.toEqual([{ id: 'c2' }]);
  });

  it('ensureCommandBus is a safe no-op false without NATS_URL', async () => {
    const { ensureCommandBus } = await import('../src/worker/command-bus.js');
    await expect(ensureCommandBus()).resolves.toBe(false);
  });
});
