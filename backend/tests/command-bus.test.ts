import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { publishCommand } from '../src/worker/command-bus.js';
import { hasWaiter, waitForCommands } from '../src/lib/realtime.js';
import { signCommandEnvelope } from '../src/lib/command-envelope.js';

// Hermetic local-delivery contract: no DB, no server, no live Redis. The bus
// still verifies real signed envelopes; unsigned literals would only measure a
// producer bug warning and would not prove the transport contract.
const SAVED_REDIS_URL = process.env.REDIS_URL;

beforeEach(() => {
  delete process.env.REDIS_URL;
});

afterEach(() => {
  if (SAVED_REDIS_URL === undefined) delete process.env.REDIS_URL;
  else process.env.REDIS_URL = SAVED_REDIS_URL;
});

function signedCommand(deviceId: string, taskId: string) {
  const now = Date.now();
  return signCommandEnvelope({
    version: 1,
    taskId,
    deviceId,
    tenantId: null,
    action: 'run_scan',
    params: {},
    dryRun: false,
    artifacts: [],
    nonce: `${taskId}-nonce`,
    issuedAt: new Date(now).toISOString(),
    expiresAt: new Date(now + 300_000).toISOString(),
  });
}

describe('local command bus contract', () => {
  it('normalizes a single signed envelope to a one-element command array', async () => {
    const deviceId = 'local-bus-single';
    const command = signedCommand(deviceId, 'local-bus-single-task');
    const pending = waitForCommands(deviceId, 1_000);
    expect(hasWaiter(deviceId), 'positive control: the long-poll waiter must exist').toBe(true);

    const result = await publishCommand(deviceId, command);

    expect(Object.keys(result).sort(), 'the public verdict has exactly the two documented keys')
      .toEqual(['delivered', 'outcome']);
    expect(result).toEqual({ delivered: true, outcome: 'local-delivered' });
    await expect(pending).resolves.toEqual([command]);
    expect(hasWaiter(deviceId)).toBe(false);
  });

  it('preserves a command array without nesting it inside another array', async () => {
    const deviceId = 'local-bus-array';
    const commands = [
      signedCommand(deviceId, 'local-bus-array-task-1'),
      signedCommand(deviceId, 'local-bus-array-task-2'),
    ];
    const pending = waitForCommands(deviceId, 1_000);
    expect(hasWaiter(deviceId), 'positive control: the long-poll waiter must exist').toBe(true);

    const result = await publishCommand(deviceId, commands);

    expect(result).toEqual({ delivered: true, outcome: 'local-delivered' });
    await expect(pending).resolves.toEqual(commands);
  });

  it('reports local-queued, never delivered, when no local waiter exists', async () => {
    const deviceId = 'local-bus-nobody';
    const command = signedCommand(deviceId, 'local-bus-nobody-task');
    expect(hasWaiter(deviceId), 'positive control: this case requires no waiter').toBe(false);

    const result = await publishCommand(deviceId, command);

    expect(Object.keys(result).sort()).toEqual(['delivered', 'outcome']);
    expect(result).toEqual({ delivered: false, outcome: 'local-queued' });
  });
});
