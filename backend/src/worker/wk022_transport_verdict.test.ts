import { describe, expect, it } from 'vitest';
import { existsSync, readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { publishCommand } from './command-bus.js';
import * as realtime from '../lib/realtime.js';
import { hasWaiter, waitForCommands } from '../lib/realtime.js';
import { signCommandEnvelope } from '../lib/command-envelope.js';

// WK-022 is closed by REMOVAL, not by making the optional broker more careful.
// These guards inspect executable configuration and the real module surface;
// they do not grep source text. The behavioural arm also proves that a stale
// NATS_URL cannot influence local delivery any more.
const repo = resolve(dirname(fileURLToPath(import.meta.url)), '../../..');
const require = createRequire(import.meta.url);
const yaml = require('js-yaml');
const read = (path: string) => readFileSync(join(repo, path), 'utf8');

function signedCommand(deviceId: string) {
  const now = Date.now();
  return signCommandEnvelope({
    version: 1,
    taskId: 'wk022-local-task',
    deviceId,
    tenantId: null,
    action: 'run_scan',
    params: {},
    dryRun: false,
    artifacts: [],
    nonce: 'wk022-local-nonce',
    issuedAt: new Date(now).toISOString(),
    expiresAt: new Date(now + 300_000).toISOString(),
  });
}

describe('WK-022 — the removed transport cannot be reintroduced by configuration', () => {
  it('has no NATS module, dependency, Compose service, environment variable, or dependency edge', () => {
    // Positive controls: the files and services that must remain are present,
    // so the negative assertions cannot pass because the whole model is empty.
    const backendPackage = JSON.parse(read('backend/package.json'));
    const lock = JSON.parse(read('package-lock.json'));
    const compose = yaml.load(read('docker-compose.yml'));
    expect(backendPackage.name).toBe('vmr-backend');
    expect(lock.packages?.backend?.name).toBe('vmr-backend');
    expect(compose.services?.backend).toBeTruthy();
    expect(compose.services?.redis).toBeTruthy();

    expect(existsSync(join(repo, 'backend/src/lib/nats.ts')), 'the deleted transport module must stay deleted').toBe(false);
    expect(existsSync(join(repo, 'backend/src/lib/nats-negative-cache.test.ts')), 'the deleted transport-only suite must stay deleted').toBe(false);

    for (const field of ['dependencies', 'devDependencies', 'optionalDependencies'] as const) {
      expect(Object.hasOwn(backendPackage[field] ?? {}, 'nats'), `backend ${field} must not restore NATS`).toBe(false);
    }
    expect(Object.hasOwn(lock.packages.backend.dependencies ?? {}, 'nats')).toBe(false);
    expect(Object.hasOwn(lock.packages, 'node_modules/nats')).toBe(false);

    expect(Object.hasOwn(compose.services, 'nats'), 'Compose must not recreate the removed service').toBe(false);
    const backendEnv = compose.services.backend.environment ?? {};
    expect(Object.hasOwn(backendEnv, 'NATS_URL'), 'Compose must not pass the removed transport variable').toBe(false);
    expect(Object.hasOwn(compose.services.backend.depends_on ?? {}, 'nats'), 'backend must not depend on a removed service').toBe(false);
  });

  it('does not expose an external-transport ingress on the realtime module', () => {
    // Positive control first: the authoritative local API still exists.
    expect(typeof realtime.pushCommands).toBe('function');
    expect(realtime).not.toHaveProperty('deliverExternal');
  });

  it('ignores a stale NATS_URL and keeps the local hand-off authoritative', async () => {
    const deviceId = 'wk022-local-device';
    const priorUrl = process.env.NATS_URL;
    process.env.NATS_URL = 'nats://127.0.0.1:1';
    try {
      const command = signedCommand(deviceId);
      const pending = waitForCommands(deviceId, 1_000);
      expect(hasWaiter(deviceId), 'positive control: the local waiter must exist').toBe(true);

      const result = await publishCommand(deviceId, command);

      expect(Object.keys(result).sort()).toEqual(['delivered', 'outcome']);
      expect(result).toEqual({ delivered: true, outcome: 'local-delivered' });
      await expect(pending).resolves.toEqual([command]);

      const queued = await publishCommand('wk022-local-nobody', signedCommand('wk022-local-nobody'));
      expect(queued).toEqual({ delivered: false, outcome: 'local-queued' });
    } finally {
      if (priorUrl === undefined) delete process.env.NATS_URL;
      else process.env.NATS_URL = priorUrl;
    }
  });
});
