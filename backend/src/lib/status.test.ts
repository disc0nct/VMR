import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { prisma } from './prisma.js';
import { dispatchLatencySeconds } from './metrics.js';
import { collectStatusSnapshot } from './status.js';
import { enqueueIngestJob } from '../worker/ingest-queue.js';
import { __resetWorkerRegistryForTests, registerWorker, runWorkerTick } from '../worker/worker-registry.js';
import { requireDb } from '../../tests/require-db.js';

const prefix = 'obs-status-';
const tenantId = `${prefix}tenant`;
const deviceId = `${prefix}device`;
const nonceHash = 'a'.repeat(64);
let queueDir = '';
let previousToken: string | undefined;

beforeAll(async () => {
  await requireDb('status snapshot');
  await prisma.tenant.create({ data: { id: tenantId, name: tenantId } });
  await prisma.device.create({ data: { id: deviceId, tenantId, hostname: 'status-private-host', os: 'Linux', osVersion: '12', arch: 'amd64' } });
}, 30_000);

afterAll(async () => {
  await prisma.commandNonce.deleteMany({ where: { nonceHash } }).catch(() => {});
  await prisma.device.deleteMany({ where: { id: deviceId } }).catch(() => {});
  await prisma.tenant.deleteMany({ where: { id: tenantId } }).catch(() => {});
}, 30_000);

afterEach(() => {
  __resetWorkerRegistryForTests();
  vi.useRealTimers();
  if (queueDir) fs.rmSync(queueDir, { recursive: true, force: true });
  if (previousToken === undefined) delete process.env.METRICS_TOKEN;
  else process.env.METRICS_TOKEN = previousToken;
});

describe('operational status snapshot', () => {
  it('reports service, database, registered workers, bounded queues, scan/dispatch percentiles and no secrets', async () => {
    queueDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-status-queue-'));
    process.env.VMR_INGEST_QUEUE_DIR = queueDir;
    previousToken = process.env.METRICS_TOKEN;
    process.env.METRICS_TOKEN = 'status-secret-token';
    const now = Date.now() - 7 * 86400000;
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(now);

    await prisma.scan.createMany({ data: [
      { deviceId, status: 'completed', startedAt: new Date(now - 30_000), finishedAt: new Date(now - 20_000) },
      { deviceId, status: 'completed', startedAt: new Date(now - 60_000), finishedAt: new Date(now - 40_000) },
      { deviceId, status: 'failed', startedAt: new Date(now - 40_000), finishedAt: new Date(now - 10_000) },
    ] });
    await prisma.commandNonce.create({ data: {
      taskId: 'private-task-id', deviceId, tenantId, action: 'pkg_update', nonceHash,
      envelopeHash: 'b'.repeat(64), envelopeJson: '{}', claimToken: 'private-claim-token', state: 'ready',
      issuedAt: new Date(now - 5_000), expiresAt: new Date(now + 60_000), createdAt: new Date(now - 5_000),
    } });
    await enqueueIngestJob(deviceId, { secret: 'raw inventory payload' });
    const queued = JSON.parse(fs.readFileSync(path.join(queueDir, fs.readdirSync(queueDir).find((name) => name.endsWith('.json'))!), 'utf8'));
    queued.createdAt = new Date(now - 7_000).toISOString();
    fs.writeFileSync(path.join(queueDir, `${queued.jobId}.json`), JSON.stringify(queued), 'utf8');

    dispatchLatencySeconds.observe(1);
    dispatchLatencySeconds.observe(5);
    registerWorker({ name: 'status-worker', intervalMs: 1_000 });
    await runWorkerTick('status-worker', () => {});

    const snapshot = await collectStatusSnapshot(now + 3_000);

    expect(snapshot.asOf).toBe(new Date(now + 3_000).toISOString());
    expect(snapshot.service).toMatchObject({ status: 'degraded' });
    expect(snapshot.database).toEqual({ status: 'up' });
    expect(snapshot.workers).toEqual([expect.objectContaining({
      name: 'status-worker', runs: 1, failures: 0, intervalMs: 1_000,
      lastTickAt: new Date(now).toISOString(), lastSuccessAt: new Date(now).toISOString(),
      lagSeconds: 3, freshness: 'stale',
    })]);
    expect(snapshot.queues.ingest).toMatchObject({ available: true, depth: 1, pending: 1, processing: 0, oldestPendingAgeSeconds: 10 });
    expect(snapshot.queues.commands).toEqual({ available: true, depth: 1, oldestAgeSeconds: 8 });
    expect(snapshot.scans).toMatchObject({
      lastCompletedAt: new Date(now - 20_000).toISOString(),
      lastFailedAt: new Date(now - 10_000).toISOString(),
      durationP50Seconds: 10,
      durationP95Seconds: 28,
      sampleSize: 3,
    });
    expect(snapshot.dispatch).toEqual({ p50Seconds: 1, p95Seconds: 4.75, sampleSize: 2 });
    expect(snapshot.ingestFailures.total).toBe(0);
    expect(snapshot.metrics).toEqual({ enabled: true });
    expect(snapshot.unownedTimers).toEqual([
      expect.objectContaining({ name: 'liveness-sweeper', drained: false }),
      expect.objectContaining({ name: 'compliance-snapshot-cron', drained: false }),
    ]);

    const serialized = JSON.stringify(snapshot);
    expect(serialized).not.toContain('status-secret-token');
    expect(serialized).not.toContain('raw inventory payload');
    expect(serialized).not.toContain('private-task-id');
    expect(serialized).not.toContain('private-claim-token');
    expect(serialized).not.toContain('status-private-host');

    const again = await collectStatusSnapshot(now + 3_000);
    expect(again.scans.sampleSize).toBe(3); // a second scrape does not double-count the same scans
    expect(again.dispatch.sampleSize).toBe(2);
  }, 30_000);
});
