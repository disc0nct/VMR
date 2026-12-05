import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { renderMetrics } from '../lib/metrics.js';
import {
  __resetIngestShutdownLatchForTests,
  enqueueIngestJob,
  getIngestJob,
  runIngestTick,
  snapshotIngestQueue,
  startIngestWorker,
  stopIngestWorker,
} from './ingest-queue.js';

let dir = '';
const previous = {
  queueDir: process.env.VMR_INGEST_QUEUE_DIR,
  lease: process.env.VMR_INGEST_LEASE,
  retry: process.env.VMR_INGEST_RETRY_BASE_MS,
};

beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-ingest-observability-'));
  process.env.VMR_INGEST_QUEUE_DIR = dir;
  process.env.VMR_INGEST_LEASE = 'off';
  process.env.VMR_INGEST_RETRY_BASE_MS = '1';
  __resetIngestShutdownLatchForTests();
});

afterEach(() => {
  stopIngestWorker();
  __resetIngestShutdownLatchForTests();
  fs.rmSync(dir, { recursive: true, force: true });
  for (const [key, value] of Object.entries(previous)) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
});

function metricValue(name: string, missing = 0): number {
  const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const match = renderMetrics().match(new RegExp(`^${escaped} ([0-9.]+)$`, 'm'));
  return match ? Number(match[1]) : missing;
}

describe('ingest observability', () => {
  it('returns bounded queue counts and oldest pending/lease ages without job payloads or ids', async () => {
    const now = Date.now() - 7 * 86400000;
    const first = await enqueueIngestJob('device-secret-id', { secret: 'never expose this' });
    const second = await enqueueIngestJob('device-secret-id-2', { secret: 'never expose this either' });
    const pending = getIngestJob(first)!;
    pending.createdAt = new Date(now - 10_000).toISOString();
    fs.writeFileSync(path.join(dir, `${first}.json`), JSON.stringify(pending), 'utf8');
    const processing = getIngestJob(second)!;
    processing.status = 'processing';
    fs.writeFileSync(path.join(dir, `${second}.json`), JSON.stringify(processing), 'utf8');
    fs.writeFileSync(path.join(dir, `${second}.lease`), JSON.stringify({
      jobId: second,
      owner: 'host:pid:secret-owner',
      pid: 123,
      host: 'private-host',
      acquiredAt: now - 5_000,
      expiresAt: now + 60_000,
    }), 'utf8');

    const snapshot = snapshotIngestQueue(now);

    expect(snapshot).toMatchObject({
      available: true,
      depth: 2,
      pending: 1,
      processing: 1,
      dead: 0,
      oldestPendingAgeSeconds: 10,
      oldestLeaseAgeSeconds: 5,
      leasesTruncated: false,
    });
    expect(JSON.stringify(snapshot)).not.toContain('device-secret-id');
    expect(JSON.stringify(snapshot)).not.toContain('never expose');
    expect(JSON.stringify(snapshot)).not.toContain('secret-owner');
  });

  it('counts each failed processing attempt at the real catch boundary and records ingest ticks', async () => {
    const failuresBefore = metricValue('vmr_ingest_failures_total');
    const runsBefore = metricValue('vmr_worker_runs_total{worker="ingest-queue"}');
    fs.writeFileSync(path.join(dir, 'journal.jsonl'), '', 'utf8');
    startIngestWorker({ concurrency: 1, pollMs: 60_000, process: async () => { throw new Error('poison payload'); } });
    const jobId = await enqueueIngestJob('missing-device', { private: 'payload' });

    await runIngestTick({ now: Date.now() });
    await runIngestTick({ now: Date.now() + 10_000 });
    await runIngestTick({ now: Date.now() + 20_000 });

    expect(getIngestJob(jobId)).toMatchObject({ status: 'dead', attempts: 3 });
    expect(metricValue('vmr_ingest_failures_total')).toBe(failuresBefore + 3);
    expect(metricValue('vmr_worker_runs_total{worker="ingest-queue"}')).toBe(runsBefore + 3);
  }, 10_000);
});
