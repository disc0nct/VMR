import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { renderMetrics } from '../lib/metrics.js';
import {
  __resetWorkerRegistryForTests,
  registerWorker,
  runWorkerTick,
  scheduleWorkerTick,
  workerSnapshots,
} from './worker-registry.js';

const FIXTURE_NOW_MS = Math.floor((Date.now() - 7 * 86400000) / 1000) * 1000;
const at = (offsetMs: number): string => new Date(FIXTURE_NOW_MS + offsetMs).toISOString();

describe('worker telemetry', () => {
  beforeEach(() => {
    __resetWorkerRegistryForTests();
    vi.useFakeTimers();
    vi.setSystemTime(new Date(FIXTURE_NOW_MS));
  });
  afterEach(() => {
    __resetWorkerRegistryForTests();
    vi.useRealTimers();
  });

  it('records runs, failures, duration, last tick, last success and derived lag', async () => {
    registerWorker({ name: 'obs-alpha', intervalMs: 1_000 });
    await runWorkerTick('obs-alpha', async () => { await vi.advanceTimersByTimeAsync(25); });
    await expect(runWorkerTick('obs-alpha', async () => {
      await vi.advanceTimersByTimeAsync(10);
      throw new Error('expected failure');
    })).rejects.toThrow('expected failure');

    const snapshot = workerSnapshots(FIXTURE_NOW_MS + 6_000);
    expect(snapshot).toHaveLength(1);
    expect(snapshot[0]).toMatchObject({
      name: 'obs-alpha',
      runs: 2,
      failures: 1,
      intervalMs: 1_000,
      lastTickAt: at(35),
      lastSuccessAt: at(25),
      lagSeconds: 5.965,
      freshness: 'stale',
    });
    expect(snapshot[0].lastDurationSeconds).toBeGreaterThanOrEqual(0);

    const text = renderMetrics();
    expect(text).toContain('vmr_worker_runs_total{worker="obs-alpha"} 2\n');
    expect(text).toContain('vmr_worker_failures_total{worker="obs-alpha"} 1\n');
    expect(text).toContain(`vmr_worker_last_tick_timestamp_seconds{worker="obs-alpha"} ${(FIXTURE_NOW_MS + 35) / 1000}\n`);
    expect(text).toContain(`vmr_worker_last_success_timestamp_seconds{worker="obs-alpha"} ${(FIXTURE_NOW_MS + 25) / 1000}\n`);
    expect(text).toContain('vmr_worker_lag_seconds{worker="obs-alpha"} 5.965\n');
  });

  it('instruments ticks scheduled through the registry and reports never-run workers honestly', async () => {
    registerWorker({ name: 'obs-idle', intervalMs: 60_000 });
    const timers = scheduleWorkerTick('obs-scheduled', () => {}, { firstDelayMs: 10, intervalMs: 20 });
    registerWorker({ name: 'obs-scheduled', intervalMs: 20, timers });

    await vi.advanceTimersByTimeAsync(10);
    const snapshots = workerSnapshots(Date.now());
    expect(snapshots.find((worker) => worker.name === 'obs-scheduled')).toMatchObject({ runs: 1, failures: 0, freshness: 'fresh' });
    expect(snapshots.find((worker) => worker.name === 'obs-idle')).toMatchObject({
      runs: 0,
      failures: 0,
      lastTickAt: null,
      lastSuccessAt: null,
      lagSeconds: null,
      freshness: 'never',
    });
    timers.clear();
  });
});
