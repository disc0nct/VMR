import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { installDomStub } from './hook-host';
import { fetchStatus, parseStatusResponse } from './status-client';

function payload() {
  return {
    asOf: '2026-11-29T12:00:00.000Z',
    service: { status: 'degraded', uptimeSeconds: 12 },
    database: { status: 'up' },
    workers: [{
      name: 'ingest-queue', runs: 3, failures: 1, intervalMs: 2_000,
      lastTickAt: '2026-11-29T11:59:58.000Z', lastSuccessAt: '2026-11-29T11:59:57.000Z',
      lastDurationSeconds: 0.2, lagSeconds: 2, freshness: 'stale',
    }],
    unownedTimers: [{ name: 'liveness-sweeper', module: 'backend/src/lib/liveness.ts', intervalMs: 15_000, drained: false }],
    queues: {
      ingest: {
        available: true, depth: 3, pending: 2, processing: 1, dead: 0,
        oldestPendingAgeSeconds: 5, oldestLeaseAgeSeconds: 2, inspectedLeases: 1, leasesTruncated: false,
      },
      commands: { available: true, depth: 1, oldestAgeSeconds: 4 },
    },
    scans: {
      lastCompletedAt: '2026-11-29T11:59:00.000Z', lastFailedAt: null,
      durationP50Seconds: 10, durationP95Seconds: 20, sampleSize: 4,
    },
    dispatch: { p50Seconds: 1, p95Seconds: 3, sampleSize: 2 },
    ingestFailures: { total: 1 },
    metrics: { enabled: true },
  };
}

beforeEach(() => installDomStub());
afterEach(() => vi.unstubAllGlobals());

describe('status client', () => {
  it('validates the complete status contract instead of treating malformed data as empty', () => {
    const valid = payload();
    expect(parseStatusResponse(valid)).toEqual(valid);
    expect(() => parseStatusResponse({ ...valid, workers: undefined })).toThrow(/workers/);
    expect(() => parseStatusResponse({ ...valid, queues: { ...valid.queues, ingest: { ...valid.queues.ingest, pending: '2' } } })).toThrow(/pending/);
    expect(() => parseStatusResponse({ ...valid, dispatch: { ...valid.dispatch, p95Seconds: -1 } })).toThrow(/p95Seconds/);
    expect(() => parseStatusResponse(null)).toThrow(/status/);
  });

  it('fetches /status through the shared authenticated client and forwards the abort signal', async () => {
    const controller = new AbortController();
    const fetchMock = vi.fn(async () => new Response(JSON.stringify(payload()), {
      status: 200, headers: { 'content-type': 'application/json' },
    }));
    vi.stubGlobal('fetch', fetchMock);
    localStorage.setItem('vmr_token', 'session-token');

    const result = await fetchStatus(controller.signal);

    expect(result.workers[0].name).toBe('ingest-queue');
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toContain('/api/v1/status');
    expect((init.headers as Record<string, string>).Authorization).toBe('Bearer session-token');
    expect(init.signal).toBe(controller.signal);
  });

  it('surfaces HTTP failures rather than returning an empty healthy snapshot', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({ error: 'Forbidden', code: 'FORBIDDEN' }), {
      status: 403, headers: { 'content-type': 'application/json' },
    })));
    await expect(fetchStatus()).rejects.toMatchObject({ status: 403, message: 'Forbidden' });
  });
});
