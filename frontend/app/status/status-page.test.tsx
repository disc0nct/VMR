import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createHookHost, findNode, installDomStub, nodeText } from '../../lib/hook-host';
import { EmptyState, ErrorState, Skeleton } from '../../components/ui';
import type { OperationalStatus } from '../../lib/status-client';

const session = vi.hoisted(() => ({ allowed: true, loaded: true }));
vi.mock('../../components/rbac', () => ({
  useRole: () => ({ loaded: session.loaded, can: () => session.allowed }),
}));
vi.mock('../../lib/status-client', () => ({ fetchStatus: vi.fn() }));

import { fetchStatus } from '../../lib/status-client';
import StatusPage from './page';

const api = vi.mocked(fetchStatus);
const hosts: Array<{ unmount(): void }> = [];

function snapshot(): OperationalStatus {
  return {
    asOf: '2026-11-29T12:00:00.000Z',
    service: { status: 'degraded', uptimeSeconds: 123 },
    database: { status: 'up' },
    workers: [{
      name: 'ingest-queue', runs: 8, failures: 1, intervalMs: 2_000,
      lastTickAt: '2026-11-29T11:59:58.000Z', lastSuccessAt: '2026-11-29T11:59:57.000Z',
      lastDurationSeconds: 0.25, lagSeconds: 12, freshness: 'stale',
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
    dispatch: { p50Seconds: 1, p95Seconds: 4.75, sampleSize: 2 },
    ingestFailures: { total: 1 },
    metrics: { enabled: true },
  };
}

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason: unknown) => void;
  const promise = new Promise<T>((res, rej) => { resolve = res; reject = rej; });
  return { promise, resolve, reject };
}

async function pump(host: ReturnType<typeof createHookHost>, rounds = 20) {
  host.render();
  for (let i = 0; i < rounds; i++) await Promise.resolve();
  host.render();
}

function mount() {
  const host = createHookHost(StatusPage, {});
  hosts.push(host);
  return host;
}

beforeEach(() => {
  installDomStub();
  session.allowed = true;
  session.loaded = true;
  api.mockReset();
});
afterEach(() => {
  while (hosts.length) hosts.pop()!.unmount();
});

describe('Status page', () => {
  it('renders loading, then a real error state instead of a healthy empty dashboard', async () => {
    const request = deferred<OperationalStatus>();
    api.mockReturnValueOnce(request.promise);
    const host = mount();
    host.render();
    expect(findNode(host.tree(), (node) => node.type === Skeleton)).not.toBeNull();
    request.reject(new Error('Status API unavailable'));
    await pump(host);
    const error = findNode(host.tree(), (node) => node.type === ErrorState);
    expect(error).not.toBeNull();
    expect(error?.props.message).toContain('Status API unavailable');
    expect(findNode(host.tree(), (node) => node.type === EmptyState)).toBeNull();
  });

  it('renders an explicit empty state only for a valid empty worker list', async () => {
    const empty = snapshot();
    empty.workers = [];
    empty.queues.ingest.depth = 0;
    empty.queues.ingest.pending = 0;
    empty.queues.ingest.processing = 0;
    empty.queues.commands.depth = 0;
    empty.scans.sampleSize = 0;
    empty.dispatch.sampleSize = 0;
    api.mockResolvedValueOnce(empty);
    const host = mount();
    await pump(host);
    const state = findNode(host.tree(), (node) => node.type === EmptyState);
    expect(state?.props.title).toBe('No worker telemetry yet');
    expect(nodeText(host.tree())).toContain('Database up');
  });

  it('shows actual worker, pending queue and p95 values, and calls stale telemetry out', async () => {
    api.mockResolvedValueOnce(snapshot());
    const host = mount();
    await pump(host);
    const table = findNode(host.tree(), (node) => node.props['aria-label'] === 'Worker telemetry');
    expect(table).not.toBeNull();
    expect(nodeText(table)).toContain('ingest-queue');
    expect(nodeText(table)).toContain('12 s');
    expect(nodeText(host.tree())).toContain('Pending ingest jobs');
    expect(nodeText(host.tree())).toContain('2');
    expect(nodeText(host.tree())).toContain('Dispatch p95');
    expect(nodeText(host.tree())).toContain('4.75 s');
    expect(nodeText(host.tree())).toContain('Stale worker telemetry');
    expect(nodeText(host.tree())).toContain('Not drained by worker registry');
  });

  it('manual refresh issues another request and replaces the displayed snapshot', async () => {
    const first = snapshot();
    const second = snapshot();
    second.dispatch.p95Seconds = 9.5;
    second.workers[0].freshness = 'fresh';
    second.workers[0].lagSeconds = 1;
    api.mockResolvedValueOnce(first);
    const host = mount();
    await pump(host);
    const refresh = findNode(host.tree(), (node) => node.props['aria-label'] === 'Refresh status');
    expect(refresh).not.toBeNull();

    const next = deferred<OperationalStatus>();
    api.mockReturnValueOnce(next.promise);
    host.act(() => (refresh!.props.onPress as () => void)());
    await pump(host);
    expect(api).toHaveBeenCalledTimes(2);
    next.resolve(second);
    await pump(host);
    expect(nodeText(host.tree())).toContain('9.5 s');
    expect(nodeText(host.tree())).not.toContain('Stale worker telemetry');
  });

  it('does not fetch status for a role without view_status', async () => {
    session.allowed = false;
    const host = mount();
    await pump(host);
    expect(api).not.toHaveBeenCalled();
    expect(nodeText(host.tree())).toContain('Status requires Analyst permissions');
  });
});
