import { fetchApi } from '../components/api';

export type StatusWorker = {
  name: string;
  runs: number;
  failures: number;
  intervalMs: number | null;
  lastTickAt: string | null;
  lastSuccessAt: string | null;
  lastDurationSeconds: number | null;
  lagSeconds: number | null;
  freshness: 'fresh' | 'stale' | 'never';
};

export type OperationalStatus = {
  asOf: string;
  service: { status: 'ok' | 'degraded'; uptimeSeconds: number };
  database: { status: 'up' | 'down' | 'unconfigured' };
  workers: StatusWorker[];
  unownedTimers: Array<{ name: string; module: string; intervalMs: number; drained: false }>;
  queues: {
    ingest: {
      available: boolean;
      depth: number;
      pending: number;
      processing: number;
      dead: number;
      oldestPendingAgeSeconds: number | null;
      oldestLeaseAgeSeconds: number | null;
      inspectedLeases: number;
      leasesTruncated: boolean;
    };
    commands: { available: boolean; depth: number; oldestAgeSeconds: number | null };
  };
  scans: {
    lastCompletedAt: string | null;
    lastFailedAt: string | null;
    durationP50Seconds: number | null;
    durationP95Seconds: number | null;
    sampleSize: number;
  };
  dispatch: { p50Seconds: number | null; p95Seconds: number | null; sampleSize: number };
  ingestFailures: { total: number };
  metrics: { enabled: boolean };
};

function record(value: unknown, path: string): Record<string, any> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error(`Invalid status response: ${path} must be an object`);
  return value as Record<string, any>;
}
function string(value: unknown, path: string): string {
  if (typeof value !== 'string' || !value.trim()) throw new Error(`Invalid status response: ${path} must be a non-empty string`);
  return value;
}
function instant(value: unknown, path: string): string {
  const text = string(value, path);
  if (!Number.isFinite(Date.parse(text))) throw new Error(`Invalid status response: ${path} must be a timestamp`);
  return text;
}
function nullableInstant(value: unknown, path: string): string | null {
  if (value === null) return null;
  return instant(value, path);
}
function number(value: unknown, path: string): number {
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) throw new Error(`Invalid status response: ${path} must be a non-negative number`);
  return value;
}
function nullableNumber(value: unknown, path: string): number | null {
  if (value === null) return null;
  return number(value, path);
}
function boolean(value: unknown, path: string): boolean {
  if (typeof value !== 'boolean') throw new Error(`Invalid status response: ${path} must be a boolean`);
  return value;
}
function oneOf<T extends string>(value: unknown, allowed: readonly T[], path: string): T {
  if (typeof value !== 'string' || !allowed.includes(value as T)) throw new Error(`Invalid status response: ${path} has an unknown value`);
  return value as T;
}

/** A malformed 2xx is an error state, never a healthy empty dashboard. */
export function parseStatusResponse(value: unknown): OperationalStatus {
  const root = record(value, 'status');
  const service = record(root.service, 'service');
  const database = record(root.database, 'database');
  if (!Array.isArray(root.workers)) throw new Error('Invalid status response: workers must be a list');
  const workers: StatusWorker[] = root.workers.map((entry, index) => {
    const worker = record(entry, `workers[${index}]`);
    return {
      name: string(worker.name, `workers[${index}].name`),
      runs: number(worker.runs, `workers[${index}].runs`),
      failures: number(worker.failures, `workers[${index}].failures`),
      intervalMs: nullableNumber(worker.intervalMs, `workers[${index}].intervalMs`),
      lastTickAt: nullableInstant(worker.lastTickAt, `workers[${index}].lastTickAt`),
      lastSuccessAt: nullableInstant(worker.lastSuccessAt, `workers[${index}].lastSuccessAt`),
      lastDurationSeconds: nullableNumber(worker.lastDurationSeconds, `workers[${index}].lastDurationSeconds`),
      lagSeconds: nullableNumber(worker.lagSeconds, `workers[${index}].lagSeconds`),
      freshness: oneOf(worker.freshness, ['fresh', 'stale', 'never'] as const, `workers[${index}].freshness`),
    };
  });
  if (!Array.isArray(root.unownedTimers)) throw new Error('Invalid status response: unownedTimers must be a list');
  const unownedTimers = root.unownedTimers.map((entry, index) => {
    const timer = record(entry, `unownedTimers[${index}]`);
    if (boolean(timer.drained, `unownedTimers[${index}].drained`) !== false) throw new Error(`Invalid status response: unownedTimers[${index}].drained must be false`);
    return {
      name: string(timer.name, `unownedTimers[${index}].name`),
      module: string(timer.module, `unownedTimers[${index}].module`),
      intervalMs: number(timer.intervalMs, `unownedTimers[${index}].intervalMs`),
      drained: false as const,
    };
  });
  const queues = record(root.queues, 'queues');
  const ingest = record(queues.ingest, 'queues.ingest');
  const commands = record(queues.commands, 'queues.commands');
  const scans = record(root.scans, 'scans');
  const dispatch = record(root.dispatch, 'dispatch');
  const ingestFailures = record(root.ingestFailures, 'ingestFailures');
  const metrics = record(root.metrics, 'metrics');
  return {
    asOf: instant(root.asOf, 'asOf'),
    service: {
      status: oneOf(service.status, ['ok', 'degraded'] as const, 'service.status'),
      uptimeSeconds: number(service.uptimeSeconds, 'service.uptimeSeconds'),
    },
    database: { status: oneOf(database.status, ['up', 'down', 'unconfigured'] as const, 'database.status') },
    workers,
    unownedTimers,
    queues: {
      ingest: {
        available: boolean(ingest.available, 'queues.ingest.available'),
        depth: number(ingest.depth, 'queues.ingest.depth'),
        pending: number(ingest.pending, 'queues.ingest.pending'),
        processing: number(ingest.processing, 'queues.ingest.processing'),
        dead: number(ingest.dead, 'queues.ingest.dead'),
        oldestPendingAgeSeconds: nullableNumber(ingest.oldestPendingAgeSeconds, 'queues.ingest.oldestPendingAgeSeconds'),
        oldestLeaseAgeSeconds: nullableNumber(ingest.oldestLeaseAgeSeconds, 'queues.ingest.oldestLeaseAgeSeconds'),
        inspectedLeases: number(ingest.inspectedLeases, 'queues.ingest.inspectedLeases'),
        leasesTruncated: boolean(ingest.leasesTruncated, 'queues.ingest.leasesTruncated'),
      },
      commands: {
        available: boolean(commands.available, 'queues.commands.available'),
        depth: number(commands.depth, 'queues.commands.depth'),
        oldestAgeSeconds: nullableNumber(commands.oldestAgeSeconds, 'queues.commands.oldestAgeSeconds'),
      },
    },
    scans: {
      lastCompletedAt: nullableInstant(scans.lastCompletedAt, 'scans.lastCompletedAt'),
      lastFailedAt: nullableInstant(scans.lastFailedAt, 'scans.lastFailedAt'),
      durationP50Seconds: nullableNumber(scans.durationP50Seconds, 'scans.durationP50Seconds'),
      durationP95Seconds: nullableNumber(scans.durationP95Seconds, 'scans.durationP95Seconds'),
      sampleSize: number(scans.sampleSize, 'scans.sampleSize'),
    },
    dispatch: {
      p50Seconds: nullableNumber(dispatch.p50Seconds, 'dispatch.p50Seconds'),
      p95Seconds: nullableNumber(dispatch.p95Seconds, 'dispatch.p95Seconds'),
      sampleSize: number(dispatch.sampleSize, 'dispatch.sampleSize'),
    },
    ingestFailures: { total: number(ingestFailures.total, 'ingestFailures.total') },
    metrics: { enabled: boolean(metrics.enabled, 'metrics.enabled') },
  };
}

export async function fetchStatus(signal?: AbortSignal): Promise<OperationalStatus> {
  return parseStatusResponse(await fetchApi<unknown>('/status', { signal }));
}
