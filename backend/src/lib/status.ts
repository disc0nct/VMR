import { prisma, isDbAvailable } from './prisma.js';
import {
  commandOldestAgeSeconds,
  commandQueueDepth,
  databaseUp,
  dispatchLatencySeconds,
  ingestFailuresTotal,
  ingestOldestLeaseAgeSeconds,
  ingestOldestPendingAgeSeconds,
  ingestQueueDepth,
  refreshProcessMetrics,
  scanDurationSeconds,
  scanLastCompletedTimestamp,
  scanLastFailedTimestamp,
} from './metrics.js';
import { snapshotIngestQueue, type IngestQueueSnapshot } from '../worker/ingest-queue.js';
import { workerSnapshots, type WorkerSnapshot } from '../worker/worker-registry.js';

export interface OperationalStatus {
  asOf: string;
  service: { status: 'ok' | 'degraded'; uptimeSeconds: number };
  database: { status: 'up' | 'down' | 'unconfigured' };
  workers: WorkerSnapshot[];
  unownedTimers: Array<{ name: string; module: string; intervalMs: number; drained: boolean }>;
  queues: {
    ingest: IngestQueueSnapshot;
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
}

/** These timers deliberately remain outside worker-registry ownership in this task. */
const UNOWNED_TIMERS: OperationalStatus['unownedTimers'] = [
  { name: 'liveness-sweeper', module: 'backend/src/lib/liveness.ts', intervalMs: 15_000, drained: false },
  { name: 'compliance-snapshot-cron', module: 'backend/src/modules/report/routes.ts', intervalMs: 24 * 60 * 60_000, drained: false },
];

const MAX_OBSERVED_SCANS = 512;
const observedScanIds = new Set<string>();

function rememberScan(id: string): boolean {
  if (observedScanIds.has(id)) return false;
  if (observedScanIds.size >= MAX_OBSERVED_SCANS) {
    const oldest = observedScanIds.values().next().value as string | undefined;
    if (oldest) observedScanIds.delete(oldest);
  }
  observedScanIds.add(id);
  return true;
}

async function refreshDatabaseMetrics(now: number): Promise<{
  database: OperationalStatus['database']['status'];
  scans: OperationalStatus['scans'];
  commands: OperationalStatus['queues']['commands'];
}> {
  const emptyScans: OperationalStatus['scans'] = {
    lastCompletedAt: null, lastFailedAt: null, durationP50Seconds: null, durationP95Seconds: null, sampleSize: 0,
  };
  const emptyCommands: OperationalStatus['queues']['commands'] = { available: false, depth: 0, oldestAgeSeconds: null };
  if (!process.env.DATABASE_URL) {
    databaseUp.set(0);
    return { database: 'unconfigured', scans: emptyScans, commands: emptyCommands };
  }
  if (!(await isDbAvailable())) {
    databaseUp.set(0);
    return { database: 'down', scans: emptyScans, commands: emptyCommands };
  }
  try {
    const [rows, commandCount, oldestCommand] = await Promise.all([
      prisma.scan.findMany({
        where: { status: { in: ['completed', 'failed'] }, finishedAt: { not: null } },
        orderBy: { finishedAt: 'desc' },
        take: 200,
        select: { id: true, status: true, startedAt: true, finishedAt: true },
      }),
      prisma.commandNonce.count({ where: { state: 'ready', consumedAt: null } }),
      prisma.commandNonce.findFirst({
        where: { state: 'ready', consumedAt: null },
        orderBy: { createdAt: 'asc' },
        select: { createdAt: true },
      }),
    ]);
    databaseUp.set(1);
    let lastCompletedAt: string | null = null;
    let lastFailedAt: string | null = null;
    for (const row of rows) {
      if (!row.finishedAt) continue;
      const finishedAt = new Date(row.finishedAt);
      const startedAt = new Date(row.startedAt);
      if (row.status === 'completed' && !lastCompletedAt) {
        lastCompletedAt = finishedAt.toISOString();
        scanLastCompletedTimestamp.set(finishedAt.getTime() / 1000);
      }
      if (row.status === 'failed' && !lastFailedAt) {
        lastFailedAt = finishedAt.toISOString();
        scanLastFailedTimestamp.set(finishedAt.getTime() / 1000);
      }
      const durationSeconds = (finishedAt.getTime() - startedAt.getTime()) / 1000;
      if (rememberScan(row.id) && Number.isFinite(durationSeconds) && durationSeconds >= 0) {
        scanDurationSeconds.observe(durationSeconds, { outcome: row.status === 'completed' ? 'completed' : 'failed' });
      }
    }
    return {
      database: 'up',
      scans: {
        lastCompletedAt,
        lastFailedAt,
        durationP50Seconds: scanDurationSeconds.quantile(0.5, { outcome: 'completed' }),
        durationP95Seconds: scanDurationSeconds.quantile(0.95, { outcome: 'completed' }),
        sampleSize: scanDurationSeconds.count({ outcome: 'completed' }) + scanDurationSeconds.count({ outcome: 'failed' }),
      },
      commands: {
        available: true,
        depth: commandCount,
        oldestAgeSeconds: oldestCommand ? Math.max(0, (now - new Date(oldestCommand.createdAt).getTime()) / 1000) : null,
      },
    };
  } catch {
    databaseUp.set(0);
    return { database: 'down', scans: emptyScans, commands: emptyCommands };
  }
}

/** One bounded queue read and one database probe per consumer. */
async function collectFacts(now: number): Promise<{ ingest: IngestQueueSnapshot; database: Awaited<ReturnType<typeof refreshDatabaseMetrics>> }> {
  refreshProcessMetrics();
  const ingest = snapshotIngestQueue(now);
  ingestQueueDepth.set(ingest.pending, { state: 'pending' });
  ingestQueueDepth.set(ingest.processing, { state: 'processing' });
  ingestOldestPendingAgeSeconds.set(ingest.oldestPendingAgeSeconds ?? 0);
  ingestOldestLeaseAgeSeconds.set(ingest.oldestLeaseAgeSeconds ?? 0);
  const database = await refreshDatabaseMetrics(now);
  commandQueueDepth.set(database.commands.depth);
  commandOldestAgeSeconds.set(database.commands.oldestAgeSeconds ?? 0);
  return { ingest, database };
}

/** Refresh derived gauges/histograms without exposing any database row or filesystem payload. */
export async function refreshOperationalMetrics(now: number = Date.now()): Promise<void> {
  await collectFacts(now);
}

export async function collectStatusSnapshot(now: number = Date.now()): Promise<OperationalStatus> {
  const { ingest, database } = await collectFacts(now);
  const workers = workerSnapshots(now);
  const commands = database.commands;
  const degraded = database.database !== 'up' || !ingest.available || !commands.available || workers.some((worker) => worker.freshness !== 'fresh');
  return {
    asOf: new Date(now).toISOString(),
    service: { status: degraded ? 'degraded' : 'ok', uptimeSeconds: process.uptime() },
    database: { status: database.database },
    workers,
    unownedTimers: UNOWNED_TIMERS.map((timer) => ({ ...timer })),
    queues: { ingest, commands },
    scans: database.scans,
    dispatch: {
      p50Seconds: dispatchLatencySeconds.quantile(0.5),
      p95Seconds: dispatchLatencySeconds.quantile(0.95),
      sampleSize: dispatchLatencySeconds.count(),
    },
    ingestFailures: { total: ingestFailuresTotal.value() },
    metrics: { enabled: Boolean(process.env.METRICS_TOKEN?.trim()) },
  };
}
