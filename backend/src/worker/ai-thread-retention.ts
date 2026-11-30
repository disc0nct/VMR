import { prisma } from '../lib/prisma.js';
import { withDbWrite } from '../lib/db.js';
import { reapExpiredAiThreadReservations } from '../modules/ai/threads.js';
import { registerWorker, scheduleWorkerTick } from './worker-registry.js';

/** Conversation history expires 30 days after the last real message activity. */
export const AI_THREAD_RETENTION_DAYS = 30;
export const AI_THREAD_RETENTION_INTERVAL_MS = 60 * 60 * 1_000;
const AI_THREAD_RETENTION_TTL_MS = AI_THREAD_RETENTION_DAYS * 24 * 60 * 60 * 1_000;

export interface AiThreadRetentionOutcome {
  deleted: number;
}

export interface AiThreadMaintenanceOutcome {
  reaped: number;
  deleted: number;
}

/** Crash recovery always runs before thread retention in the same pass. */
export async function runAiThreadMaintenance(now: number = Date.now()): Promise<AiThreadMaintenanceOutcome> {
  const reservations = await reapExpiredAiThreadReservations(now);
  const threads = await sweepAiThreads(now);
  return { reaped: reservations.deleted, deleted: threads.deleted };
}

/**
 * One idempotent retention pass. The predicate is deliberately strict `lt`:
 * a thread exactly 30 days old survives until the next hourly pass. Deleting
 * the parent cascades its sealed messages through the schema's foreign key.
 *
 * This path never rewrites `updatedAt`, so maintenance cannot make a stale
 * thread look active. The atomic predicate also re-checks activity at delete
 * time: an append that commits first moves the row out of the candidate set.
 */
export async function sweepAiThreads(now: number = Date.now()): Promise<AiThreadRetentionOutcome> {
  const cutoff = new Date(now - AI_THREAD_RETENTION_TTL_MS);
  return withDbWrite(
    async () => {
      const removed = await prisma.aiThread.deleteMany({ where: { updatedAt: { lt: cutoff } } });
      return { deleted: removed.count };
    },
    // No configured database is explicit demo mode, where no durable thread
    // history exists. A configured primary failure is converted to 503 by
    // withDbWrite and is never mistaken for a successful zero-row sweep.
    async () => ({ deleted: 0 }),
  );
}

if (process.env.NODE_ENV !== 'test') {
  const run = () => runAiThreadMaintenance()
    .then((outcome) => {
      // Counts only: no thread ids, titles or message text enter worker logs.
      if (outcome.reaped > 0 || outcome.deleted > 0) {
        console.warn(`[ai-thread-retention] reaped=${outcome.reaped} deleted=${outcome.deleted}`);
      }
    })
    .catch(() => { console.warn('[ai-thread-retention] sweep failed'); });

  registerWorker({
    name: 'ai-thread-retention',
    timers: scheduleWorkerTick('ai-thread-retention', run, {
      firstDelayMs: 0,
      intervalMs: AI_THREAD_RETENTION_INTERVAL_MS,
    }),
  });
}
