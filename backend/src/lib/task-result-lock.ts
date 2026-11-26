import { isSqliteUrl } from './db.js';

/**
 * Result acceptance and timeout claiming mutate the same remediation task.
 * Serialize them in-process and take a Postgres row lock inside each
 * transaction. SQLite already serializes writes; the process lock covers its
 * deferred-transaction window. Multi-process SQLite is not a supported
 * topology.
 */
const taskLocks = new Map<string, Promise<void>>();

export async function withTaskResultLock<T>(taskId: string, fn: () => Promise<T>): Promise<T> {
  const key = String(taskId);
  const previous = taskLocks.get(key) || Promise.resolve();
  let release!: () => void;
  const current = new Promise<void>((resolve) => { release = resolve; });
  taskLocks.set(key, current);
  await previous;
  try {
    return await fn();
  } finally {
    release();
    if (taskLocks.get(key) === current) taskLocks.delete(key);
  }
}

/** PostgreSQL-only row lock; call inside the same transaction as the mutation. */
export async function lockTaskRow(tx: any, taskId: string): Promise<void> {
  if (isSqliteUrl()) return;
  await tx.$queryRaw`SELECT "id" FROM "RemediationTask" WHERE "id" = ${String(taskId)} FOR UPDATE`;
}
