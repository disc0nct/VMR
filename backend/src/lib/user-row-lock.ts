import { isSqliteUrl } from './db.js';

/**
 * Assignment validates a User and then writes its id into Finding.assigneeId,
 * while user deletion clears those scalar references. On PostgreSQL both paths
 * must lock the same User row so delete cannot commit between validation and
 * assignment. SQLite already serializes writers.
 */
export async function lockUserRow(tx: any, userId: string): Promise<void> {
  if (isSqliteUrl()) return;
  await tx.$queryRaw`SELECT "id" FROM "User" WHERE "id" = ${String(userId)} FOR UPDATE`;
}
