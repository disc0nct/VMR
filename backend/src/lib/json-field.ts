/**
 * The SQLite-vs-Postgres JSON field codec, in a leaf module.
 *
 * WHY IT IS ITS OWN FILE: `lib/db.ts` imports `lib/prisma.js`, which
 * constructs the application's PrismaClient at module load. A STANDALONE
 * operator script (scripts/chain-check.ts) that only needs to normalize a
 * `beforeJson`/`afterJson` column would therefore boot a second Prisma engine
 * and print a "Prisma connect failed - falling back to in-memory stores"
 * warning to the console of the very gate an operator runs to decide whether
 * their audit chain is intact. This module has no imports at all.
 *
 * `lib/db.ts` re-exports both functions, so every existing import path
 * (`from '../lib/db.js'`) keeps working and there is still exactly ONE
 * implementation of the dialect rule.
 */

/** Normalize a Json column to its parsed form (sqlite stores it as TEXT). */
export function parseJsonField(value: any): any {
  if (value == null) return value;
  if (typeof value === 'string') {
    try { return JSON.parse(value); } catch { return value; }
  }
  return value;
}

/** Serialize a Json column for storage: TEXT on sqlite, native on postgres. */
export function stringifyJsonField(value: any, isSqlite: boolean): any {
  if (value == null) return value;
  if (isSqlite && typeof value === 'object') return JSON.stringify(value);
  return value;
}
