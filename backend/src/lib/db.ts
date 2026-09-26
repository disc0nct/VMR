import { prisma, isDbAvailable } from './prisma.js';
import { VmrError } from './errors.js';
// Helper to handle SQLite String vs Postgres Json for Json fields. The
// implementation lives in a dependency-free leaf module so a standalone
// script can normalize a Json column without booting this file's Prisma
// client; re-exported here because every caller imports it from lib/db.js.
export { parseJsonField, stringifyJsonField } from './json-field.js';

export async function withDb<T>(fn: () => Promise<T>, fallback: () => T | Promise<T>): Promise<T> {
  const dbOk = await isDbAvailable();
  if (dbOk) {
    try {
      return await fn();
    } catch (e) {
      console.warn('[db] query failed, using fallback', String(e).slice(0,120));
      return await fallback();
    }
  }
  return await fallback();
}

// Write-path twin of withDb (failover-404 fix, 2026-09-23: a DELETE whose
// primary threw under ingest contention fell back to the EMPTY memory store
// and answered 404 'Device not found' for a row that exists). Reads keep the
// lenient fallback (air-gap demo mode); WRITES must never masquerade a busy
// database as missing data. No DATABASE_URL = genuine demo mode, fallback
// stays. DATABASE_URL set + primary throws = transient outage: 503
// DB_UNAVAILABLE so callers retry instead of believing a lie.
export async function withDbWrite<T>(fn: () => Promise<T>, fallback: () => T | Promise<T>): Promise<T> {
  if (!process.env.DATABASE_URL) return await fallback();
  try {
    return await fn();
  } catch (e) {
    throw new VmrError('DB_UNAVAILABLE', 'Database temporarily unavailable - retry the request', String(e).slice(0, 200));
  }
}

export function isSqliteUrl(): boolean {
  const url = process.env.DATABASE_URL || '';
  return url.startsWith('file:');
}
