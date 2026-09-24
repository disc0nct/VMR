import { prisma, isDbAvailable } from './prisma.js';
import { VmrError } from './errors.js';

// Helper to handle SQLite String vs Postgres Json for Json fields
export function parseJsonField(value: any): any {
  if (value == null) return value;
  if (typeof value === 'string') {
    try { return JSON.parse(value); } catch { return value; }
  }
  return value;
}

export function stringifyJsonField(value: any, isSqlite: boolean): any {
  if (value == null) return value;
  if (isSqlite && typeof value === 'object') return JSON.stringify(value);
  return value;
}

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
