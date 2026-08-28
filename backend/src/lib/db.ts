import { prisma, isDbAvailable } from './prisma.js';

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

export function isSqliteUrl(): boolean {
  const url = process.env.DATABASE_URL || '';
  return url.startsWith('file:');
}
