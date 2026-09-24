import { describe, it, expect, afterEach } from 'vitest';
import { withDbWrite } from './db.js';

/**
 * Failover-404 lock (2026-09-23): a write whose primary threw under ingest
 * contention fell back to the EMPTY memory store and answered 404 for a row
 * that exists. withDbWrite: no DATABASE_URL = genuine demo mode (fallback
 * stays); DATABASE_URL set + primary throws = 503 DB_UNAVAILABLE, fallback
 * NEVER consulted.
 */
const savedUrl = process.env.DATABASE_URL;

afterEach(() => {
  if (savedUrl === undefined) delete process.env.DATABASE_URL;
  else process.env.DATABASE_URL = savedUrl;
});

describe('withDbWrite', () => {
  it('happy path returns primary', async () => {
    process.env.DATABASE_URL = 'file:./test.db';
    const r = await withDbWrite(async () => 'ok', async () => 'fb');
    expect(r).toBe('ok');
  });
  it('configured + primary throws -> 503 DB_UNAVAILABLE, fallback untouched', async () => {
    process.env.DATABASE_URL = 'file:./test.db';
    let fbCalled = false;
    const err: any = await withDbWrite(
      async () => { throw new Error('SQLITE_BUSY: database is locked'); },
      async () => { fbCalled = true; return 'fb'; },
    ).catch((e) => e);
    expect(fbCalled).toBe(false);
    expect(err?.code).toBe('DB_UNAVAILABLE');
    expect(err?.status).toBe(503);
    expect(String(err?.message)).toMatch(/retry/i);
  });
  it('no DATABASE_URL -> demo fallback preserved', async () => {
    delete process.env.DATABASE_URL;
    const r = await withDbWrite(
      async () => { throw new Error('unreachable'); },
      async () => 'fb',
    );
    expect(r).toBe('fb');
  });
});
