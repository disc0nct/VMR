import { describe, it, expect, afterEach } from 'vitest';
import { hasConfiguredDatabase, withDbWrite } from './db.js';
import { toErrorBody } from './errors.js';

/**
 * Failover-404 lock (2026-09-23): a write whose primary threw under ingest
 * contention fell back to the EMPTY memory store and answered 404 for a row
 * that exists. withDbWrite: no DATABASE_URL = genuine demo mode (fallback
 * stays); DATABASE_URL set + primary throws = 503 DB_UNAVAILABLE, fallback
 * NEVER consulted.
 *
 * P1 Task 8 added `withDurableWrite` (the mutation + audit transaction) and
 * `hasConfiguredDatabase` next to it. Their contracts are pinned here, including
 * the error ENVELOPE, because this repo's error funnel answers a flat
 * `{ error, code }` (middleware/errorHandler.ts) and not the nested
 * `{ error: { code, message } }` an earlier draft of the plan sketched. A test
 * that asserted the nested shape would have pushed production code away from
 * every other route's answer; asserting the real shape is what keeps the console
 * able to map an outage by code.
 */
const savedUrl = process.env.DATABASE_URL;

afterEach(() => {
  if (savedUrl === undefined) delete process.env.DATABASE_URL;
  else process.env.DATABASE_URL = savedUrl;
});

describe('hasConfiguredDatabase', () => {
  it('is false with no DATABASE_URL — that is the only demo mode', () => {
    delete process.env.DATABASE_URL;
    expect(hasConfiguredDatabase()).toBe(false);
  });
  it('is true with any configured primary, so an outage is never a demo', () => {
    process.env.DATABASE_URL = 'file:./test.db';
    expect(hasConfiguredDatabase()).toBe(true);
  });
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
  it('a refusal VALUE is not an outage: null stays null', async () => {
    // A not-found is an answer, not a failure. A boundary that turned `null`
    // into 503 would make every missing row look like a database problem.
    process.env.DATABASE_URL = 'file:./test.db';
    expect(await withDbWrite(async () => null, async () => 'fb')).toBe(null);
  });
  it('an outage answers the repo-wide flat envelope, not a nested body', async () => {
    process.env.DATABASE_URL = 'file:./test.db';
    const err: any = await withDbWrite(async () => { throw new Error('boom'); }, async () => 'fb').catch((e) => e);
    const mapped = toErrorBody(err);
    expect(mapped.status).toBe(503);
    // Flat, exactly like every other route: { error, code }.
    expect(Object.keys(mapped.body).sort()).toEqual(['code', 'error']);
    expect(mapped.body.code).toBe('DB_UNAVAILABLE');
    expect(typeof mapped.body.error).toBe('string');
  });
});

describe('withDurableWrite is exported with the contract later tasks consume', () => {
  it('exists and is a function (a later task importing it must not find undefined)', async () => {
    const mod: any = await import('./db.js');
    expect(typeof mod.withDurableWrite).toBe('function');
    // Three-argument shape: business write, audit, demo fallback. A silent
    // signature change here would quietly turn "mutation + audit in one
    // transaction" back into two independent statements.
    expect(mod.withDurableWrite.length).toBeGreaterThanOrEqual(3);
  });
  it('runs the demo fallback and never the primary when no DATABASE_URL is set', async () => {
    const saved = process.env.DATABASE_URL;
    delete process.env.DATABASE_URL;
    try {
      let primaryRan = false;
      let auditRan = false;
      const out = await (await import('./db.js')).withDurableWrite(
        async () => { primaryRan = true; return 'db'; },
        () => { auditRan = true; return { action: 'x', targetType: 'y' }; },
        async () => 'memory',
      );
      expect(out).toBe('memory');
      expect(primaryRan).toBe(false);
      expect(auditRan).toBe(false);
    } finally {
      if (saved === undefined) delete process.env.DATABASE_URL;
      else process.env.DATABASE_URL = saved;
    }
  });
});
