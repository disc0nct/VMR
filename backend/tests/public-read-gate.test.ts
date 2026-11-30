import { describe, it, expect, vi, afterEach } from 'vitest';
import request from 'supertest';

/**
 * T4 lock: the VMR_PUBLIC_READ branch (all GETs go public) previously had
 * zero coverage — a one-line regression there silently opens or closes every
 * read endpoint. PUBLIC_READ is a module-level const, so each case imports
 * a fresh app with the flag flipped (listen/workers are NODE_ENV=test
 * guarded; per-file isolation keeps other suites untouched).
 */
const SAVED = process.env.VMR_PUBLIC_READ;

async function freshApp(publicRead: string | undefined) {
  if (publicRead === undefined) delete process.env.VMR_PUBLIC_READ;
  else process.env.VMR_PUBLIC_READ = publicRead;
  vi.resetModules();
  const mod: any = await import('../src/main.js');
  return mod.app;
}

afterEach(() => {
  if (SAVED === undefined) delete process.env.VMR_PUBLIC_READ;
  else process.env.VMR_PUBLIC_READ = SAVED;
  vi.resetModules();
});

describe('VMR_PUBLIC_READ gate (T4)', () => {
  // The first case pays the cold import of main.ts and its worker graph. It
  // measured 5,008 ms (timed out) on a loaded box while the later cases were
  // 56-1,474 ms, so this budget covers the import, not request work. No vitest
  // config sets testTimeout globally, which is why this declares its own.
  it('unset: anonymous GET requires auth (401)', async () => {
    const app = await freshApp(undefined);
    const r = await request(app).get('/api/v1/findings');
    expect(r.status).toBe(401);
    expect(r.body.code).toBe('AUTH_REQUIRED');
  }, 30_000);
  it('true: anonymous GET passes the gate (route answers, never 401)', async () => {
    const app = await freshApp('true');
    const r = await request(app).get('/api/v1/findings');
    expect(r.status).not.toBe(401);
  });
  it('true: anonymous POST still requires auth (401)', async () => {
    const app = await freshApp('true');
    const r = await request(app).post('/api/v1/remediations').send({ deviceId: 'x', action: 'pkg_update', params: {} });
    expect(r.status).toBe(401);
  });
  it('true: an anonymous AI context preview still requires auth (401 AUTH_REQUIRED)', async () => {
    const app = await freshApp('true');
    const r = await request(app).get('/api/v1/ai/context-preview').query({ type: 'finding', id: 'any-id' });
    expect(r.status).toBe(401);
    expect(r.body.code).toBe('AUTH_REQUIRED');
    expect(r.headers['cache-control']).toBe('no-store');
  });
  it('true: an anonymous AI thread list still requires auth and stays non-cacheable', async () => {
    const app = await freshApp('true');
    const r = await request(app).get('/api/v1/ai/threads');
    expect(r.status).toBe(401);
    expect(r.body.code).toBe('AUTH_REQUIRED');
    expect(r.headers['cache-control']).toBe('no-store');
  });
  it('false: anonymous GET requires auth (401)', async () => {
    const app = await freshApp('false');
    const r = await request(app).get('/api/v1/findings');
    expect(r.status).toBe(401);
  });
});
