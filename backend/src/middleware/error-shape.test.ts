import { afterEach, describe, it, expect, vi } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import express from 'express';
import { app } from '../main.js';
import { prisma } from '../lib/prisma.js';
import { AiError, type AiErrorCode } from '../modules/ai/errors.js';
import { errorHandler } from './errorHandler.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
function bearer(role: string) {
  const token = jwt.sign(
    { sub: 'test-' + role.toLowerCase(), email: `${role.toLowerCase()}@test.local`, role, tenantId: 't_default' ,
  ver: 1, },
    JWT_SECRET,
    { expiresIn: '1h' },
  );
  return `Bearer ${token}`;
}
const analyst = () => bearer('Analyst');
const uid = () => Math.random().toString(36).slice(2, 8);

// Uniform error shape: every API error keeps the legacy { error: string }
// field (existing clients/tests match on text) and gains a stable `code`
// from the VmrError taxonomy. Locks the three by-id 404s plus the bad-JWT
// 401 that previously returned { error } without a code.
describe('uniform error shape (404 NOT_FOUND + 401 AUTH_REQUIRED)', () => {
  it('GET /devices/:no-such-id -> 404 NOT_FOUND, text unchanged', async () => {
    const r = await request(app).get('/api/v1/devices/no-such-device-' + uid()).set('Authorization', analyst());
    expect(r.status).toBe(404);
    expect(r.body.error).toBe('Device not found');
    expect(r.body.code).toBe('NOT_FOUND');
  });

  it('GET /findings/:no-such-id -> 404 NOT_FOUND, text unchanged', async () => {
    const r = await request(app).get('/api/v1/findings/no-such-finding-' + uid()).set('Authorization', analyst());
    expect(r.status).toBe(404);
    expect(r.body.error).toBe('Not found');
    expect(r.body.code).toBe('NOT_FOUND');
  });

  it('GET /scans/:no-such-id -> 404 NOT_FOUND, text unchanged', async () => {
    const r = await request(app).get('/api/v1/scans/no-such-scan-' + uid()).set('Authorization', analyst());
    expect(r.status).toBe(404);
    expect(r.body.error).toBe('Not found');
    expect(r.body.code).toBe('NOT_FOUND');
  });

  it('bad JWT -> 401 with code AUTH_REQUIRED, text unchanged (devices)', async () => {
    const r = await request(app).get('/api/v1/devices/dev_001').set('Authorization', 'Bearer this-is-not-a-valid-jwt');
    expect(r.status).toBe(401);
    expect(r.body.error).toBe('Invalid token');
    expect(r.body.code).toBe('AUTH_REQUIRED');
  });

  it('bad JWT -> 401 with code AUTH_REQUIRED (findings + scans)', async () => {
    const f = await request(app).get('/api/v1/findings').set('Authorization', 'Bearer this-is-not-a-valid-jwt');
    expect(f.status).toBe(401);
    expect(f.body.error).toBe('Invalid token');
    expect(f.body.code).toBe('AUTH_REQUIRED');

    const s = await request(app).get('/api/v1/scans').set('Authorization', 'Bearer this-is-not-a-valid-jwt');
    expect(s.status).toBe(401);
    expect(s.body.error).toBe('Invalid token');
    expect(s.body.code).toBe('AUTH_REQUIRED');
  });

  it('missing token -> 401 with code AUTH_REQUIRED', async () => {
    const r = await request(app).get('/api/v1/devices/dev_001');
    expect(r.status).toBe(401);
    expect(typeof r.body.error).toBe('string');
    expect(r.body.code).toBe('AUTH_REQUIRED');
  });
});

// P1 Task 15 / BE-024: a REJECTED async route must answer the SAME envelope as
// every other API error — the flat `{ error, code }` body, a stable code, and no
// dependency text. Before the single rejection boundary the request never
// answered at all (Express 4 discards the promise an async handler returns), so
// there was no shape to lock. This case is the shape contract for the funnel
// path that a database/filesystem/upstream failure takes.
describe('AI errors through the global funnel', () => {
  it('preserves every stable AI code and its exact HTTP status in a flat body', async () => {
    const expected: Record<AiErrorCode, number> = {
      AI_DISABLED: 403,
      AI_NOT_CONFIGURED: 409,
      AI_KEY_STORAGE_UNAVAILABLE: 503,
      AI_CREDENTIAL_UNREADABLE: 503,
      AI_FORBIDDEN: 403,
      AI_CONTEXT_NOT_FOUND: 404,
      AI_EGRESS_DENIED: 400,
      AI_LOCAL_EGRESS_DISABLED: 403,
      AI_RATE_LIMITED: 429,
      AI_CONCURRENCY_LIMITED: 429,
      AI_TOKEN_CAP: 429,
      AI_PROVIDER_AUTH: 502,
      AI_PROVIDER_RATE_LIMIT: 502,
      AI_PROVIDER_TIMEOUT: 504,
      AI_PROVIDER_UNAVAILABLE: 502,
      AI_CONTENT_FILTERED: 422,
      AI_UPSTREAM_INVALID: 502,
      AI_UPSTREAM_TOO_LARGE: 502,
      AI_TEST_TRANSPORT_REQUIRED: 503,
      AI_THREAD_LIMIT: 409,
      AI_THREAD_TURN_IN_PROGRESS: 409,
      AI_THREAD_TURN_STATE: 409,
    };
    const probe = express();
    probe.get('/:code', (req, res, next) => {
      next(new AiError(req.params.code as AiErrorCode, 'Safe AI refusal'));
    });
    probe.use(errorHandler);

    for (const [code, status] of Object.entries(expected)) {
      const response = await request(probe).get(`/${code}`);
      expect(response.status, code).toBe(status);
      expect(response.type, code).toBe('application/json');
      expect(response.body, code).toEqual({ error: 'Safe AI refusal', code });
    }
  });
});

describe('uniform error shape for a rejected async route', () => {
  afterEach(() => { vi.restoreAllMocks(); });

  it('GET /settings with a failing dependency -> 500 INTERNAL, flat body, no leak', async () => {
    const spy = vi.spyOn(prisma.platformSetting, 'findMany')
      .mockRejectedValue(new Error('ESACCT: SQLITE_READONLY: attempt to write a readonly database at /srv/vmr/prisma/dev.db'));
    try {
      const r = await request(app).get('/api/v1/settings').set('Authorization', analyst()).timeout({ deadline: 4000 });
      expect(r.status, 'the route hung instead of answering the funnel').toBe(500);
      // The envelope is FLAT, exactly like a 404/401 above — not a nested
      // { error: { message } } object and not Express's HTML default page.
      expect(r.type).toBe('application/json');
      expect(Object.keys(r.body).sort()).toEqual(['code', 'error']);
      expect(r.body).toEqual({ error: 'Internal error', code: 'INTERNAL' });
      expect(r.text).not.toContain('ESACCT');
      expect(r.text).not.toContain('SQLITE_READONLY');
      expect(r.text).not.toContain('dev.db');
      expect(r.text).not.toContain('at Object');
    } finally {
      spy.mockRestore();
    }
  });
});
