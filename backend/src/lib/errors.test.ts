import { describe, it, expect, vi } from 'vitest';
import { z } from 'zod';
import { VmrError, toErrorBody, warn } from './errors.js';
import type { ErrorCode } from './errors.js';

// Canonical status per code, as documented in the errors.ts contract.
const EXPECTED_STATUS: Record<ErrorCode, number> = {
  VALIDATION: 400,
  INVALID_PKG: 400,
  KB_NOT_CATALOGUED: 409,
  NOT_APPLICABLE: 422,
  MANAGER_MISSING: 409,
  PACKAGE_NOT_MIRRORED: 404,
  AUTH_REQUIRED: 401,
  FORBIDDEN: 403,
  NOT_FOUND: 404,
  CONFLICT: 409,
  RATE_LIMITED: 429,
  DEVICE_OFFLINE: 422,
  PRECHECK_FAILED: 422,
  WINDOW_BLOCKED: 423,
  FROZEN: 423,
  BREAKER_OPEN: 503,
  BLAST_RADIUS: 429,
  TIMEOUT: 408,
  UPSTREAM_UNAVAILABLE: 502,
  DB_UNAVAILABLE: 503,
  INTERNAL: 500,
};

describe('VmrError taxonomy', () => {
  it('covers exactly the documented catalog', () => {
    expect(Object.keys(VmrError.CODE_STATUS).sort()).toEqual(Object.keys(EXPECTED_STATUS).sort());
  });

  it('maps every ErrorCode to its documented status', () => {
    for (const [code, status] of Object.entries(EXPECTED_STATUS)) {
      expect(VmrError.CODE_STATUS[code as ErrorCode]).toBe(status);
      const err = new VmrError(code as ErrorCode, 'boom');
      expect(err.status).toBe(status);
      expect(err.code).toBe(code);
      expect(err).toBeInstanceOf(Error);
      const mapped = toErrorBody(err);
      expect(mapped.status).toBe(status);
      expect(mapped.body).toEqual({ error: 'boom', code });
    }
  });

  it('carries optional details without affecting the body', () => {
    const err = new VmrError('CONFLICT', 'clash', { taskId: 't_1' });
    expect(err.details).toEqual({ taskId: 't_1' });
    expect(toErrorBody(err).body).toEqual({ error: 'clash', code: 'CONFLICT' });
  });
});

describe('toErrorBody legacy compat', () => {
  it('preserves legacy { status, error } throws, adding code INTERNAL', () => {
    const mapped = toErrorBody({ status: 409, error: 'Cannot approve from scheduled' });
    expect(mapped.status).toBe(409);
    expect(mapped.body).toEqual({ error: 'Cannot approve from scheduled', code: 'INTERNAL' });
  });

  it('maps zod errors to VALIDATION/400 joining issues exactly like the routes did', () => {
    const schema = z.object({ deviceId: z.string(), count: z.number() });
    const parsed = schema.safeParse({ count: 'NaN' });
    expect(parsed.success).toBe(false);
    if (parsed.success) return;
    const inline = parsed.error.issues.map((i) => `${i.path.join('.')}: ${i.message}`).join('; ');
    const mapped = toErrorBody(parsed.error);
    expect(mapped.status).toBe(400);
    expect(mapped.body.code).toBe('VALIDATION');
    expect(mapped.body.error).toBe(inline);
    expect(mapped.body.error).toContain('deviceId');
  });

  it('maps unknown throws to INTERNAL/500 Internal error', () => {
    expect(toErrorBody(undefined)).toEqual({ status: 500, body: { error: 'Internal error', code: 'INTERNAL' } });
    expect(toErrorBody(null)).toEqual({ status: 500, body: { error: 'Internal error', code: 'INTERNAL' } });
    expect(toErrorBody('plain string')).toEqual({ status: 500, body: { error: 'Internal error', code: 'INTERNAL' } });
    // Plain Errors have no .error field, so the old catch blocks rendered
    // them as 'Internal error' too; keep that behavior (no message leak).
    expect(toErrorBody(new Error('kaboom'))).toEqual({ status: 500, body: { error: 'Internal error', code: 'INTERNAL' } });
  });
});

describe('warn', () => {
  it('emits a single structured [tag] message (code=...) line', () => {
    const spy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    try {
      warn('remediation digest', new Error('db gone'), 150);
      expect(spy).toHaveBeenCalledTimes(1);
      expect(spy.mock.calls[0][0]).toBe('[remediation digest] db gone (code=INTERNAL)');
    } finally {
      spy.mockRestore();
    }
  });

  it('reports the VmrError code and truncates to maxLen', () => {
    const spy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    try {
      warn('remediation freeze', new VmrError('FROZEN', 'x'.repeat(500)), 150);
      expect(spy).toHaveBeenCalledTimes(1);
      const line = String(spy.mock.calls[0][0]);
      expect(line.startsWith('[remediation freeze] ')).toBe(true);
      expect(line.endsWith('(code=FROZEN)')).toBe(true);
      expect(line.length).toBe('[remediation freeze] '.length + 150 + ' (code=FROZEN)'.length);
    } finally {
      spy.mockRestore();
    }
  });
});
