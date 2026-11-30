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
  // FE-002: a second task for a finding that already has one open, and a
  // terminal finding. Both 409 with a stable code so the console can name
  // the open task rather than rendering a generic failure.
  DUPLICATE_OPEN_TASK: 409,
  FINDING_NOT_REMEDIABLE: 409,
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
  AI_KEY_STORAGE_UNAVAILABLE: 503,
  AI_DISABLED: 403,
  AI_NOT_CONFIGURED: 409,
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
  // P1 Task 13: the resumable operation run (lib/operation-run.ts). A run that
  // cannot be recorded did not happen, so it is 503 (the platform is not
  // misbehaving, the dependency is); a run held by another owner is a 409 so a
  // second caller is told to wait; a rolled-back run is 503 because the state is
  // unchanged and a retry converges.
  OPERATION_RUN_REQUIRES_DATABASE: 503,
  OPERATION_RUN_BUSY: 409,
  OPERATION_RUN_FAILED: 503,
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
  it('preserves legacy { status, error } throws, mapping the status to its taxonomy code', () => {
    // Round-5 A6.1: legacy throws used to all answer code INTERNAL (409s
    // included); toErrorBody now maps status -> code so clients can branch.
    const mapped = toErrorBody({ status: 409, error: 'Cannot approve from scheduled' });
    expect(mapped.status).toBe(409);
    expect(mapped.body).toEqual({ error: 'Cannot approve from scheduled', code: 'CONFLICT' });
    expect(toErrorBody({ status: 403, error: 'nope' }).body.code).toBe('FORBIDDEN');
    expect(toErrorBody({ status: 404, error: 'nope' }).body.code).toBe('NOT_FOUND');
    expect(toErrorBody({ status: 500, error: 'nope' }).body.code).toBe('INTERNAL');
  });

  it('keeps the MESSAGE of Object.assign(new Error(msg), { status }) throws (round-5 QA P1-3)', () => {
    // pki CSR + audit-queue-full surface these; dropping the text turned
    // actionable 400/429 responses into generic 'Internal error'.
    const e = Object.assign(new Error('CSR signature verification failed'), { status: 400 });
    const r = toErrorBody(e);
    expect(r.status).toBe(400);
    expect(r.body.error).toBe('CSR signature verification failed');
    expect(r.body.code).toBe('VALIDATION');
    const busy = Object.assign(new Error('audit queue full - retry after 1s'), { status: 429 });
    expect(toErrorBody(busy).body).toEqual({ error: 'audit queue full - retry after 1s', code: 'RATE_LIMITED' });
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
