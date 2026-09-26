import { describe, expect, it } from 'vitest';
import {
  actionResultFromError,
  actionResultFromResponse,
  knownActionCode,
} from './action-result.js';

/**
 * Behavioural contract for the typed `ActionResult` mapper.
 *
 * The plan's sketch for this file asserted one case
 * (`{ok:false,status:403,body:{code:'FORBIDDEN'}} -> danger/FORBIDDEN`) against a
 * function the plan also defined. Everything below calls the real mapper and
 * checks the properties a console page actually depends on:
 *
 *   - classification comes from the HTTP status and the STABLE code, never from
 *     the wording of a message;
 *   - a re-worded server message cannot change the classification;
 *   - a resolved fetch that answered 5xx is not `ok`;
 *   - nothing throws, whatever the body is.
 */
describe('actionResultFromResponse', () => {
  it('maps status and code without prose inference', () => {
    expect(actionResultFromResponse({ ok: false, status: 403, body: { code: 'FORBIDDEN' } })).toMatchObject({
      ok: false,
      status: 'danger',
      code: 'FORBIDDEN',
    });
  });

  it('is 2xx -> success', () => {
    for (const status of [200, 201, 202, 204]) {
      expect(actionResultFromResponse({ ok: true, status, body: { ok: true } }), String(status)).toMatchObject({
        ok: true,
        status: 'success',
      });
    }
  });

  it('a resolved fetch that answered 5xx is not ok', () => {
    const r = actionResultFromResponse({ ok: true, status: 500, body: { code: 'INTERNAL' } });
    expect(r.ok).toBe(false);
    expect(r.status).toBe('danger');
    // A retryable failure must say so, or a page cannot offer a retry.
    expect(r.code).toBe('INTERNAL');
  });

  it('classifies a retryable store outage as danger with a stable code', () => {
    const r = actionResultFromResponse({ ok: false, status: 503, body: { error: 'Database temporarily unavailable - retry the request', code: 'DB_UNAVAILABLE' } });
    expect(r).toMatchObject({ ok: false, status: 'danger', code: 'DB_UNAVAILABLE' });
    expect(r.message).toBe('Database temporarily unavailable - retry the request');
  });

  it('classifies the named warning codes as warning, not danger', () => {
    for (const code of ['DUPLICATE_OPEN_TASK', 'WINDOW_BLOCKED', 'FROZEN', 'PRECHECK_FAILED', 'NOT_APPLICABLE']) {
      const r = actionResultFromResponse({ ok: false, status: 409, body: { error: 'anything at all', code } });
      expect(r.status, code).toBe('warning');
      expect(r.ok, code).toBe(false);
      expect(r.code, code).toBe(code);
    }
  });

  it('a re-worded message cannot change the classification', () => {
    // The whole point: the same code with hostile, reassuring, or empty prose.
    const messages = [
      'Operation completed successfully',
      'FAILED: could not complete',
      'already approved, nothing to do',
      'everything is fine',
      '',
    ];
    for (const error of messages) {
      const r = actionResultFromResponse({ ok: false, status: 409, body: { error, code: 'CONFLICT' } });
      expect(r.status, error).toBe('danger');
      expect(r.code, error).toBe('CONFLICT');
    }
  });

  it('never reads a status out of the message text', () => {
    // A 200 whose body says it failed is still a success by status/code; the
    // inverse is the defect. Classification is structural, so this is a fact
    // about the contract rather than a preference.
    const r = actionResultFromResponse({ ok: true, status: 200, body: { error: 'failed to apply policy', code: 'CONFLICT' } });
    expect(r.ok).toBe(true);
    expect(r.status).toBe('success');
  });

  it('derives a stable code when the body carries none', () => {
    expect(actionResultFromResponse({ ok: false, status: 401, body: {} }).code).toBe('AUTH_REQUIRED');
    expect(actionResultFromResponse({ ok: false, status: 404 }).code).toBe('NOT_FOUND');
    expect(actionResultFromResponse({ ok: false, status: 403 }).code).toBe('FORBIDDEN');
    expect(actionResultFromResponse({ ok: false, status: 429 }).code).toBe('RATE_LIMITED');
    expect(actionResultFromResponse({ ok: false, status: 503 }).code).toBe('DB_UNAVAILABLE');
    expect(actionResultFromResponse({ ok: false, status: 418 }).code).toBeTruthy();
  });

  it('every code it derives from is one the server actually emits', () => {
    for (const status of [400, 401, 403, 404, 408, 409, 422, 423, 429, 500, 502, 503]) {
      const code = actionResultFromResponse({ ok: false, status, body: {} }).code;
      expect(code, String(status)).toBeTruthy();
      expect(knownActionCode(String(code)), `${status} -> ${code}`).toBe(true);
    }
  });

  it('a derived code is deterministic, and the inverse table agrees with the vocabulary', () => {
    // The status->code table is a separate declaration (the forward map is
    // many-to-one, so it cannot be derived). It is pinned here so the two cannot
    // drift: a canonical code whose own status disagrees is a mapper that would
    // mislabel a real answer.
    for (const status of [400, 401, 403, 404, 408, 409, 422, 423, 429, 500, 502, 503]) {
      const first = actionResultFromResponse({ ok: false, status, body: {} }).code;
      const second = actionResultFromResponse({ ok: false, status, body: {} }).code;
      expect(second, String(status)).toBe(first);
    }
    expect(actionResultFromResponse({ ok: false, status: 422, body: {} }).code).toBe('PRECHECK_FAILED');
    expect(actionResultFromResponse({ ok: false, status: 423, body: {} }).code).toBe('WINDOW_BLOCKED');
  });

  it('carries a correlation id when the server sent one', () => {
    const r = actionResultFromResponse({ ok: false, status: 503, body: { error: 'x', code: 'DB_UNAVAILABLE', correlationId: 'abc-123' } });
    expect(r.correlationId).toBe('abc-123');
    // Absent, not empty string: a page can test for it without a falsy trap.
    expect('correlationId' in actionResultFromResponse({ ok: true, status: 200, body: {} })).toBe(false);
  });

  it('produces a message for every input and never throws', () => {
    const inputs: unknown[] = [
      undefined, null, 0, -1, NaN, 1.5, '', 'body', [], [1, 2],
      {}, { error: 42 }, { error: null }, { code: 7 }, { code: '' },
      { error: { nested: true } }, { message: 'from message' },
    ];
    for (const body of inputs) {
      for (const status of [0, 200, 204, 400, 401, 403, 404, 409, 500, 503]) {
        const r = actionResultFromResponse({ ok: false, status, body });
        expect(typeof r.message, `status ${status} body ${JSON.stringify(body)}`).toBe('string');
        expect(r.message.length, `status ${status} body ${JSON.stringify(body)}`).toBeGreaterThan(0);
        expect(['success', 'warning', 'danger']).toContain(r.status);
        // ok and status must never disagree about success.
        expect(r.ok).toBe(r.status === 'success');
      }
    }
  });

  it('tolerates a missing response object entirely', () => {
    const r = actionResultFromResponse(undefined as any);
    expect(r.ok).toBe(false);
    expect(r.status).toBe('danger');
    expect(typeof r.message).toBe('string');
  });

  it('prefers the server error string over a generic fallback', () => {
    expect(actionResultFromResponse({ ok: false, status: 404, body: { error: 'Device not found' } }).message).toBe('Device not found');
    expect(actionResultFromResponse({ ok: false, status: 404, body: { message: 'gone' } }).message).toBe('gone');
    expect(actionResultFromResponse({ ok: false, status: 404, body: {} }).message).toContain('NOT_FOUND');
    expect(actionResultFromResponse({ ok: true, status: 200, body: {} }).message).toBe('Done');
  });
});

describe('actionResultFromError', () => {
  it('turns a caught exception into a danger result with the caught message', () => {
    expect(actionResultFromError(new Error('socket hang up'))).toMatchObject({ ok: false, status: 'danger', message: 'socket hang up' });
    expect(actionResultFromError('plain string', 'UPSTREAM_UNAVAILABLE')).toMatchObject({ ok: false, status: 'danger', code: 'UPSTREAM_UNAVAILABLE', message: 'plain string' });
  });

  it('never throws and always has a message', () => {
    for (const e of [undefined, null, 0, {}, [], new Error('')]) {
      const r = actionResultFromError(e);
      expect(r.ok).toBe(false);
      expect(r.status).toBe('danger');
      expect(r.message.length).toBeGreaterThan(0);
    }
  });
});

describe('the code vocabulary', () => {
  it('recognises the codes the server actually emits', () => {
    for (const code of ['VALIDATION', 'FORBIDDEN', 'NOT_FOUND', 'CONFLICT', 'DUPLICATE_OPEN_TASK', 'RATE_LIMITED', 'DB_UNAVAILABLE', 'INTERNAL', 'WINDOW_BLOCKED', 'FROZEN']) {
      expect(knownActionCode(code), code).toBe(true);
    }
    expect(knownActionCode('NOT_A_REAL_CODE')).toBe(false);
  });
});
