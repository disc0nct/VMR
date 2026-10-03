import { describe, expect, it } from 'vitest';
import {
  ACTION_CODE_STATUS,
  actionResultFromError,
  actionResultFromResponse,
  canonicalCodeForStatus,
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

  it('every code it derives is a code THIS console knows', () => {
    // Stated as what it is, because the old name of this test was a lie. It
    // said "every code it derives from is one the server actually emits" and
    // then asked `knownActionCode()`, which is `hasOwnProperty` on this same
    // file's table: a closed loop. Measured — pointing a canonical entry at a
    // code the server has never emitted left it 17/17 green.
    //
    // What it DOES prove is worth having: across every status the mapper can be
    // handed, the code it invents is always one the console can name, so no
    // caller can receive a code it could not look up. The cross-boundary half —
    // that the server emits these at all — is `action-result.contract.test.ts`,
    // which imports `VmrError.CODE_STATUS` from the backend.
    for (let status = 100; status <= 599; status++) {
      const code = actionResultFromResponse({ ok: false, status, body: {} }).code;
      expect(typeof code, String(status)).toBe('string');
      expect(knownActionCode(String(code)), `${status} -> ${code}`).toBe(true);
    }
    // 488 of the 500 statuses in that sweep have no canonical entry, so the
    // spot-checks below are two of many — named because they are the two the
    // mapper's own comment talks about, and they prove the sweep reached the
    // fallback branch rather than only the table.
    expect(canonicalCodeForStatus(418)).toBeUndefined();
    expect(actionResultFromResponse({ ok: false, status: 418, body: {} }).code).toBe('VALIDATION');
    expect(actionResultFromResponse({ ok: false, status: 599, body: {} }).code).toBe('INTERNAL');
  });

  it('every canonical code answers with the status it is canonical FOR', () => {
    // THE check the comment on the inverse table describes, and the one the test
    // that used to live here only claimed. That test derived the code twice from
    // the same lookup and compared the two — it would have passed if the mapper
    // returned a constant — and it stayed green when PRECHECK_FAILED moved from
    // 422 to 418. Two literal assertions about 422 and 423 are not a whole-table
    // pin.
    //
    // Both directions, over every status the mapper can be asked about:
    //   no canonical for the status -> the fallback is still a code the console
    //                                  knows;
    //   a canonical for the status   -> the mapper returns exactly it, AND that
    //                                  code answers with that same status in
    //                                  ACTION_CODE_STATUS.
    let canonicalFound = 0;
    for (let status = 100; status <= 599; status++) {
      const canonical = canonicalCodeForStatus(status);
      const derived = actionResultFromResponse({ ok: false, status, body: {} }).code;
      if (canonical === undefined) {
        expect(knownActionCode(String(derived)), `no canonical for ${status}, so the fallback must be a known code`).toBe(true);
        continue;
      }
      canonicalFound++;
      expect(derived, `${status} -> ${canonical}`).toBe(canonical);
      expect(
        ACTION_CODE_STATUS[canonical],
        `${canonical} is canonical for ${status} but answers with ${String(ACTION_CODE_STATUS[canonical])}`,
      ).toBe(status);
    }
    // Non-vacuity floor, and it is load-bearing: the assertion above is SKIPPED
    // for any status with no canonical entry, so an emptied inverse table would
    // satisfy the whole loop. The two statuses the old test spot-checked are
    // still pinned explicitly, because they are the two an operator sees most.
    expect(canonicalFound).toBeGreaterThanOrEqual(12);
    expect(canonicalCodeForStatus(422)).toBe('PRECHECK_FAILED');
    expect(canonicalCodeForStatus(423)).toBe('WINDOW_BLOCKED');
    // And 409, which is the row this lane measured as the ONE many-to-one
    // canonical a derived inverse table would repoint with nothing noticing.
    // `action-result.ts` says so by name; this is the assertion it rests on, and
    // it was the gap between the two — the comment claimed a pin that did not
    // exist. Verified by mutation: `409: 'KB_NOT_CATALOGUED'` leaves the whole
    // suite green, and this line is what turns it red.
    expect(canonicalCodeForStatus(409)).toBe('CONFLICT');
    expect(actionResultFromResponse({ ok: false, status: 409, body: {} }).code).toBe('CONFLICT');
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
  it('recognises the codes the console classifies', () => {
    // Not "the codes the server actually emits" — that was the old name, and
    // this assertion cannot support it: it checks the table in the same module.
    // The cross-boundary half is `action-result.contract.test.ts`, which reads
    // the server's `VmrError.CODE_STATUS`. What this keeps is a named list, so
    // dropping a code a page depends on is a red line here.
    for (const code of ['VALIDATION', 'FORBIDDEN', 'NOT_FOUND', 'CONFLICT', 'DUPLICATE_OPEN_TASK', 'RATE_LIMITED', 'DB_UNAVAILABLE', 'INTERNAL', 'WINDOW_BLOCKED', 'FROZEN']) {
      expect(knownActionCode(code), code).toBe(true);
    }
    expect(knownActionCode('NOT_A_REAL_CODE')).toBe(false);
  });

  it('the accessor rejects every code outside the table — including inherited ones', () => {
    // The contract test compares the EXPORT against the backend's taxonomy, so
    // the export has to BE the table `knownActionCode` reads. The loop below is
    // what carries that: a `knownActionCode` reading a different table (or an
    // emptied one) rejects every key the export names, and this goes red. The
    // forward direction is asserted too, but it is close to tautological —
    // `knownActionCode` IS `hasOwnProperty` on that object — and it self-skips
    // on an empty table, so the contract test's own floor is what rules that
    // case out, not this line.
    for (const code of Object.keys(ACTION_CODE_STATUS)) {
      expect(knownActionCode(code), code).toBe(true);
    }
    // `toString` and `__proto__` are here on purpose: they are inherited, not
    // own, properties, so an implementation that stopped using
    // `hasOwnProperty` (say, `code in ACTION_CODE_STATUS`) would start
    // recognising every prototype member as a server code. `OPERATION_RUN_BUSY`
    // is a real server code the console deliberately does not classify, which
    // is the subset direction the contract test pins.
    for (const code of ['', 'toString', 'constructor', '__proto__', 'OPERATION_RUN_BUSY', 'unknown']) {
      expect(knownActionCode(code), code).toBe(false);
    }
  });
});
