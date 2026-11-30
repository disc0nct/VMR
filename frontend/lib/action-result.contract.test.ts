import { describe, expect, it } from 'vitest';
import { VmrError } from '../../backend/src/lib/errors';
import {
  CREATE_REFUSAL_CODES,
  CREATE_REFUSAL_DUPLICATE,
  CREATE_REFUSAL_NOT_REMEDIABLE,
} from '../../shared/remediation-contract';
import {
  ACTION_CODE_STATUS,
  actionResultFromResponse,
  knownActionCode,
  WARNING_ACTION_CODES,
} from './action-result';

/**
 * ═══════════════════════════════════════════════════════════════════════════
 *  CROSS-BOUNDARY CONTRACT TEST — the console's error-code vocabulary.
 * ═══════════════════════════════════════════════════════════════════════════
 *
 * `action-result.ts` states the server's error codes and the HTTP status each one
 * answers with. Its comments carried THREE claims about how that table was kept
 * in step, and every one of them named a guard that did not exist where it said
 * it did.
 *
 *   1. "kept in step by `action-result.test.ts`, which asserts every mapped
 *      status against the backend taxonomy the suite can read."  That suite
 *      never read it. Its closest test — "every code it derives from is one the
 *      server actually emits" — asked `knownActionCode()`, which is
 *      `hasOwnProperty` on the SAME table, so it was a closed loop. Measured:
 *      adding a code the server has never emitted and pointing a canonical entry
 *      at it left that file 17/17 green.
 *   2. "the inverse table agrees with the vocabulary".  The test derived the code
 *      TWICE from one lookup and compared the two results, which would pass if
 *      the mapper returned a constant. Measured: changing
 *      `CODE_STATUS.PRECHECK_FAILED` from 422 to 418 left it green.
 *   3. the 23 numeric values were read by nothing in-process at all —
 *      `hasOwnProperty` touches the KEYS only. A table that read as a status
 *      contract and functioned as decoration.
 *
 * The honest part of claims 1 and 2: the backend suite DID hold a cross-boundary
 * check (`backend/src/lib/write-durability.test.ts`), so the contract was not
 * simply unguarded. It read `action-result.ts` as TEXT — `src.indexOf('const
 * CODE_STATUS: Record<string, number> = {')` and a regex per entry — which cannot
 * see a frozen table or a computed key, and which had to be taught about every
 * declaration form. It has been replaced by this file, and the note left behind
 * in its place says where the claim went. This file can do what that one could
 * not, because the frontend is the side that can import the backend module: the
 * backend cannot import a frontend module at all without putting a file outside
 * its `rootDir` into the program.
 *
 * So this file imports the BACKEND MODULE (never its text — a substring
 * assertion proves a string exists in a file, not that the server emits it) and
 * compares the console's table against the live `VmrError.CODE_STATUS` in both
 * directions that matter.
 *
 * Every assertion below is decidable against a NEW INPUT:
 *   - a frontend code the server does not have      -> "every code … the server has"
 *   - a status that drifted (422 -> 418)             -> "… the status the server answers with"
 *   - a new server code nobody classified            -> "the exact slack"
 *   - a warning branch for a code the server dropped -> "every warning code …"
 *   - a shared refusal spelling the server renames   -> the two `new VmrError(…)`
 *     lines below stop COMPILING, and `npx tsc --noEmit` is the gate.
 */

/** The live server taxonomy: the only runtime definition of code -> status. */
const SERVER_CODES: Record<string, number> = VmrError.CODE_STATUS;

describe('the console vocabulary is a pinned subset of the server taxonomy', () => {
  it('the two tables being compared are populated, so nothing below is vacuous', () => {
    // The positive control. A set-comparison between two empty objects passes
    // for the wrong reason, so establish that both sides have members before
    // any claim is made about their contents or their agreement.
    const consoleCodes = Object.keys(ACTION_CODE_STATUS);
    const serverCodes = Object.keys(SERVER_CODES);
    expect(consoleCodes.length).toBeGreaterThan(20);
    expect(serverCodes.length).toBeGreaterThan(consoleCodes.length);
    // A member of each, read through both the table and the accessor that
    // production code actually uses.
    expect(ACTION_CODE_STATUS.VALIDATION).toBe(400);
    expect(knownActionCode('VALIDATION')).toBe(true);
    expect(knownActionCode('NOT_A_REAL_CODE')).toBe(false);
  });

  it('every code the console classifies is a code the server has', () => {
    // The claim `action-result.ts` used to make about `knownActionCode` without
    // testing: a code the backend stopped emitting ten releases ago used to sail
    // through, because the only checker was this file's own key list.
    for (const code of Object.keys(ACTION_CODE_STATUS)) {
      expect(Object.prototype.hasOwnProperty.call(SERVER_CODES, code), `${code} is not in the server's ErrorCode taxonomy`).toBe(true);
    }
  });

  it('the exact slack is stated, so a NEW server code cannot slip in unnoticed', () => {
    // The console deliberately classifies fewer codes than the server emits: a
    // console button cannot start an operation run, so OPERATION_RUN_* has no
    // classification here. That is a DECISION, and a decision that is not
    // written down is indistinguishable from an oversight — so the slack is
    // asserted in full. A server that adds a code turns this red, which is the
    // point: whoever adds it has to say whether the console classifies it.
    const serverOnly = Object.keys(SERVER_CODES)
      .filter((code) => !Object.prototype.hasOwnProperty.call(ACTION_CODE_STATUS, code))
      .sort();
    expect(
      serverOnly,
      `the server now emits ${serverOnly.length} codes the console does not classify; say which of them the console classifies and which it deliberately does not`,
    ).toEqual([
      // AI codes are handled by the assistant/config/SSE surfaces, not the generic remediation action-result mapper.
      'AI_CONCURRENCY_LIMITED',
      'AI_CONTENT_FILTERED',
      'AI_CONTEXT_NOT_FOUND',
      'AI_CREDENTIAL_UNREADABLE',
      'AI_DISABLED',
      'AI_EGRESS_DENIED',
      'AI_FORBIDDEN',
      'AI_KEY_STORAGE_UNAVAILABLE',
      'AI_LOCAL_EGRESS_DISABLED',
      'AI_NOT_CONFIGURED',
      'AI_PROVIDER_AUTH',
      'AI_PROVIDER_RATE_LIMIT',
      'AI_PROVIDER_TIMEOUT',
      'AI_PROVIDER_UNAVAILABLE',
      'AI_RATE_LIMITED',
      'AI_TEST_TRANSPORT_REQUIRED',
      'AI_THREAD_LIMIT',
      'AI_THREAD_TURN_IN_PROGRESS',
      'AI_THREAD_TURN_STATE',
      'AI_TOKEN_CAP',
      'AI_UPSTREAM_INVALID',
      'AI_UPSTREAM_TOO_LARGE',
      'OPERATION_RUN_BUSY',
      'OPERATION_RUN_FAILED',
      'OPERATION_RUN_REQUIRES_DATABASE',
    ]);
  });

  it('every status the console maps is the status the server answers with', () => {
    // THIS is what makes the 23 numbers load-bearing. They used to be read by
    // nothing, so a 422 silently became a 418 and every status-only consumer
    // (a proxy, a test double, an error boundary) would have been answering a
    // question this table no longer answered.
    for (const [code, status] of Object.entries(ACTION_CODE_STATUS)) {
      expect(SERVER_CODES[code], `${code} maps to ${status} here and ${String(SERVER_CODES[code])} on the server`).toBe(status);
    }
  });

  it('the two create-refusal codes are the shared declaration AND the server taxonomy', () => {
    // TYPE-LEVEL PIN, and it is free: these two lines stop compiling if
    // `ErrorCode` ever drops either shared spelling. `npx tsc --noEmit` runs
    // them, so a server-side rename is a red build and not a console that has
    // quietly stopped naming the open task.
    const asDuplicate = new VmrError(CREATE_REFUSAL_DUPLICATE, 'x');
    const asNotRemediable = new VmrError(CREATE_REFUSAL_NOT_REMEDIABLE, 'x');

    // …and the same two facts at runtime, so the pin is not only a type. The
    // `hasOwnProperty` assertions are load-bearing: without them the two
    // comparisons below are `undefined === undefined` for a code that has left
    // BOTH tables, which is the one failure they cannot otherwise see.
    expect(asDuplicate.code).toBe(CREATE_REFUSAL_DUPLICATE);
    expect(asNotRemediable.code).toBe(CREATE_REFUSAL_NOT_REMEDIABLE);
    for (const code of [CREATE_REFUSAL_DUPLICATE, CREATE_REFUSAL_NOT_REMEDIABLE]) {
      expect(Object.prototype.hasOwnProperty.call(SERVER_CODES, code), `${code} is not in the server's ErrorCode taxonomy`).toBe(true);
    }
    expect(ACTION_CODE_STATUS[CREATE_REFUSAL_DUPLICATE]).toBe(SERVER_CODES[CREATE_REFUSAL_DUPLICATE]);
    expect(ACTION_CODE_STATUS[CREATE_REFUSAL_NOT_REMEDIABLE]).toBe(SERVER_CODES[CREATE_REFUSAL_NOT_REMEDIABLE]);
    // The console recognises them as codes without either string being spelled
    // in `action-result.ts` — they are computed keys off `shared/`. If the two
    // shared constants ever became the same string, the table would silently
    // lose a key and every loop over it would still pass, so the distinctness is
    // asserted rather than assumed.
    expect(CREATE_REFUSAL_DUPLICATE).not.toBe(CREATE_REFUSAL_NOT_REMEDIABLE);
    expect(new Set(CREATE_REFUSAL_CODES).size).toBe(CREATE_REFUSAL_CODES.length);
    expect(knownActionCode(CREATE_REFUSAL_DUPLICATE)).toBe(true);
    expect(knownActionCode(CREATE_REFUSAL_NOT_REMEDIABLE)).toBe(true);
  });
});

describe('the warning classification is a set of real codes, not a decorative list', () => {
  it('every code answered with a warning is one the server emits, and a danger code stays danger', () => {
    for (const code of WARNING_ACTION_CODES) {
      // A warning branch for a code the server never emits is a dead branch
      // that reads like a contract, and `action-result.ts` says "a new code
      // defaults to danger until someone states otherwise" — so a code nobody
      // can receive must not be in here.
      expect(Object.prototype.hasOwnProperty.call(SERVER_CODES, code), `${code} is classified as a warning but the server never emits it`).toBe(true);
      expect(Object.prototype.hasOwnProperty.call(ACTION_CODE_STATUS, code), `${code} is not a code the console knows`).toBe(true);
      expect(actionResultFromResponse({ ok: false, status: 409, body: { code } }).status, code).toBe('warning');
    }
    // The positive control in the other direction: a real 409 code that is NOT
    // listed still reads as danger, so the list above is a decision rather than
    // a synonym for "409".
    expect(actionResultFromResponse({ ok: false, status: 409, body: { code: 'CONFLICT' } }).status).toBe('danger');
  });
});
