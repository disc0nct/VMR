/**
 * The audit chain verdict, asserted the way the route can actually answer it.
 *
 * WHY THIS EXISTS, and why it is a MODULE rather than four edits. Four suites
 * asserted `expect(body.chainValid).toBe(true)` against `GET /api/v1/audit`, the
 * LIST endpoint. That field is null BY DESIGN whenever the page cannot be
 * certified as a contiguous slice of the chain, and the route says so in a
 * sibling field: `chainValidOf` is 'page' when the verdict covers the returned
 * page, and 'none' together with a named `chainScope` when there is no verdict at
 * all - 'filtered', 'tenant-filtered', 'empty-window' or 'fallback-truncated'.
 *
 * So those assertions were not wrong about the chain; they were asking the LIST
 * endpoint a question it refuses to answer, and the refusal surfaced as a failure
 * in whichever file happened to run after something left the scope non-contiguous.
 * Observed twice in one day: `src/modules/vuln/bulk.test.ts` and
 * `tests/e2e/t11-lifecycle.e2e.test.ts`, each passing alone and failing in the
 * full suite for a reason that had nothing to do with the code it exercised.
 *
 * THE CHAIN CLAIM BELONGS ON `GET /api/v1/audit/verify`, which reads the whole
 * table with no `where` clause and is therefore scope-independent by
 * construction. It is also a STRONGER check than the one it replaces, because it
 * certifies the entire chain rather than a fifty-event window. The list assertion
 * is kept, but it asserts the contract the route actually documents: either a
 * verdict, or a NAMED REASON for having none.
 *
 * WHY A HELPER AND NOT A COPY. A restated expression is two answers to one
 * question, and this repository has been bitten by one four times. Five files
 * needed this assertion; one definition means a future sixth cannot drift.
 */
import { expect } from 'vitest';
import request from 'supertest';
import { app } from '../src/main.js';

export const AUDIT_SCOPES = [
  'window',
  'tenant-filtered',
  'filtered',
  'empty-window',
  'fallback-truncated',
] as const;

export type AuditScope = (typeof AUDIT_SCOPES)[number];

/**
 * Assert the hash chain is intact, on the endpoint that can decide it.
 *
 * `verdict` is a supertest response already carrying the Authorization header, so
 * callers keep their existing auth helper rather than this module inventing one.
 */
export async function expectAuditChainIntact(verdict: request.Response, context: string) {
  expect(
    verdict.status,
    `${context}: GET /api/v1/audit/verify must answer 200 so the chain can be certified`,
  ).toBe(200);
  expect(
    verdict.body.chainValid,
    `${context}: the audit hash chain is not valid - a write must not fork it. ` +
      'This endpoint reads the whole table, so the verdict is scope-independent and this ' +
      'message means the chain is broken rather than that the page could not be certified.',
  ).toBe(true);
}

/**
 * Assert what the LIST endpoint can answer: a verdict, or a named reason for
 * having none. A bare `true` would be a claim the response cannot make; a bare
 * `null` would be a claim this helper cannot verify. The PAIR is the contract.
 */
export function expectAuditListScope(list: request.Response, context: string): AuditScope {
  expect(list.status, `${context}: GET /api/v1/audit must answer 200`).toBe(200);
  const scope = list.body?.chainScope as AuditScope | undefined;
  expect(
    AUDIT_SCOPES as readonly string[],
    `${context}: the list endpoint reported an unknown chainScope ${JSON.stringify(scope)}. ` +
      'A new scope is a contract change and belongs in AUDIT_SCOPES, not accepted silently.',
  ).toContain(scope);
  if (scope === 'window') {
    expect(list.body.chainValidOf, `${context}: a windowed page must name its scope as 'page'`).toBe('page');
    expect(
      typeof list.body.chainValid,
      `${context}: a windowed page's verdict must be a real boolean, not absent`,
    ).toBe('boolean');
  } else {
    expect(
      list.body.chainValidOf,
      `${context}: scope ${scope} means there is no verdict, so chainValidOf must say 'none'`,
    ).toBe('none');
    expect(
      list.body.chainValid,
      `${context}: no verdict must be null rather than a misleading false`,
    ).toBeNull();
  }
  return scope as AuditScope;
}

/** Convenience: the scope-independent verdict endpoint, with the caller's auth. */
export function verifyEndpoint(authHeader: string) {
  return request(app).get('/api/v1/audit/verify').set('Authorization', authHeader);
}
