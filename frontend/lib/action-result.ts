/**
 * `ActionResult` — the typed frontend contract for "the operator pressed a
 * button and here is what happened".
 *
 * WHY THIS EXISTS. Every console page that mutates something re-derived the
 * answer from the response's English text: `body.error.includes('already')` for
 * a warning, `.includes('failed')` for a danger, and a bare 200 for success. That
 * is prose inference, so re-wording a server message silently changed how the UI
 * classified an outcome, and a warning was indistinguishable from a failure
 * unless you knew the exact sentence. The server already emits a STABLE code
 * (`lib/errors.ts` `VmrError.CODE_STATUS`, and every error body is a flat
 * `{ error, code }`), so the classification belongs here, keyed on the code and
 * the HTTP status — never on the words.
 *
 * The mapping is deliberately total and total-forgiving: a UI that throws while
 * rendering an error is strictly worse than a UI that renders a slightly vaguer
 * one, so nothing in here throws, and every branch has an answer.
 *
 * Consumed by P1 Tasks 22 and 31 and extended (never renamed) by P2 Tasks 2 and
 * 26.
 */
import { CREATE_REFUSAL_DUPLICATE, CREATE_REFUSAL_NOT_REMEDIABLE } from "../../shared/remediation-contract";

export type ActionStatus = 'success' | 'warning' | 'danger';

export type ActionResult = {
  ok: boolean;
  status: ActionStatus;
  code?: string;
  message: string;
  correlationId?: string;
};

export interface ActionResponse {
  ok: boolean;
  status: number;
  body?: unknown;
}

/**
 * The server's stable error codes, with the HTTP status each one answers with.
 *
 * A SUBSET of `backend/src/lib/errors.ts` `VmrError.CODE_STATUS` — the codes a
 * console mutation can produce. It is stated here rather than imported, and the
 * reason is narrow and worth stating precisely: a production import would put
 * `errors.ts` (which holds the `VmrError` class) into the client graph, and that
 * is not browser code. So the TABLE is restated and the RESTATEMENT IS PINNED,
 * by a test that imports the backend module at test time only:
 *
 *   - `action-result.contract.test.ts` compares every key AND every value here
 *     against the live `VmrError.CODE_STATUS`, so a status that drifts (422 ->
 *     418) or a code the server does not have turns that file red. It also
 *     asserts the exact slack — the codes the console deliberately does not
 *     classify — so a code can never APPEAR on the server without someone stating
 *     whether the console classifies it. Read that direction precisely: the test
 *     computes the codes the server emits and this table omits, so a code
 *     added to the server alone turns it red. A code added to BOTH sides is
 *     correctly green and should be — the console classifying a code the server
 *     emits, at the status the server gives it, is the intended state, and the
 *     key/status loops above already hold the two sides in step for it.
 *   - the two codes the SERVER owns by name are not spelled here at all: they
 *     are computed keys off `shared/remediation-contract.ts`, the ROOT
 *     declaration. `backend/src/lib/remediation-dedupe.ts` (the emitter) derives
 *     from that root through the server mirror
 *     `backend/src/lib/remediation-contract.ts` — it does not import `shared/`,
 *     which its tsconfig forbids. Those three are set-compared against each
 *     other in `remediation-contract.contract.test.ts`.
 *
 * `lib/errors.ts` is NOT in that set-comparison and is not part of the shared
 * declaration's chain at all: it spells both strings a second time, in its
 * `ErrorCode` union and in `CODE_STATUS`, and cannot import `shared/` either.
 * What holds it is THIS file's contract test, in two places — the key/status
 * loops below, which reach it through `ACTION_CODE_STATUS` and so through these
 * computed keys, and the two `new VmrError(…)` lines, which stop compiling if
 * the union drops a spelling. The one assertion in
 * `remediation-contract.contract.test.ts` that reads `CODE_STATUS` checks a
 * single code's status; it does not set-compare the taxonomy.
 *
 * That comparison is what makes the VALUES load-bearing. They used to be read by
 * nothing whatsoever — `knownActionCode` only ever touched the KEYS — so a
 * 23-entry status contract sat here looking pinned while being decoration.
 *
 * The check used to live in the BACKEND suite instead, and it read this file as
 * text: `backend/src/lib/write-durability.test.ts` regexed the declaration out of
 * the source and compared the numbers it parsed. It could not see a frozen table
 * or a computed key, and it was the only reason the two claims further down were
 * ever substantively true rather than merely made. It has been replaced by the
 * file named above, which is the only side that CAN do this properly: a backend
 * test cannot import a frontend module without putting a file outside its
 * `rootDir` into the program. See the note left in its place.
 *
 * ONE COST OF THE WIDTH, STATED: the annotation below is
 * `Readonly<Record<string, number>>` rather than the literal-keyed type `as
 * const` would infer, because the inverse sweep has to index the table with a
 * `string`. The price is that a MISSPELLED KEY COMPILES: `PRECHECK_FALED: 422`
 * is not a type error here. It is caught at runtime instead, by the contract
 * test's key comparison and by the slack test, and that trade is deliberate —
 * but it is a trade, not a free lunch.
 */
export const ACTION_CODE_STATUS: Readonly<Record<string, number>> = Object.freeze({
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
  [CREATE_REFUSAL_DUPLICATE]: 409,
  [CREATE_REFUSAL_NOT_REMEDIABLE]: 409,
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
} as const);

/**
 * The canonical code for each HTTP status — the inverse of `ACTION_CODE_STATUS`,
 * which is many-to-one (both `NOT_FOUND` and `PACKAGE_NOT_MIRRORED` answer 404),
 * so it CANNOT be derived and is stated instead. It is only used when the
 * response body carried no code at all; when the server sends a code, that code
 * wins.
 *
 * Deriving it as "first declared wins" was considered and rejected: it silently
 * changes the canonical code for 404, 409, 422 and 503 depending on where a
 * future entry is inserted in the table above. MEASURED, one mutation at a time,
 * because "no test failure" is a claim about the suite and not about the
 * derivation: three of those four are already caught — 404 and 422 by the
 * spot-checks in `action-result.test.ts`, 503 by the same test's "derives a
 * stable code" case — and 409 is not, so that one is the honest reason this
 * table is stated rather than derived. The trade is deliberate: a stated choice
 * can at least be read, and `action-result.test.ts` now pins 409 as well so the
 * reason is the readability rather than an unpinned row.
 *
 * `action-result.test.ts` holds the invariant that keeps the two tables honest,
 * and it is the only thing that does: for EVERY status this table has a
 * canonical for, that code must answer with that same status in
 * `ACTION_CODE_STATUS`. The test used to claim exactly that and assert `x === x`
 * instead — it derived the code twice from the same lookup and compared the two,
 * so `PRECHECK_FAILED: 418` left it green.
 */
const CANONICAL_CODE_BY_STATUS: Readonly<Record<number, string>> = Object.freeze({
  400: 'VALIDATION',
  401: 'AUTH_REQUIRED',
  403: 'FORBIDDEN',
  404: 'NOT_FOUND',
  408: 'TIMEOUT',
  409: 'CONFLICT',
  422: 'PRECHECK_FAILED',
  423: 'WINDOW_BLOCKED',
  429: 'RATE_LIMITED',
  500: 'INTERNAL',
  502: 'UPSTREAM_UNAVAILABLE',
  503: 'DB_UNAVAILABLE',
});

/**
 * The canonical code for an HTTP status, or `undefined` when it has none.
 *
 * Exported because the difference between "this status has no canonical code"
 * and "the mapper fell back to VALIDATION" is not observable from outside the
 * module, and the inverse-table invariant needs the first without the second.
 * The mapper below uses it, so this is not a test-only seam.
 */
export function canonicalCodeForStatus(httpStatus: number): string | undefined {
  return CANONICAL_CODE_BY_STATUS[httpStatus];
}

/**
 * Outcomes that are a real refusal of a real request, but not a FAILURE of the
 * operator's intent — they belong in a warning toast, not a danger one. Kept as
 * an explicit, tiny list on purpose: "warn about everything" is how a UI stops
 * meaning anything, and a new code defaults to `danger` until someone states
 * otherwise.
 *
 * Exported for the same reason as `canonicalCodeForStatus` — a warning branch
 * for a code the server does not emit is a dead branch wearing the costume of a
 * contract — and `action-result.contract.test.ts` holds every member of it to
 * the server's real taxonomy.
 *
 * `ReadonlySet<string>` IS the whole guard, and deliberately so: `Object.freeze`
 * on a `Set` freezes the wrapper and not the contents (`add` still works), so a
 * freeze here would look like a lock and be nothing of the kind. The type stops
 * a caller compiling; nothing at runtime stops one, because nothing at runtime
 * mutates it.
 */
export const WARNING_ACTION_CODES: ReadonlySet<string> = new Set([
  // A task already exists for this finding. Nothing was lost; the operator asked
  // for something that is already queued.
  CREATE_REFUSAL_DUPLICATE,
  // A window/freeze gate held the work back. The intent stands, the clock did not.
  'WINDOW_BLOCKED',
  'FROZEN',
  // A precondition did not hold, so nothing was attempted.
  'PRECHECK_FAILED',
  'NOT_APPLICABLE',
]);

function asRecord(body: unknown): Record<string, unknown> | null {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return null;
  return body as Record<string, unknown>;
}

function asString(value: unknown): string | undefined {
  return typeof value === 'string' && value.trim() ? value : undefined;
}

/**
 * Map an HTTP status to the server's code vocabulary when the body carries none.
 * Deterministic, and never invented: an unlisted status is a VALIDATION (4xx) or
 * an INTERNAL (5xx) failure, which is what the server's own funnel says.
 */
function codeForStatus(httpStatus: number): string {
  const canonical = canonicalCodeForStatus(httpStatus);
  if (canonical) return canonical;
  return httpStatus >= 500 ? 'INTERNAL' : 'VALIDATION';
}

/**
 * The one message the UI shows. Preference order:
 *  1. the server's own `error` string (it knows the detail and the operator can
 *     act on it),
 *  2. the server's own `message` string,
 *  3. a code-derived sentence.
 * It is NEVER derived by searching the text for a word — that is the defect this
 * module replaces.
 */
function messageFor(body: Record<string, unknown> | null, code: string, ok: boolean): string {
  const fromServer = asString(body?.error) ?? asString(body?.message);
  if (fromServer) return fromServer;
  if (ok) return 'Done';
  return `Request failed (${code})`;
}

function classify(ok: boolean, httpStatus: number, code: string | undefined): ActionStatus {
  const succeeded = ok && httpStatus >= 200 && httpStatus < 300;
  if (succeeded) return 'success';
  if (code && WARNING_ACTION_CODES.has(code)) return 'warning';
  return 'danger';
}

/**
 * Turn a fetch-style response into an `ActionResult`.
 *
 * `ok` is the transport's own verdict ANDed with the HTTP status, so a `fetch`
 * that resolved but answered 500 is not reported as `ok: true`. Nothing here
 * inspects English text.
 */
export function actionResultFromResponse(response: ActionResponse): ActionResult {
  const httpStatus = Number.isFinite(response?.status) ? Number(response.status) : 0;
  const body = asRecord(response?.body);
  const transportOk = response?.ok === true;
  const ok = transportOk && httpStatus >= 200 && httpStatus < 300;
  const bodyCode = asString(body?.code);
  const code = bodyCode ?? (ok ? undefined : codeForStatus(httpStatus));
  const status = classify(ok, httpStatus, code);
  const result: ActionResult = {
    ok,
    status,
    message: messageFor(body, code ?? 'INTERNAL', ok),
  };
  if (code) result.code = code;
  const correlationId = asString(body?.correlationId);
  if (correlationId) result.correlationId = correlationId;
  return result;
}

/**
 * Classify an exception the caller caught around a request (a network failure, a
 * thrown `fetch`). There is no response to read, so the code is stated, not
 * guessed.
 */
export function actionResultFromError(error: unknown, code = 'INTERNAL'): ActionResult {
  const message =
    asString((error as { message?: unknown })?.message) ??
    (typeof error === 'string' ? error : undefined) ??
    'Request failed';
  return { ok: false, status: 'danger', code, message };
}

/**
 * True for a code this console classifies — the KEYS of `ACTION_CODE_STATUS`,
 * which is the very table this function reads and the export names, so the two
 * cannot disagree.
 *
 * Wording matters here: it used to read "The codes a server emits", which is a
 * cross-boundary claim, and the only test behind it asked this very function,
 * i.e. `hasOwnProperty` on the same table. `action-result.contract.test.ts` is
 * what actually holds the keys to the server's taxonomy.
 */
export function knownActionCode(code: string): boolean {
  return Object.prototype.hasOwnProperty.call(ACTION_CODE_STATUS, code);
}
