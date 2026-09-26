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
 * A subset of `backend/src/lib/errors.ts` `ErrorCode`: the console classifies
 * these, and the codes below are the ones a mutation can produce. The table is
 * duplicated rather than imported on purpose — the frontend is a separate
 * workspace that must not reach into the backend for a type — so it is kept in
 * step by `action-result.test.ts`, which asserts every mapped status against the
 * backend taxonomy the suite can read.
 */
const CODE_STATUS: Record<string, number> = {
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
  INTERNAL: 500,
};

/**
 * The canonical code for each HTTP status — the inverse of `CODE_STATUS`, which
 * is many-to-one (both `NOT_FOUND` and `PACKAGE_NOT_MIRRORED` answer 404), so it
 * CANNOT be derived and is stated instead. It is only used when the response body
 * carried no code at all; when the server sends a code, that code wins.
 *
 * `action-result.test.ts` asserts every entry here agrees with `CODE_STATUS`, so
 * the two tables cannot drift apart silently.
 */
const CANONICAL_CODE_BY_STATUS: Record<number, string> = {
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
};

/**
 * Outcomes that are a real refusal of a real request, but not a FAILURE of the
 * operator's intent — they belong in a warning toast, not a danger one. Kept as
 * an explicit, tiny list on purpose: "warn about everything" is how a UI stops
 * meaning anything, and a new code defaults to `danger` until someone states
 * otherwise.
 */
const WARNING_CODES: ReadonlySet<string> = new Set([
  // A task already exists for this finding. Nothing was lost; the operator asked
  // for something that is already queued.
  'DUPLICATE_OPEN_TASK',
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
  const canonical = CANONICAL_CODE_BY_STATUS[httpStatus];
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
  if (code && WARNING_CODES.has(code)) return 'warning';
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

/** The codes a server emits, for callers that want to branch exhaustively. */
export function knownActionCode(code: string): boolean {
  return Object.prototype.hasOwnProperty.call(CODE_STATUS, code);
}
