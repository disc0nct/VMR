// Error taxonomy: stable codes for the UI, logs, and future alerting.
// Every API error body keeps the legacy { error: string } field so existing
// clients and tests keep passing; code is purely additive. The global
// errorHandler in middleware/errorHandler.ts returns { error }; bodies built
// here match that shape and add code.

// Stable error codes. Canonical HTTP status per code lives in
// VmrError.CODE_STATUS below.
export type ErrorCode =
  | 'VALIDATION'
  | 'INVALID_PKG'
  | 'KB_NOT_CATALOGUED'
  | 'NOT_APPLICABLE'
  | 'MANAGER_MISSING'
  | 'PACKAGE_NOT_MIRRORED'
  | 'AUTH_REQUIRED'
  | 'FORBIDDEN'
  | 'NOT_FOUND'
  | 'CONFLICT'
  | 'DUPLICATE_OPEN_TASK'
  | 'FINDING_NOT_REMEDIABLE'
  | 'RATE_LIMITED'
  | 'DEVICE_OFFLINE'
  | 'PRECHECK_FAILED'
  | 'WINDOW_BLOCKED'
  | 'FROZEN'
  | 'BREAKER_OPEN'
  | 'BLAST_RADIUS'
  | 'TIMEOUT'
  | 'UPSTREAM_UNAVAILABLE'
  | 'DB_UNAVAILABLE'
  // AI failures cross the same global funnel as domain failures. Keeping the
  // complete closed catalog here prevents a provider refusal becoming INTERNAL.
  | 'AI_DISABLED'
  | 'AI_NOT_CONFIGURED'
  | 'AI_KEY_STORAGE_UNAVAILABLE'
  | 'AI_CREDENTIAL_UNREADABLE'
  | 'AI_FORBIDDEN'
  | 'AI_CONTEXT_NOT_FOUND'
  | 'AI_EGRESS_DENIED'
  | 'AI_LOCAL_EGRESS_DISABLED'
  | 'AI_RATE_LIMITED'
  | 'AI_CONCURRENCY_LIMITED'
  | 'AI_TOKEN_CAP'
  | 'AI_PROVIDER_AUTH'
  | 'AI_PROVIDER_RATE_LIMIT'
  | 'AI_PROVIDER_TIMEOUT'
  | 'AI_PROVIDER_UNAVAILABLE'
  | 'AI_CONTENT_FILTERED'
  | 'AI_UPSTREAM_INVALID'
  | 'AI_UPSTREAM_TOO_LARGE'
  | 'AI_TEST_TRANSPORT_REQUIRED'
  // Saved-thread retry/regenerate refusals. Each is a 409 with a distinct code
  // so the console can tell a full thread from an in-flight turn or a stale mode.
  | 'AI_THREAD_LIMIT'
  | 'AI_THREAD_TURN_IN_PROGRESS'
  | 'AI_THREAD_TURN_STATE'
  // P1 Task 13: the multi-step operation run (lib/operation-run.ts).
  //  * REQUIRES_DATABASE - a resumable run was asked for with no DATABASE_URL.
  //    Retryable in the sense that configuring a database fixes it, and it is a
  //    503 rather than a 500 because the operation genuinely did not run.
  //  * BUSY - the run is in flight on another owner. A 409, so a second caller
  //    is told to wait rather than told the platform is broken.
  //  * FAILED - the operation rolled back. 503 and retryable, exactly like
  //    DB_UNAVAILABLE, because the state is unchanged and a retry converges.
  | 'OPERATION_RUN_REQUIRES_DATABASE'
  | 'OPERATION_RUN_BUSY'
  | 'OPERATION_RUN_FAILED'
  | 'INTERNAL';

export class VmrError extends Error {
  static CODE_STATUS: Record<ErrorCode, number> = {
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
    // FE-002: a second task for a finding that already has one queued or
    // running, and a terminal finding (operator-closed / already verified).
    // Both are 409s with a stable code so the console can name the open task
    // instead of rendering a generic failure.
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
    OPERATION_RUN_REQUIRES_DATABASE: 503,
    OPERATION_RUN_BUSY: 409,
    OPERATION_RUN_FAILED: 503,
    INTERNAL: 500,
  };

  code: ErrorCode;
  status: number;
  details?: unknown;

  constructor(code: ErrorCode, message: string, details?: unknown) {
    super(message);
    this.name = 'VmrError';
    this.code = code;
    this.status = VmrError.CODE_STATUS[code];
    if (details !== undefined) this.details = details;
  }
}

// Minimal zod-error shape, duck-typed so callers can pass a ZodError without
// importing zod here.
interface ZodIssueLike {
  path: Array<string | number>;
  message: string;
}

function isZodError(e: unknown): e is { issues: ZodIssueLike[] } {
  if (!e || typeof e !== 'object') return false;
  return Array.isArray((e as { issues?: unknown }).issues);
}

// Same joining the remediation create route always used inline.
function formatZodIssues(e: { issues: ZodIssueLike[] }): string {
  return e.issues.map((i) => `${(i.path || []).join('.')}: ${i.message}`).join('; ');
}

// ── Database-unavailable classification (BE-060) ───────────────────────────
//
// WHY THIS EXISTS. `withDbWrite` / `withDurableWrite` (lib/db.ts) already
// answer 503 DB_UNAVAILABLE when a CONFIGURED primary throws, and the write
// boundary is THE mutation boundary. A READ has no equivalent: the routes that
// read through Prisma directly let the error reach this funnel, and a
// `PrismaClientKnownRequestError` carries no `.status`, is not a VmrError and is
// not a Zod error — so every one of them fell through to the 500 INTERNAL
// branch at the bottom of `toErrorBody`. Measured 2026-09-30 by injection at
// the call production code makes: `GET /api/v1/settings` with
// `platformSetting.findMany` rejecting `P2024` answered 500
// `{error:'Internal error', code:'INTERNAL'}`. 500 is the one answer that tells
// the operator the platform has a code bug, on a condition a retry converges.
//
// THE TELL — and the whole design rests on it. A database outage is told apart
// from a bug in the handler by the Prisma ERROR CODE, never by the message
// text, never by "it came out of Prisma", and never by the error's class
// alone. A handler bug is a TypeError, a VmrError, a Zod error, or a Prisma
// error whose code names a DATA or QUERY defect (P2002 unique constraint,
// P2025 not found, P2016 interpretation error) — none of which is an outage,
// and every one of which keeps 500 INTERNAL.
//
// The membership test is by CONSTRUCTION (a closed set + a positive control in
// be060.test.ts that drives the same route with a P2002 and a plain TypeError
// and requires 500 INTERNAL), never a re-derivation of the classifier's own
// rule: the tests assert the status and code the ROUTE answered.
//
// The set is "a retry converges", which is the only criterion that makes a 503
// honest. Codes that name a DEPLOYMENT fault are deliberately OUT even though
// the database is equally unserving, because retrying cannot fix them and
// calling them transient would be a different lie:
//
//   OUT  P1000 auth failed            - wrong credentials; a retry repeats it
//   OUT  P1003 database does not exist- a migration/deployment fault
//   OUT  P1010 access denied          - a grants fault, not an outage
//   OUT  P2021/P2022 missing table or column - schema drift; a code defect
//
//   IN   P1001 can't reach the server  - the on-prem node has no listener
//   IN   P1002 reached but timed out    - the server accepted and stalled
//   IN   P1008 operations timed out     - what SQLite reports for a busy/locked db
//   IN   P1011 TLS connection error     - a transient handshake failure
//   IN   P1017 server closed the connection
//   IN   P2024 pool timeout            - exhaustion under load
//   IN   P2028 transaction API error   - nothing committed; a retry converges
//   IN   P2034 write conflict/deadlock - Prisma's own text says "retry"
//   IN   P2037 too many connections
const DB_UNAVAILABLE_PRISMA_CODES: ReadonlySet<string> = new Set([
  'P1001', 'P1002', 'P1008', 'P1011', 'P1017',
  'P2024', 'P2028', 'P2034', 'P2037',
]);

// `PrismaClientInitializationError` is a whole class whose meaning is "the
// connection to the database could not be created" — no server at host:port, a
// port already taken, credentials the server rejected, a missing env var, an
// engine binary that is not there. None of those is a bug in a handler, and
// the class carries no reliable `errorCode`, so it is classified as a whole.
//
// The other two Prisma classes are deliberately NOT:
//   PrismaClientValidationError  - a malformed query is a bug in OUR code.
//   PrismaClientRustPanicError   - the engine process died; a retry in this
//                                  process cannot converge and the operator has
//                                  to restart, so 500 plus the logged stack is
//                                  the honest answer.
// `PrismaClientUnknownRequestError` is also out: it is precisely the case the
// engine reports with NO code, so nothing can distinguish it from a data fault.
// An unclassifiable failure must not be awarded a retry.
function isDatabaseUnavailable(e: unknown): boolean {
  if (!e || typeof e !== 'object') return false;
  const named = e as { name?: unknown; code?: unknown };
  if (named.name === 'PrismaClientInitializationError') return true;
  if (named.name !== 'PrismaClientKnownRequestError') return false;
  return typeof named.code === 'string' && DB_UNAVAILABLE_PRISMA_CODES.has(named.code);
}

// Map anything thrown into an HTTP status plus a legacy-compatible body.
// VmrError keeps its code/status/message — a deliberate refusal a mutation arm
// threw is never reclassified, so a tenant guard or a conflict keeps its own
// status and code. A database-unavailable Prisma error becomes 503
// DB_UNAVAILABLE (above). Legacy { status, error } throws keep their
// status/message and gain code INTERNAL. Zod errors become VALIDATION/400 with
// the same joined message the routes built inline. Anything else is
// INTERNAL/500 'Internal error', exactly what the old catch blocks
// (res.status(e?.status || 500).json({ error: e?.error || ... })) produced for
// non-conforming throws.
export function toErrorBody(e: unknown): { status: number; body: { error: string; code: ErrorCode } } {
  if (e instanceof VmrError) {
    return { status: e.status, body: { error: e.message, code: e.code } };
  }
  if (isDatabaseUnavailable(e)) {
    return {
      status: 503,
      // The driver's own text never reaches the client (errorHandler keeps the
      // stack server-side), and `Internal error` is not the message either: a
      // retryable answer has to say the request is worth repeating.
      body: { error: 'Database temporarily unavailable - retry the request', code: 'DB_UNAVAILABLE' },
    };
  }
  if (isZodError(e)) {
    return { status: 400, body: { error: formatZodIssues(e), code: 'VALIDATION' } };
  }
  if (e && typeof e === 'object') {
    const legacy = e as { status?: unknown; error?: unknown };
    if (typeof legacy.status === 'number' && typeof legacy.error === 'string') {
      // Map the legacy status to its taxonomy code (round-5 A6.1: everything
      // used to answer code:INTERNAL even for 403s/404s thrown the old way).
      const s = legacy.status;
      const code: ErrorCode = s === 400 ? 'VALIDATION' : s === 401 ? 'AUTH_REQUIRED' : s === 403 ? 'FORBIDDEN' : s === 404 ? 'NOT_FOUND' : s === 409 ? 'CONFLICT' : s === 429 ? 'RATE_LIMITED' : s >= 500 ? 'INTERNAL' : 'VALIDATION';
      return { status: s, body: { error: legacy.error, code } };
    }
    if (typeof legacy.status === 'number') {
      // Object.assign(new Error('msg'), { status }) throws carry the text on
      // .message, not .error (round-5 QA: enrollment CSR / audit-queue-full
      // messages were being replaced by 'Internal error').
      const msg = (e as any)?.message;
      const usable = typeof msg === 'string' && msg.trim() && legacy.status < 500 ? msg : 'Internal error';
      return { status: legacy.status, body: { error: usable, code: legacy.status >= 500 ? 'INTERNAL' : legacy.status === 429 ? 'RATE_LIMITED' : legacy.status === 403 ? 'FORBIDDEN' : legacy.status === 404 ? 'NOT_FOUND' : legacy.status === 409 ? 'CONFLICT' : 'VALIDATION' } };
    }
  }
  return { status: 500, body: { error: 'Internal error', code: 'INTERNAL' } };
}

// Single structured console.warn replacement for error logs.
// Emits "[tag] message (code=...)" truncated to maxLen chars.
export function warn(tag: string, err: unknown, maxLen = 200): void {
  let message: string;
  let code: string = 'INTERNAL';
  if (err instanceof VmrError) {
    message = err.message;
    code = err.code;
  } else if (err instanceof Error) {
    message = err.message;
  } else if (typeof err === 'string') {
    message = err;
  } else {
    try {
      message = String(JSON.stringify(err));
    } catch {
      message = String(err);
    }
  }
  console.warn(`[${tag}] ${message.slice(0, maxLen)} (code=${code})`);
}
