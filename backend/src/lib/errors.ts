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

// Map anything thrown into an HTTP status plus a legacy-compatible body.
// VmrError keeps its code/status/message. Legacy { status, error } throws keep
// their status/message and gain code INTERNAL. Zod errors become
// VALIDATION/400 with the same joined message the routes built inline.
// Anything else is INTERNAL/500 'Internal error', exactly what the old
// catch blocks (res.status(e?.status || 500).json({ error: e?.error || ... }))
// produced for non-conforming throws.
export function toErrorBody(e: unknown): { status: number; body: { error: string; code: ErrorCode } } {
  if (e instanceof VmrError) {
    return { status: e.status, body: { error: e.message, code: e.code } };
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
