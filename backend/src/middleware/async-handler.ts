import type { RequestHandler } from 'express';

// ── The ONE rejected-promise boundary (P1 Task 15 / BE-024) ─────────────────
//
// Express 4 calls a route handler as `fn(req, res, next)` and IGNORES the
// returned value. An `async` handler that rejects therefore never reaches the
// error funnel: Express has already moved on, the response is never written,
// and the socket hangs until the client (or a proxy) gives up. The rejection
// escapes as a process-level `unhandledRejection`, and the process-level
// listener in main.ts is allowed to shut the whole backend down.
//
// So every async handler must be registered through `asyncHandler`, which
// forwards the rejection to `next(error)` — the one contract the rest of the
// application already speaks (see lib/errors.ts + middleware/errorHandler.ts,
// which turn it into the standard `{ error, code }` JSON envelope).
//
// Contract:
//   * the route is called exactly once, with the original (req, res, next);
//   * a resolved promise is NOT swallowed into the error funnel;
//   * a rejected promise is forwarded UNCHANGED (same error identity), so
//     `VmrError` / legacy `{ status, error }` throws keep their taxonomy;
//   * `next` is invoked at most once, so a handler that answered and then
//     rejected cannot produce ERR_HTTP_HEADERS_SENT noise;
//   * idempotent: wrapping an already-wrapped handler returns it unchanged, so
//     a nested `asyncHandler(asyncHandler(h))` (a merge or a later refactor)
//     cannot double-forward the same error.
//
// It is deliberately NOT error-handling itself: no logging, no envelope, no
// status mapping. Every failure path in the app funnels through
// `middleware/errorHandler.ts` via `toErrorBody`, and a second opinion there
// is how two divergent error contracts were born in the first place.

/** Cross-realm brand (Symbol.for) so a duplicated module copy still matches. */
const ASYNC_HANDLER_BRAND = Symbol.for('vmr.asyncHandler');

/** True when `fn` was produced by `asyncHandler`. */
export function isAsyncHandler(fn: unknown): boolean {
  return typeof fn === 'function' && (fn as unknown as Record<symbol, unknown>)[ASYNC_HANDLER_BRAND] === true;
}

/** The original handler a wrapper delegates to (null for anything else). */
export function unwrapAsyncHandler(fn: unknown): RequestHandler | null {
  if (!isAsyncHandler(fn)) return null;
  const inner = (fn as unknown as { __vmrAsyncHandler?: RequestHandler }).__vmrAsyncHandler;
  return typeof inner === 'function' ? inner : null;
}

export function asyncHandler(handler: RequestHandler): RequestHandler {
  if (typeof handler !== 'function') {
    throw new TypeError('asyncHandler(handler): handler must be a function');
  }
  if (isAsyncHandler(handler)) return handler;

  const wrapped: RequestHandler = function vmrAsyncBoundary(req, res, next) {
    let settled = false;
    // Forward at most once. A handler that already answered and then rejected
    // would otherwise make errorHandler write a second body onto a sent
    // response; the failure is still logged by the process-level listener.
    const forward = (err: unknown): void => {
      if (settled) return;
      settled = true;
      next(err);
    };
    let out: unknown;
    try {
      out = handler(req, res, next);
    } catch (err) {
      // A synchronous throw is the one case Express 4 already handles, but
      // routing it through the same single forward keeps the boundary total.
      return forward(err);
    }
    if (out && typeof (out as { then?: unknown }).then === 'function') {
      // `.then(undefined, forward)`: a RESOLVED handler must never enter the
      // error funnel, and the rejection must be handed over untouched.
      (out as Promise<unknown>).then(undefined, forward);
    }
    return undefined;
  };

  Object.defineProperty(wrapped, ASYNC_HANDLER_BRAND, { value: true, enumerable: false });
  Object.defineProperty(wrapped, '__vmrAsyncHandler', { value: handler, enumerable: false });
  if (handler.name) {
    try { Object.defineProperty(wrapped, 'name', { value: handler.name, configurable: true }); } catch { /* non-fatal */ }
  }
  return wrapped;
}

export default asyncHandler;
