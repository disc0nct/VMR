import type { Request, Response, NextFunction } from 'express';
import { toErrorBody, VmrError } from '../lib/errors.js';

// Terminal error funnel: every failure answers the SAME envelope
// { error, code } (round-5 A6.1: parse errors used to return a bare
// {error, stack} without a code, and internal stacks leaked to clients).
export function errorHandler(err: any, _req: Request, res: Response, _next: NextFunction) {
  if (err?.type === 'entity.parse.failed' || (err instanceof SyntaxError && 'body' in err)) {
    return res.status(400).json({ error: 'Request body is not valid JSON', code: 'VALIDATION' });
  }
  if (err?.type === 'entity.too.large') {
    return res.status(413).json({ error: 'Request body too large', code: 'VALIDATION' });
  }
  const eb = toErrorBody(err);
  // BE-060: a database failure on a READ is now classified 503 DB_UNAVAILABLE
  // by `toErrorBody`, and a refusal nobody can observe is not a safety
  // property — so the classification is LOGGED, with the Prisma code that
  // produced it, on a distinct tag an operator can count. A `VmrError` already
  // carries DB_UNAVAILABLE from the write boundary (`withDbWrite`) and is
  // logged there; this arm exists for the ones the funnel classified itself,
  // which used to be indistinguishable from an internal defect in the logs.
  if (eb.body.code === 'DB_UNAVAILABLE' && !(err instanceof VmrError)) {
    console.warn(`[db] read answered 503 DB_UNAVAILABLE (code=${String((err as any)?.code ?? 'none')}) path=${_req?.method || '?'} ${_req?.originalUrl || _req?.url || '?'}`);
  }
  if (eb.status >= 500) console.error(err); // stack stays server-side; response is generic
  res.status(eb.status).json(eb.body);
}
