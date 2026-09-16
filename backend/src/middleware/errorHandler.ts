import type { Request, Response, NextFunction } from 'express';
import { toErrorBody } from '../lib/errors.js';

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
  if (eb.status >= 500) console.error(err); // stack stays server-side; response is generic
  res.status(eb.status).json(eb.body);
}
