import type { Request, Response, NextFunction } from 'express';
export function errorHandler(err: any, _req: Request, res: Response, _next: NextFunction) {
  const status = err.status || 500;
  const message = err.message || 'Internal error';
  if (status >= 500) console.error(err);
  res.status(status).json({ error: message, ...(process.env.NODE_ENV && process.env.NODE_ENV !== 'production' ? { stack: err.stack } : {}) });
}
