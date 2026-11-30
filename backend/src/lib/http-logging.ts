/**
 * HTTP access-log redaction. Kept in one module so the policy is testable
 * without booting the server, and so a future logger change cannot silently
 * drop it.
 *
 * pino-http's default serializers include BOTH `req.headers` and `res.headers`.
 * Without redaction, every `Authorization`/`Proxy-Authorization`/session
 * `Cookie` AND every response `Set-Cookie` is written to the info log in clear
 * (observed in the F-14 suite), which is a replayable credential leak for anyone
 * who can read logs. The response path matters most for login: it carries the
 * same eight-hour `vmr_token` session JWT the request cookie carries.
 */
export const HTTP_LOG_REDACT_PATHS = [
  'req.headers.authorization',
  'req.headers["proxy-authorization"]',
  'req.headers["x-api-key"]',
  'req.headers["api-key"]',
  'req.headers["x-goog-api-key"]',
  'req.headers.cookie',
  'res.headers["set-cookie"]',
] as const;

export function httpLoggerOptions(logger: any): any {
  return {
    logger,
    redact: {
      paths: [...HTTP_LOG_REDACT_PATHS],
      censor: '[redacted]',
    },
  };
}
