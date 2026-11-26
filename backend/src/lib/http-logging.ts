/**
 * HTTP access-log redaction. Kept in one module so the policy is testable
 * without booting the server, and so a future logger change cannot silently
 * drop it.
 *
 * pino-http's default `req` serializer includes `headers`. Without redaction,
 * every `Authorization: Bearer ...` and session `Cookie` is written to the info
 * log in clear (observed in the F-14 suite), which is a replayable credential
 * leak for anyone who can read logs.
 */
export const HTTP_LOG_REDACT_PATHS = [
  'req.headers.authorization',
  'req.headers.cookie',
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
