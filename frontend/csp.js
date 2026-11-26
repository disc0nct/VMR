/**
 * The console's Content-Security-Policy, kept OUT of next.config.js.
 *
 * Next warns about any key in the exported config it does not recognise
 * ("Unrecognized key(s) in object: 'CSP_DIRECTIVES'") on every build. The
 * directive list is still one derivation: next.config.js uses it for the real
 * header, and csp.test.ts imports THIS module to assert it.
 */
function apiOrigin() {
  const raw = process.env.NEXT_PUBLIC_API_URL;
  if (!raw || !/^https?:\/\//i.test(raw)) return null;
  try {
    return new URL(raw).origin;
  } catch {
    return null; // an unparseable value is ignored, never emitted verbatim
  }
}

const CONNECT_SRC = ["'self'", apiOrigin()].filter(Boolean).join(" ");

const CSP_DIRECTIVES = [
  "default-src 'self'",
  "script-src 'self' 'unsafe-inline' 'unsafe-eval'",
  "style-src 'self' 'unsafe-inline'",
  "font-src 'self' data:",
  "img-src 'self' data: blob:",
  "worker-src 'self' blob:",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "frame-ancestors 'none'",
  `connect-src ${CONNECT_SRC}`,
];

module.exports = { CSP_DIRECTIVES };
