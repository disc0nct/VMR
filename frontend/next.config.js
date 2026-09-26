/**
 * FE-032: `next.config.js` was `{}`, so the console shipped with no Content
 * Security Policy of its own. The API sets one via helmet (backend
 * src/lib/csp.ts), but the Next app is the origin the operator's session lives
 * on - a stored XSS there is a session-theft primitive, and SameSite=Lax on
 * the API cookie does not help once the script runs on the console's origin.
 *
 * Directive notes, and why each is here:
 *   default-src 'self'          air-gapped: nothing is fetched from a CDN.
 *   style-src  'self' 'unsafe-inline'
 *                               Tailwind v4 + HeroUI v3 inject style rules at
 *                               runtime, and Next inlines its own CSS.
 *   script-src 'self' 'unsafe-inline' 'unsafe-eval'
 *                               Next emits inline bootstrap JSON and, in dev,
 *                               evaluates for React Refresh / HMR. The same
 *                               trade-off the Next docs make; what actually
 *                               carries the protection here is that no REMOTE
 *                               script source is allowed, plus object-src
 *                               'none' and frame-ancestors 'none'.
 *   connect-src 'self' + NEXT_PUBLIC_API_URL origin
 *                               NEXT_PUBLIC_API_URL is baked at build time, so
 *                               a Docker/production split-origin deployment can
 *                               name its API here at build time.
 *   upgrade-insecure-requests  DELIBERATELY NOT SET. See the note below.
 *
 * ON `upgrade-insecure-requests` (an explicit deviation, stated rather than
 * hidden): Next's `headers()` API only accepts a STATIC string value - a
 * function throws `Invalid header found` - so the directive cannot be made
 * request-conditional here. And it must be conditional: the default Windows
 * launcher (run-windows.ps1) serves the console over plain HTTP on
 * localhost:3000, where UIR would rewrite every asset and navigation to
 * https://localhost:3000 and blank the page. Omitting it is not a loss: the
 * production equivalent is HSTS, which the API already emits via helmet
 * (`max-age=63072000; includeSubDomains; preload`) and which is only ever sent
 * over https. A deployment that terminates TLS in front of Next should add UIR
 * at that terminator, where it can be scoped to real origins.
 */

/** Origin of NEXT_PUBLIC_API_URL, if it is a usable absolute http(s) URL. */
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
  "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
  "font-src 'self' https://fonts.gstatic.com data:",
  "img-src 'self' data: blob:",
  "worker-src 'self' blob:",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "frame-ancestors 'none'",
  `connect-src ${CONNECT_SRC}`,
];

/** @type {import('next').NextConfig} */
const nextConfig = {
  async headers() {
    return [
      {
        source: "/:path*",
        headers: [
          { key: "X-Content-Type-Options", value: "nosniff" },
          { key: "Referrer-Policy", value: "same-origin" },
          { key: "Content-Security-Policy", value: CSP_DIRECTIVES.join("; ") },
        ],
      },
    ];
  },
};

module.exports = nextConfig;
// Exported for csp.test.ts, which asserts the real header value rather than a
// copy of the list.
module.exports.CSP_DIRECTIVES = CSP_DIRECTIVES;
