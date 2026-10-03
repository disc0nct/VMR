/**
 * CSRF origin check for cookie-authenticated writes (FE-032).
 *
 * The session cookie is `HttpOnly` and (since the FE-032 fix) `SameSite=Lax`,
 * so a browser will not attach it to a cross-site POST. THAT is the fix. This
 * module is the layer on top of it, and it deliberately never blocks
 * credential-bearing non-browser clients: the Go agent authenticates with a
 * device cert fingerprint or a Bearer token, and vmrctl/curl/scripted tests use
 * `Authorization` or a bare cookie jar. Requiring an Origin there would break
 * the fleet and the test suite for no security gain, because an attacker
 * cannot make a victim's browser issue a cookie-bearing request that declares
 * no origin.
 */

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS', 'TRACE']);

/** Read the session cookie value out of a raw Cookie header, if present. */
export function cookieValue(rawCookie: unknown, name: string): string | null {
  if (typeof rawCookie !== 'string' || !rawCookie) return null;
  for (const part of rawCookie.split(';')) {
    const eq = part.indexOf('=');
    if (eq === -1) continue;
    if (part.slice(0, eq).trim() !== name) continue;
    const v = part.slice(eq + 1).trim();
    if (v) { try { return decodeURIComponent(v); } catch { return v; } }
  }
  return null;
}

/** True when the request is authenticated by the session COOKIE, not a header. */
export function isCookieAuthenticated(headers: Record<string, any> | undefined): boolean {
  const h = headers || {};
  const auth = h.authorization;
  if (typeof auth === 'string' && auth.trim()) return false; // Bearer/agent identity
  if (String(h['x-vmr-cert-fingerprint'] || '').trim()) return false; // device identity
  return !!cookieValue(h.cookie, 'vmr_token');
}

export type CsrfVerdict = { blocked: false } | { blocked: true; code: string; message: string };

/**
 * Decide whether a cookie-authenticated write may proceed.
 *
 * WHAT THIS DOES AND DOES NOT CLAIM, because the difference matters:
 *
 *   - The primary defence is the COOKIE: since the FE-032 fix the session
 *     cookie is `SameSite=Lax`, so a browser physically cannot attach it to a
 *     cross-site POST. That is enforced by the browser and cannot be bypassed
 *     by anything this server does.
 *   - This guard is the layer ON TOP of that, and it only ever ADDS strictness
 *     for a request that DID declare where it came from. If `Origin` (or
 *     `Referer`) is present it must be on the allow-list. A cross-site write
 *     from a browser always carries one of them, so this catches a
 *     same-site-but-different-origin console and any future relaxation of the
 *     cookie's SameSite.
 *   - If NEITHER is present the caller is a non-browser client (supertest,
 *     curl with a cookie jar, a service account) and the request is allowed.
 *     Refusing there would break real, non-attack traffic, and it buys nothing:
 *     an attacker cannot make the victim's browser issue a cookie-bearing
 *     request with no Origin and no Referer.
 */
export function csrfOriginVerdict(args: {
  method: string;
  headers: Record<string, any> | undefined;
  allowedOrigins: readonly string[];
}): CsrfVerdict {
  const method = String(args.method || 'GET').toUpperCase();
  if (SAFE_METHODS.has(method)) return { blocked: false };
  if (!isCookieAuthenticated(args.headers)) return { blocked: false };

  const headers = args.headers || {};
  const list = new Set((args.allowedOrigins || []).map((o) => String(o).replace(/\/+$/, '')));
  const normalise = (v: unknown): string => {
    try { return new URL(String(v)).origin.replace(/\/+$/, ''); } catch { return String(v || '').replace(/\/+$/, ''); }
  };

  // Origin is the modern header; Referer is the fallback for a browser that
  // omits Origin on some navigation-shaped POSTs.
  const origin = typeof headers.origin === 'string' ? headers.origin.trim() : '';
  if (origin) {
    if (!list.has(normalise(origin))) {
      return {
        blocked: true,
        code: 'CSRF_ORIGIN_REFUSED',
        message: `Origin not allowed for a cookie-authenticated write: ${origin}`,
      };
    }
    return { blocked: false };
  }

  const referer = typeof headers.referer === 'string' ? headers.referer.trim() : '';
  if (referer) {
    if (!list.has(normalise(referer))) {
      return {
        blocked: true,
        code: 'CSRF_ORIGIN_REFUSED',
        message: `Referer not allowed for a cookie-authenticated write: ${referer}`,
      };
    }
    return { blocked: false };
  }

  // No declared origin at all: a non-browser client. See the doc comment.
  return { blocked: false };
}
