// F-18 stage 5: the offline-bundle URL contract, extracted from routes.ts.
// The pin (path shape + configured origin + sha256 equality) is unchanged.
import { configuredPublicUrl } from '../../lib/net.js';
// --- Offline-bundle URL pinning (B5) ----------------------------------------
// offline_pkg_install params must reference a bundle THIS server pinned
// (POST fallback-resolve -> /api/v1/agent/offline-pkg/<64-hex>), never an
// open upstream URL. Upstream allow-listing (isAllowedDownloadUrl) applies to
// the resolver's egress, not here: bundle URLs are same-origin server URLs
// (typically http on the LAN), so the pin is path-shape + same-origin +
// sha256-equality, which is strictly stronger for this field.
export const OFFLINE_BUNDLE_PATH_RE = /^\/api\/v1\/agent\/offline-pkg\/[0-9a-fA-F]{64}$/;

// Shape only (usable inside superRefine, where no req exists).
export function offlineBundleUrlShapeError(url: unknown): string | null {
  const s = String(url ?? '').trim();
  if (!s) return 'url is required (server bundle URL from fallback-resolve)';
  let u: URL;
  try {
    u = new URL(s);
  } catch {
    return 'url must be an absolute server bundle URL (/api/v1/agent/offline-pkg/<64-hex>)';
  }
  if (!OFFLINE_BUNDLE_PATH_RE.test(u.pathname)) {
    return 'url must be a server bundle URL (/api/v1/agent/offline-pkg/<64-hex>)';
  }
  return null;
}

// Full pin: shape + same-origin + url-hex == params sha256.
// Round-7 SSRF fix: the expected origin is pinned to the CONFIGURED public
// URL only (VMR_PUBLIC_URL/SERVER_URL). query.serverUrl and the Host header
// are attacker-controlled and must NOT widen the pin — offlineReviewFixes
// previously asserted the ?serverUrl path, which was the bypass. Synthetic
// worker reqs (no configured URL either) still get shape + sha pin.
export function offlineBundleParamsError(params: any, req: any): string | null {
  if (!params || typeof params !== 'object') {
    return 'offline_pkg_install requires bundle params {pkg, kind, sha256, url, targetVersion}';
  }
  const shape = offlineBundleUrlShapeError((params as any).url);
  if (shape) return shape;
  try {
    const configured = configuredPublicUrl();
    if (configured) {
      const u = new URL(String((params as any).url).trim());
      const origin = configured.replace(/\/$/, '').toLowerCase();
      if (u.origin.toLowerCase() !== origin) {
        return `url must be this server's bundle URL (origin ${origin})`;
      }
    }
    // No configured origin: still require an absolute http(s) URL so a
    // relative/garbage href never reaches the agent.
    // eslint-disable-next-line no-new
    new URL(String((params as any).url).trim());
  } catch {
    return 'url must be an absolute server bundle URL';
  }
  const sha = String((params as any).sha256 || '').trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(sha)) return 'sha256 must be a 64-char hex digest';
  const tail = String((params as any).url).trim().split('?')[0].split('/').pop()?.toLowerCase();
  if (tail !== sha) return 'url bundle id must match params sha256';
  return null;
}
