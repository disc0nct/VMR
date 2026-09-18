/**
 * Task 6 Phase B — mTLS/EST flag gating (default OFF, additive).
 *
 * Spec L82/L157: mTLS agent↔server + EST-over-HTTPS enrollment. Repo reality:
 * device identity is the X-VMR-Cert-Fingerprint pin with a write-role-JWT
 * fallback (main.ts deviceIdentityCheck — the Task-1 agent gate contract:
 * 403/404/401/503 semantics). This module gates the TRANSPORT half only:
 *
 *   - Server requests (NOT requires) client certificates when, and only when,
 *     MTLS_CA_PATH points at a CA bundle file. requestCert + rejectUnauthorized
 *     false keeps the handshake permissive; the app-layer fingerprint gate
 *     stays authoritative, so auth behavior is byte-identical with the flag
 *     unset AND while clients migrate (fingerprint header = fallback).
 *   - Agent dials with its device cert from EST enroll (agent/supervisor/est.go,
 *     stdlib crypto/tls only) — server side needs no change beyond requesting.
 *   - CRL-check hook: delegates to the existing file CRL (lib/pki.ts
 *     isRevoked) today; CRL distribution-point / OCSP fetch is an explicit
 *     TODO below (egress-gated, air-gap default must stay offline-clean).
 */
import { isRevoked } from './pki.js';

/** Trimmed MTLS_CA_PATH, or null when unset/blank (default: mTLS transport off). */
export function mtlsCaPath(): string | null {
  const v = (process.env.MTLS_CA_PATH || '').trim();
  return v ? v : null;
}

/** True only when an operator explicitly configured the mTLS client-CA bundle. */
export function isMtlsEnabled(): boolean {
  return mtlsCaPath() !== null;
}

/**
 * Pure predicate: does the node terminate TLS itself (key+cert files exist)?
 * Drives HSTS scoping decisions and documents where the TLS boundary is.
 * `exists` is injected so tests stay hermetic (main.ts passes fs.existsSync).
 */
export function tlsTerminatedAtNode(opts: {
  keyPath?: string;
  certPath?: string;
  exists: (p: string) => boolean;
}): boolean {
  const { keyPath, certPath, exists } = opts;
  if (!keyPath || !certPath) return false;
  try {
    return exists(keyPath) && exists(certPath);
  } catch {
    return false;
  }
}

export interface MtlsServerOptions {
  requestCert?: true;
  rejectUnauthorized?: false;
  ca?: string;
}

/**
 * https.createServer() options fragment for mTLS. Empty when disabled (no
 * client-cert request — today's behavior). When enabled, request-but-don't-
 * require: verification stays at the app-layer fingerprint gate.
 */
export function mtlsServerOptions(caBundlePem: string): MtlsServerOptions {
  if (!isMtlsEnabled()) return {};
  return { requestCert: true, rejectUnauthorized: false, ca: caBundlePem };
}

/**
 * CRL-check hook stub. Delegates to the existing file CRL today so revocation
 * behavior is unchanged; the injected `check` keeps the hook unit-testable
 * without touching backend/data/pki.
 *
 * TODO (Phase B follow-up): consult the EST CA's CRL distribution point /
 * OCSP responder when VMR_CRL_DP_URL is set; keep offline-air-gap default
 * (no egress) when unset. Fail-closed vs fail-open on DP outage is still an
 * open operator decision — today a checker outage answers not-revoked to
 * mirror isRevoked, and the device-identity gate still fails closed on DB
 * outage one layer up (main.ts deviceIdentityCheck → 503).
 */
export function isClientCertRevoked(
  serial: string,
  check: (s: string) => boolean = isRevoked,
): boolean {
  try {
    return check(serial);
  } catch {
    return false;
  }
}
