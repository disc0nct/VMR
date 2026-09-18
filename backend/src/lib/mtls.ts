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
 *   - CRL revocation: file CRL (lib/pki.ts isRevoked) on the sync hook;
 *     CRL distribution point behind VMR_CRL_DP_URL on the async consult
 *     (isClientCertRevokedAsync + refreshCrlDpCache), stale-cache + warning
 *     audit on outage, offline air-gap default when unset.
 */
import { isRevoked } from './pki.js';
import { agentBinaryFile, type AgentHostInfo } from './agent-binary.js';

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
/**
 * CRL-check hook stub. Delegates to the existing file CRL today so revocation
 * behavior is unchanged; the injected `check` keeps the hook unit-testable
 * without touching backend/data/pki.
 *
 * Sync callers (TLS handshake path) keep this exact behavior: file CRL only,
 * never throws, never egresses. The async CRL-DP consult below
 * (isClientCertRevokedAsync + refreshCrlDpCache) is the distribution-point
 * path for async gates; wire it in where an await is possible.
 *
 * Operator decision (Task 3, recorded): on DP outage the revocation *source*
 * degrades loud, not dead — serve the stale DP cache and emit a warning
 * audit event (mtls.crl_dp_stale). This overrides the
 * mirror-everything-fail-closed posture for this ONE source. The
 * device-identity gate still fails closed on DB outage one layer up
 * (main.ts deviceIdentityCheck → 503); a checker outage here keeps answering
 * not-revoked to mirror isRevoked.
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

// --- CRL distribution point (Task 3) -------------------------------------
//
// VMR_CRL_DP_URL unset (default) → today's behavior exactly: the file CRL via
// isRevoked, offline air-gap clean, zero egress (the fetcher is never
// invoked, even when injected). VMR_CRL_DP_URL set → consult the DP with a
// local in-memory cache; on outage/malformed serve stale + warn.
//
// The fetcher and the warning sink are injected (CrlDpDeps) so tests stay
// hermetic — no real egress in tests. Production defaults: global fetch with
// a timeout for the DP, console.warn + a best-effort audit event for the
// warning (never throws, never blocks revocation answers on audit/DB health).

/** Trimmed VMR_CRL_DP_URL, or null when unset/blank (default: DP off). */
export function crlDpUrl(): string | null {
  const v = (process.env.VMR_CRL_DP_URL || '').trim();
  return v ? v : null;
}

/** True only when the operator pointed revocation at a CRL distribution point. */
export function isCrlDpEnabled(): boolean {
  return crlDpUrl() !== null;
}

/** Warning audit event emitted when the DP degrades to stale/file fallback. */
export interface CrlDpWarning {
  action: 'mtls.crl_dp_stale';
  detail: Record<string, unknown>;
}

export interface CrlDpDeps {
  /** Fetch + parse the DP body as JSON. Injected in tests; default is global fetch. */
  fetchJson?: (url: string) => Promise<unknown>;
  /** Warning sink. Injected in tests; default warns loud (console + audit event). */
  onWarning?: (event: CrlDpWarning) => void | Promise<void>;
  /** File-CRL fallback (today's source of truth). Default: pki isRevoked. */
  fileCheck?: (serial: string) => boolean;
  /** Clock. Injected in tests; default Date.now. */
  now?: () => number;
  /** Fresh-cache TTL. Default 5min (also the warning cadence on outage). */
  maxAgeMs?: number;
  /** Quiet period after a failed fetch before the next attempt. Default 60s. */
  retryMs?: number;
}

/** Test hook: clears the DP cache + outage backoff. */
export function __resetCrlDpCacheForTests(): void {
  crlDpCache = null;
  crlDpCooldown = null;
}

const CRL_DP_CACHE_TTL_MS = 5 * 60_000;
const CRL_DP_RETRY_MS = 60_000;
const CRL_DP_FETCH_TIMEOUT_MS = 10_000;
const CRL_DP_MAX_ENTRIES = 500_000;

interface CrlDpCacheEntry {
  url: string;
  list: string[];
  at: number;
}

let crlDpCache: CrlDpCacheEntry | null = null;
let crlDpCooldown: { url: string; until: number } | null = null;

/** Serial normalization shared with the file CRL (leading-zero / case blind). */
function normCrlSerial(s: string): string {
  return s.replace(/^0+/, '').toLowerCase();
}

function crlDpContains(list: string[], serial: string): boolean {
  const target = normCrlSerial(serial);
  return list.some((s) => normCrlSerial(String(s)) === target);
}

/**
 * Strict DP payload parse: a JSON array of non-empty serial strings (the same
 * shape as the file CRL, crl.json). Anything else — object, string, mixed or
 * blank entries, absurd size — is MALFORMED and throws with code
 * CRL_DP_MALFORMED; callers treat that as an outage (stale/file fallback),
 * never as an empty revocation list.
 */
export function parseCrlDpPayload(payload: unknown): string[] {
  const malformed = (why: string): never => {
    throw Object.assign(new Error(`malformed CRL-DP payload: ${why}`), { code: 'CRL_DP_MALFORMED' });
  };
  if (!Array.isArray(payload)) malformed('top-level JSON value is not an array');
  if ((payload as unknown[]).length > CRL_DP_MAX_ENTRIES) malformed('entry count exceeds limit');
  for (const entry of payload as unknown[]) {
    if (typeof entry !== 'string' || !entry.trim()) {
      malformed('every entry must be a non-empty serial string');
    }
  }
  return (payload as string[]).slice();
}

async function defaultFetchJson(url: string): Promise<unknown> {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), CRL_DP_FETCH_TIMEOUT_MS);
  try {
    const res = await fetch(url, { signal: ctrl.signal });
    if (!res.ok) throw new Error(`CRL-DP HTTP ${res.status}`);
    return await res.json();
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Default warning sink: loud on two channels, fatal on neither. console.warn
 * for operators tailing logs; a best-effort mtls.crl_dp_stale audit event for
 * the chain (dynamic import so this lib stays light — audit/routes is only
 * loaded when a DP outage actually happens). Never throws: audit/DB health
 * must not gate revocation answers.
 */
async function defaultCrlDpWarning(event: CrlDpWarning): Promise<void> {
  try {
    console.warn(`[mtls] ${event.action}`, JSON.stringify(event.detail).slice(0, 500));
  } catch {}
  try {
    const audit = await import('../modules/audit/routes.js');
    await (audit as any).appendAudit({
      action: event.action,
      targetType: 'mtls',
      actorId: 'system',
      afterJson: event.detail,
    });
  } catch {}
}

async function emitCrlDpWarning(
  onWarning: (event: CrlDpWarning) => void | Promise<void>,
  url: string,
  err: unknown,
): Promise<void> {
  const reason = String((err as any)?.message || err).slice(0, 300);
  try {
    await onWarning({ action: 'mtls.crl_dp_stale', detail: { url, reason } });
  } catch {}
}

type CrlDpLoad = { list: string[]; source: 'live' | 'stale' | 'unavailable' };

async function loadCrlDpList(deps: CrlDpDeps, force: boolean): Promise<CrlDpLoad> {
  const url = crlDpUrl()!;
  const now = deps.now ?? Date.now;
  const maxAgeMs = deps.maxAgeMs ?? CRL_DP_CACHE_TTL_MS;
  const retryMs = deps.retryMs ?? CRL_DP_RETRY_MS;
  const fetchJson = deps.fetchJson ?? defaultFetchJson;
  const onWarning = deps.onWarning ?? defaultCrlDpWarning;
  const t = now();

  const cached = crlDpCache && crlDpCache.url === url ? crlDpCache : null;
  if (!force && cached && t - cached.at < maxAgeMs) {
    return { list: cached.list, source: 'live' };
  }
  if (!force && crlDpCooldown && crlDpCooldown.url === url && t < crlDpCooldown.until) {
    // Outage backoff: a fetch already failed recently — serve stale (or
    // report unavailable) without refetch/warning spam.
    return cached ? { list: cached.list, source: 'stale' } : { list: [], source: 'unavailable' };
  }
  try {
    const list = parseCrlDpPayload(await fetchJson(url));
    crlDpCache = { url, list, at: t };
    crlDpCooldown = null;
    return { list, source: 'live' };
  } catch (err) {
    crlDpCooldown = { url, until: t + retryMs };
    await emitCrlDpWarning(onWarning, url, err);
    return cached ? { list: cached.list, source: 'stale' } : { list: [], source: 'unavailable' };
  }
}

/**
 * Force a DP refresh (bypasses TTL/backoff) and return the effective DP list:
 * live on success, stale on outage/malformed, [] when the DP is disabled or
 * no DP data exists at all. Never throws.
 */
export async function refreshCrlDpCache(deps: CrlDpDeps = {}): Promise<string[]> {
  try {
    if (!isCrlDpEnabled()) return [];
    const loaded = await loadCrlDpList(deps, true);
    return loaded.list;
  } catch {
    return [];
  }
}

/**
 * Async revocation consult. DP unset → fileCheck(serial) exactly (zero
 * egress: fetchJson is never invoked). DP set → DP list (live, else stale +
 * warning); DP unavailable with an empty cache → fileCheck fallback. Never
 * throws and never answers revoked on error — mirrors the sync hook, while
 * the device-identity gate stays fail-closed on DB outage one layer up.
 */
export async function isClientCertRevokedAsync(serial: string, deps: CrlDpDeps = {}): Promise<boolean> {
  try {
    const fileCheck = deps.fileCheck ?? isRevoked;
    if (!isCrlDpEnabled()) {
      try {
        return fileCheck(serial);
      } catch {
        return false;
      }
    }
    const loaded = await loadCrlDpList(deps, false);
    if (loaded.source === 'unavailable') {
      try {
        return fileCheck(serial);
      } catch {
        return false;
      }
    }
    return crlDpContains(loaded.list, serial);
  } catch {
    return false;
  }
}

// --- mTLS enforce (Task 5: per-tenant allowlist -> global) ------------------
//
// Default-off machinery: with MTLS_ENFORCE / MTLS_ENFORCE_TENANTS /
// MTLS_ENFORCE_STRICT_TENANTS ALL unset, every predicate below answers false
// and the device-identity gate verdict is byte-identical to today.
// Rollback = unset the flags + restart (no data migration involved).
//
// Scope: enforce constrains DEVICE-credential auth only (the fingerprint pin
// and the device-path JWT fallback inside deviceIdentityCheck). Human operator
// JWT on console paths never passes through here — main.ts applies the gate
// predicate ONLY inside deviceIdentityCheck, so console reads/writes with a
// write-role JWT pass as today even under global enforce.

/** Parse a comma-separated tenant allowlist (trimmed, blanks dropped). Entries are tenant IDs. */
function parseTenantAllowlist(raw: string | undefined): string[] {
  return String(raw ?? '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

/** Tenant IDs that MUST present a verified client cert (canary-first rollout). */
export function mtlsEnforceTenants(): string[] {
  return parseTenantAllowlist(process.env.MTLS_ENFORCE_TENANTS);
}

/** Tenant IDs with NO legacy exemption (strict: cert-or-nothing, all families). */
export function mtlsEnforceStrictTenants(): string[] {
  return parseTenantAllowlist(process.env.MTLS_ENFORCE_STRICT_TENANTS);
}

/** True only when the operator flipped global enforce (MTLS_ENFORCE=true/1). */
export function isMtlsEnforceGlobal(): boolean {
  const v = String(process.env.MTLS_ENFORCE ?? '').trim().toLowerCase();
  return v === 'true' || v === '1';
}

/** True when this tenant must present a verified client cert (global OR listed). */
export function isMtlsEnforcedForTenant(tenantId: string | null | undefined): boolean {
  if (isMtlsEnforceGlobal()) return true;
  if (!tenantId) return false;
  return mtlsEnforceTenants().includes(String(tenantId));
}

/** True when this tenant allows NO legacy exemption (strict list). */
export function isMtlsStrictForTenant(tenantId: string | null | undefined): boolean {
  if (!tenantId) return false;
  return mtlsEnforceStrictTenants().includes(String(tenantId));
}

/**
 * Legacy-exemption predicate. A device keeps the fingerprint fallback EVEN
 * under enforce iff its agent build family is <10240 AND its tenant is NOT
 * strict-listed.
 *
 * Family routing reuses the ONE numeric derivation `agentBinaryFile()`
 * (build >= 10240 modern else legacy) — NEVER string-compare osBuild: UBR
 * suffixes ("7601.24560") bricked a Win7 fleet box once (round-5 incident),
 * so only the leading numeric run counts. Legacy = the win7 binary name.
 * Rationale: Win7 / SChannel TLS1.2-only + cipher limits keep fingerprint
 * fallback until certs are proven on them (plan Global Constraints).
 * Unknown/empty host info routes modern (fail-open to the maintained binary
 * in agentBinaryFile) and is therefore NOT exempt — enforce applies.
 */
export function isLegacyExemptDevice(
  host: AgentHostInfo | null | undefined,
  tenantId: string | null | undefined,
): boolean {
  if (isMtlsStrictForTenant(tenantId)) return false;
  try {
    return agentBinaryFile(host ?? {}) === 'vmr-agent-windows-amd64-win7.exe';
  } catch {
    return false;
  }
}

/** Device-auth methods observed by the gate (mirrors main.ts DeviceAuthMethod). */
export type MtlsDeviceAuthMethod = 'cert' | 'fingerprint' | 'jwt';

/**
 * Enforce verdict for one device authentication. True = DENY: the tenant is
 * enforced, the presented credential is not a verified client cert, and no
 * legacy exemption applies. The caller answers 401 (same denial class as
 * revocation: known device, bad credential) with NO success audit row.
 * Cert presentations are never denied here (revocation/expiry still apply
 * one layer up in the gate).
 */
export function mtlsEnforceDeniesDevice(
  host: AgentHostInfo | null | undefined,
  tenantId: string | null | undefined,
  authMethod: MtlsDeviceAuthMethod,
): boolean {
  if (authMethod === 'cert') return false;
  if (!isMtlsEnforcedForTenant(tenantId)) return false;
  if (isLegacyExemptDevice(host, tenantId)) return false;
  return true;
}
