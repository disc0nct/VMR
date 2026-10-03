import os from 'node:os';

export interface LanUrl {
  url: string;
  ip: string;
  iface: string;
}

function isPrivateIpv4(ip: string): boolean {
  const p = ip.split('.').map(Number);
  if (p.length !== 4 || p.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  return p[0] === 10 || (p[0] === 172 && p[1] >= 16 && p[1] <= 31) || (p[0] === 192 && p[1] === 168);
}

const VIRTUAL_IFACE_RE = /virtual|hyper-v|vethernet|vbox|vmware|wsl|tailscale|docker|vpn|tunnel|tap-|virbr|bridge|host-?only/i;
// Well-known virtual NIC MAC OUIs (first 3 bytes; bit 1 of byte 0 is the
// locally-administered flag and is masked out before comparing).
const VIRTUAL_MAC_PREFIXES = [
  '080027', // VirtualBox (host-only/NAT) — also seen as 0A:00:27
  '005056', '000C29', '000569', // VMware
  '00155D', // Hyper-V
  '525400', // QEMU/KVM
  '00163E', // Xen
  '001C42', // Parallels
  '0003FF', // Virtual PC
];

function normMac(mac: string): string {
  return (mac || '').replace(/[^0-9a-fA-F]/g, '').toUpperCase();
}

function isVirtualNic(name: string, mac: string): boolean {
  if (VIRTUAL_IFACE_RE.test(name || '')) return true;
  const h = normMac(mac);
  if (h.length < 6) return false;
  const b0 = (parseInt(h.slice(0, 2), 16) & ~0x02).toString(16).padStart(2, '0').toUpperCase();
  return VIRTUAL_MAC_PREFIXES.includes(b0 + h.slice(2, 6));
}

/**
 * LAN-reachable base URLs for THIS host (what agents on other machines must use).
 * Skips loopback, internal, link-local (169.254/16) and non-IPv4. Private-range
 * addresses sort first; result is deterministic. Inject `ifaces` in tests.
 */
export function getLanUrls(port: number, ifaces?: NodeJS.Dict<os.NetworkInterfaceInfo[]>): { urls: LanUrl[]; primary: string } {
  const nets = ifaces ?? os.networkInterfaces();
  const seen = new Set<string>();
  const urls: LanUrl[] = [];
  const virtual = new Map<string, boolean>();
  for (const [name, addrs] of Object.entries(nets)) {
    for (const a of addrs || []) {
      if (!a || (a as any).family !== 'IPv4' || a.internal) continue;
      const ip = a.address;
      if (!ip || ip.startsWith('127.') || ip.startsWith('169.254.') || ip === '0.0.0.0') continue;
      if (seen.has(ip)) continue;
      seen.add(ip);
      if (!virtual.has(ip)) virtual.set(ip, isVirtualNic(name, (a as any).mac || ''));
      urls.push({ url: `http://${ip}:${port}`, ip, iface: name });
    }
  }
  // Rank: physical NICs first (agents live on real LANs, not host-only/virtual
  // switches), then private-range addresses. Stable otherwise.
  const rank = (u: LanUrl) => (virtual.get(u.ip) ? 0 : 2) + (isPrivateIpv4(u.ip) ? 1 : 0);
  urls.sort((x, y) => rank(y) - rank(x));
  const primary = urls[0]?.url || `http://localhost:${port}`;
  return { urls, primary };
}

export function backendPort(): number {
  const p = parseInt(process.env.PORT || '3001', 10);
  return Number.isNaN(p) ? 3001 : p;
}

/**
 * The server origins an agent may be told about (AG-007). This is ONE seam for
 * every place that hands an origin to a fleet: the heartbeat `serverUrls`
 * advertisement, `GET /agent/server-urls`, and the installer failover list.
 *
 * The list is pinned, never discovered-plus-pinned: a configured origin is an
 * allow-list of ONE. Mixing a discovered `http://192.168.x.x:3001` LAN address
 * into a TLS deployment is the downgrade this closes — and because the agent
 * merges the advertised list into its rotation pool, anything advertised here
 * is effectively an origin decision made by the server on the agent's behalf.
 * Production with no configured origin answers empty (fail closed) rather than
 * handing out plaintext addresses.
 *
 * `ifaces` is a test seam, mirroring getLanUrls.
 */
export function agentServerOrigins(port?: number, ifaces?: NodeJS.Dict<os.NetworkInterfaceInfo[]>): string[] {
  const configured = configuredPublicUrl();
  if (configured) return [configured];
  if (process.env.NODE_ENV === 'production') return [];
  const { urls, primary } = getLanUrls(port ?? backendPort(), ifaces);
  // Dev/lab only: a loopback-only host still answers with the loopback
  // fallback so the console enrollment wizard keeps working.
  return urls.length > 0 ? urls.map(u => u.url) : [primary];
}

/** scheme://host:effectivePort for an absolute http(s) URL, else null. */
function originKey(u: URL): string | null {
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
  if (u.username || u.password || !u.hostname) return null;
  const scheme = u.protocol.replace(':', '');
  const port = u.port || (scheme === 'https' ? '443' : '80');
  return `${scheme}://${u.hostname.toLowerCase()}:${port}`;
}

/**
 * Exact-origin admission test (AG-007) — the server-side twin of
 * `isAllowedServerOrigin` in agent/supervisor/failover.go. A candidate is
 * allowed only when its EXACT origin (scheme + host + effective port) appears
 * in `configured`, and an https primary never admits an http candidate.
 * Default ports are normalized, so `https://vmr.example:443` and
 * `https://vmr.example` compare equal while `https://vmr.example:8443` and
 * `https://vmr.example.evil` never do. The two implementations must state the
 * same rule; neither may be restated at a call site.
 */
export function isAllowedServerOrigin(candidate: unknown, configured: readonly string[], primaryScheme: string): boolean {
  if (typeof candidate !== 'string' || !candidate.trim()) return false;
  let parsed: URL;
  try {
    parsed = new URL(candidate.trim());
  } catch {
    return false;
  }
  const key = originKey(parsed);
  if (!key) return false;
  const primary = String(primaryScheme || '').replace(':', '').toLowerCase();
  if (primary === 'https' && !key.startsWith('https://')) return false;
  return configured.some(entry => {
    if (typeof entry !== 'string' || !entry.trim()) return false;
    try {
      return originKey(new URL(entry.trim())) === key;
    } catch {
      return false;
    }
  });
}

/**
 * Configured public base URL for server-baked URLs (bundle links, install
 * scripts). VMR_PUBLIC_URL wins, SERVER_URL is the legacy alias. The value is
 * normalized to an exact http(s) origin; malformed values read as unset.
 */

/** Error raised when a caller tries to widen the configured bootstrap origin. */
export class BootstrapOriginError extends Error {
  readonly code: "BOOTSTRAP_ORIGIN_CONFLICT" | "BOOTSTRAP_ORIGIN_UNCONFIGURED";
  readonly status: number;

  constructor(code: "BOOTSTRAP_ORIGIN_CONFLICT" | "BOOTSTRAP_ORIGIN_UNCONFIGURED", message: string, status: number) {
    super(message);
    this.name = "BootstrapOriginError";
    this.code = code;
    this.status = status;
  }
}

/**
 * Normalize a configured public base URL to its exact origin.
 *
 * Bootstrap URLs are an authorization boundary, not a display string. Path,
 * query, fragment, credentials, and a trailing slash therefore never become
 * part of the value returned to an installer. `URL.origin` also normalizes
 * default ports and the host case, so equality checks cannot be bypassed with
 * spelling tricks such as `https://vmr.example:443` versus `https://VMR.example`.
 */
export function normalizePublicOrigin(value: unknown): string | null {
  if (typeof value !== 'string' || !value.trim() || value.length > 2048) return null;
  let parsed: URL;
  try {
    parsed = new URL(value.trim());
  } catch {
    return null;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
  if (parsed.username || parsed.password || !parsed.hostname) return null;
  return parsed.origin;
}

export function configuredPublicUrl(): string | null {
  const raw = (process.env.VMR_PUBLIC_URL || process.env.SERVER_URL || '').trim();
  const origin = normalizePublicOrigin(raw);
  if (!origin) return null;
  // P1 Task 33: production never hands out a plaintext origin. The boot preflight
  // (lib/deploy-contract.ts) already refuses NODE_ENV=production without an https
  // public origin; this keeps every READER of this seam fail-closed on its own as
  // well, so the agent origin advertisement, the installer bake and the bootstrap
  // resolver cannot emit http:// in a TLS deployment even if they are reached
  // before (or without) the boot gate. A null answer makes those callers fail
  // closed — an unconfigured origin is refused, not downgraded.
  if (process.env.NODE_ENV === 'production' && !origin.startsWith('https://')) return null;
  return origin;
}

/**
 * Resolve the one origin that bootstrap code is allowed to bake into an
 * installer. Deliberately ignores Host, X-Forwarded-*, and every query
 * parameter: the caller cannot change the trust anchor by adding a header or
 * query string. A conflict is reported by the route-level guard below, so the
 * pure resolver remains a small, deterministic normalization seam.
 */
export function resolveBootstrapOrigin(_req: { protocol?: string; get?: (h: string) => string | undefined; query?: any }): { origin: string; source: "configured" } {
  const configured = configuredPublicUrl();
  if (configured) return { origin: configured, source: "configured" };
  // This seam is intentionally strict in every runtime. Development callers
  // that still need the historical LAN discovery behavior use resolveServerUrl
  // (or /server-urls) explicitly; a bootstrap trust decision never falls back
  // to a request-controlled host.
  throw new BootstrapOriginError(
    "BOOTSTRAP_ORIGIN_UNCONFIGURED",
    "bootstrap origin is not configured",
    503,
  );
}

/**
 * Reject a caller-selected serverUrl in the production bootstrap path. The
 * exact body is intentionally generic: reflecting the attacker's value would
 * turn an error page into another injection channel.
 */
export function assertBootstrapOriginQuery(req: { query?: any }, origin: string): void {
  if (process.env.NODE_ENV !== "production") return;
  const raw = req.query?.serverUrl;
  const values = Array.isArray(raw) ? raw : raw === undefined || raw === null ? [] : [raw];
  for (const value of values) {
    if (typeof value !== "string" || !value.trim()) continue;
    const candidate = normalizePublicOrigin(value);
    if (candidate && candidate === origin) continue;
    throw new BootstrapOriginError(
      "BOOTSTRAP_ORIGIN_CONFLICT",
      "bootstrap origin is operator-configured",
      400,
    );
  }
}

/**
 * Resolve the server base URL used by non-bootstrap bundle stamping.
 * Production is configured-origin-only as well; development retains the
 * historical explicit-query/Host fallback so existing lab workflows keep
 * working while the production installer path is fail-closed.
 */
export function resolveServerUrl(req: { protocol: string; get: (h: string) => string | undefined; query: any }, port?: number): string {
  const configured = configuredPublicUrl();
  if (process.env.NODE_ENV === "production") {
    if (configured) return configured;
    throw new BootstrapOriginError(
      "BOOTSTRAP_ORIGIN_UNCONFIGURED",
      "bootstrap origin is not configured",
      503,
    );
  }
  const explicit = typeof req.query?.serverUrl === 'string' ? req.query.serverUrl.trim() : '';
  // Development-only compatibility: validate the shape before reflecting it.
  if (explicit && !invalidServerUrl(explicit)) return explicit.replace(/\/$/, '');
  if (configured) return configured;
  const p = port ?? backendPort();
  const host = (req.get('host') || '').split(':')[0].toLowerCase().replace(/^\[|\]$/g, '');
  const loopback = host === '' || host === 'localhost' || host === '127.0.0.1' || host === '::1' || host.startsWith('127.');
  if (!loopback && host) {
    const proto = req.protocol || 'http';
    return `${proto}://${host}:${p}`;
  }
  return getLanUrls(p).primary;
}

const SCRIPT_URL_MAX = 2048;

/**
 * S2: explicit ?serverUrl= shape check — absolute http(s) URL only, same
 * contract as the webhook URL guard (invalidWebhookUrl).
 */
export function invalidServerUrl(v: any): boolean {
  if (typeof v !== 'string' || !v.trim() || v.length > SCRIPT_URL_MAX) return true;
  try {
    const u = new URL(v.trim());
    return u.protocol !== 'http:' && u.protocol !== 'https:';
  } catch {
    return true;
  }
}

// S2 escaping for the install-script bake sites (defense in depth: the Host
// header feeding the fallback chain is attacker-controlled too, so every
// interpolation is escaped even though explicit values are validated above).
// All helpers are newline-free (a %0A in a `#` comment would otherwise start
// a live attacker line) and length-capped.
export function scriptOneLine(s: unknown): string {
  return String(s ?? '').replace(/[\r\n]+/g, ' ').slice(0, SCRIPT_URL_MAX);
}
export function escapePsDoubleQuoted(s: unknown): string {
  return scriptOneLine(s).replace(/`/g, '``').replace(/\$/g, '`$').replace(/"/g, '`"');
}
export function escapePsSingleQuoted(s: unknown): string {
  return scriptOneLine(s).replace(/'/g, "''");
}
export function escapeShDoubleQuoted(s: unknown): string {
  return scriptOneLine(s).replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\$/g, '\\$').replace(/`/g, '\\`');
}
export function escapeShSingleQuoted(s: unknown): string {
  // sh has no escape inside single quotes: close, escaped quote, reopen.
  return scriptOneLine(s).replace(/'/g, `'\\''`);
}
