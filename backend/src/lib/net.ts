import os from 'node:os';
import dgram from 'node:dgram';

interface RouteProbeCache { ip: string | null; at: number }
const ROUTE_PROBE_TTL_MS = 15_000;
let routeProbe: RouteProbeCache | null = null;

export interface LanUrl {
  url: string;
  ip: string;
  iface: string;
  /** True for host-only/virtual switches; used for ranking and to keep the
   *  console list to adapters a real target host can reach. */
  virtual?: boolean;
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
 *
 * `preferredIp` is ORDERING ONLY, never membership: it names the address the
 * operating system currently routes through, so a host that just moved from
 * Ethernet to Wi-Fi lists the Wi-Fi address first instead of a stale static
 * lease on the unplugged adapter. A caller that passes an unknown address
 * changes nothing.
 */
export function getLanUrls(
  port: number,
  ifaces?: NodeJS.Dict<os.NetworkInterfaceInfo[]>,
  preferredIp?: string | null,
): { urls: LanUrl[]; primary: string } {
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
      urls.push({ url: `http://${ip}:${port}`, ip, iface: name, virtual: virtual.get(ip) });
    }
  }
  // Rank: the default-route address first (it dominates every other term), then
  // physical NICs (agents live on real LANs, not host-only/virtual switches),
  // then private-range addresses. Stable otherwise.
  //
  // The preferred term is gated on !virtual: a full-tunnel VPN (Tailscale,
  // WireGuard) makes the tunnel the default route, and promoting that source
  // address would hand the fleet an origin nothing on the LAN can reach — the
  // exact failure this ranking exists to avoid.
  const preferred = (preferredIp || '').trim();
  const rank = (u: LanUrl) =>
    (preferred && u.ip === preferred && !virtual.get(u.ip) ? 4 : 0) + (virtual.get(u.ip) ? 0 : 2) + (isPrivateIpv4(u.ip) ? 1 : 0);
  urls.sort((x, y) => rank(y) - rank(x));
  const primary = urls[0]?.url || `http://localhost:${port}`;
  return { urls, primary };
}

/**
 * The local IPv4 the kernel would use for an outbound datagram: the address of
 * the interface that owns the default route.
 *
 * `connect()` on a UDP socket only records the peer in the kernel — nothing is
 * sent — and `address()` then reports the source address the route table would
 * pick. That is the ONE piece of information `os.networkInterfaces()` does not
 * give us, and it is exactly what changes when an operator unplugs Ethernet and
 * moves to Wi-Fi while a static lease stays behind on the dead adapter.
 *
 * Offline, firewalled or exotic stacks simply answer null and the caller keeps
 * its existing ranking. Cached briefly so a console page load is not a probe
 * per request.
 */
export function probeDefaultRouteAddress(timeoutMs = 750): Promise<string | null> {
  const now = Date.now();
  if (routeProbe && now - routeProbe.at < ROUTE_PROBE_TTL_MS) return Promise.resolve(routeProbe.ip);
  return new Promise<string | null>(resolve => {
    let settled = false;
    // `createSocket` itself can throw synchronously (EAFNOSUPPORT on a host with
    // no IPv4 stack, EMFILE under fd pressure). It is created inside the guarded
    // region so this function can only ever RESOLVE — a rejection from a probe
    // whose whole contract is "answers null when it cannot know" would be a trap
    // for the next caller.
    let sock: ReturnType<typeof dgram.createSocket> | null = null;
    let timer: ReturnType<typeof setTimeout> | null = null;
    const finish = (ip: string | null) => {
      if (settled) return;
      settled = true;
      routeProbe = { ip, at: Date.now() };
      if (timer) clearTimeout(timer);
      try { sock?.close(); } catch { /* already closed */ }
      resolve(ip);
    };
    try {
      sock = dgram.createSocket('udp4');
      // `on`, not `once`: a second error event after close would otherwise have
      // no listener and become an uncaught emitter error on the process.
      sock.on('error', () => finish(null));
      timer = setTimeout(() => finish(null), timeoutMs);
      timer.unref?.();
      sock.connect(53, '1.1.1.1', () => {
        let ip: string | null = null;
        try {
          const a = sock?.address();
          ip = typeof a === 'string' || !a ? null : (a.address || null);
        } catch { ip = null; }
        finish(ip);
      });
    } catch {
      finish(null);
    }
  });
}

export function backendPort(): number {
  const p = parseInt(process.env.PORT || '3001', 10);
  return Number.isNaN(p) ? 3001 : p;
}

/**
 * The server origins an agent may be told about (AG-007). This is ONE seam for
 * every place that hands an origin to a fleet: the heartbeat `serverUrls`
 * advertisement and the installer failover list. (The console enrollment list
 * is deliberately NOT a consumer — see `enrollmentAddresses`, which is the one
 * place allowed to widen, and only outside production.)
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
  return agentServerAddresses(port, ifaces).map(a => a.url);
}

/**
 * The ADDRESSED form of `agentServerOrigins`: the same origins, each carrying
 * the interface it came from. `agentServerOrigins` is derived from this
 * function, so there is still one seam deciding what an agent may be told.
 *
 * The console enrollment wizard needs the interface label ("Wi-Fi" versus
 * "Ethernet") to let an operator pick the NIC the target host can actually
 * reach; a bare URL string cannot say which adapter it is. The label is
 * presentation only — it never widens the allow-list.
 *
 * `preferredIp` only reorders (see getLanUrls); membership is decided here.
 */
export function agentServerAddresses(
  port?: number,
  ifaces?: NodeJS.Dict<os.NetworkInterfaceInfo[]>,
  preferredIp?: string | null,
): LanUrl[] {
  const configured = configuredPublicUrl();
  if (configured) {
    let host = configured;
    try { host = new URL(configured).hostname.replace(/^\[|\]$/g, ''); } catch { /* already validated */ }
    return [{ url: configured, ip: host, iface: 'configured' }];
  }
  if (process.env.NODE_ENV === 'production') return [];
  const { urls, primary } = getLanUrls(port ?? backendPort(), ifaces, preferredIp);
  // Dev/lab only: a loopback-only host still answers with the loopback
  // fallback so the console enrollment wizard keeps working.
  return urls.length > 0 ? urls : [{ url: primary, ip: 'localhost', iface: 'loopback' }];
}

/**
 * ONE predicate for "this server honours an explicit `?serverUrl=` that is not
 * the configured origin".
 *
 * It is read twice — to decide the widened list and to publish the `widening`
 * fact — so it must be the SAME read. Two independent `NODE_ENV` checks agree
 * today and drift the day the list rule grows a second condition, at which
 * point `widening` lies and the wizard bakes a parameter a pinned deployment
 * answers `400 BOOTSTRAP_ORIGIN_CONFLICT` to.
 *
 * Production is the only place that refuses; unset/staging/test widen, matching
 * `resolveServerUrl`'s treatment of an explicit `?serverUrl=`.
 */
function widensOrigin(): boolean {
  return process.env.NODE_ENV !== 'production';
}

/**
 * The address list the CONSOLE enrollment wizard offers — deliberately NOT the
 * agent-facing allow-list above.
 *
 * Why this is a separate function: `SERVER_URL=http://192.168.1.130:3001` in
 * `backend/.env` pins the agent-facing list to one origin, which is correct and
 * stays correct. But an operator whose host moved from Ethernet to Wi-Fi then
 * sees only the dead adapter's lease, so an install can never be completed —
 * the console must be able to say "this machine is now on 172.20.10.3 (Wi-Fi)".
 *
 * The widening is bounded:
 *  - PRODUCTION never widens at all: configured-only, or empty (fail closed).
 *    The predicate is `NODE_ENV !== 'production'`, not `=== 'development'`, so
 *    an unset or staging environment widens too — the same reading
 *    `resolveServerUrl` already applies to an explicit `?serverUrl=`;
 *  - an https configured origin never gains plaintext LAN entries, so the
 *    downgrade AG-007 closes cannot reappear here either;
 *  - the extra entries are ORDERED by the default route, so the address the
 *    host is actually using comes first, and a stale configured lease sinks;
 *  - host-only/virtual switches (VMware, VirtualBox, Hyper-V) are hidden while a
 *    physical adapter is present, because five options where two are real is
 *    how the operator picks the wrong one.
 *
 * Nothing in the agent path reads this: `agentServerOrigins` (heartbeat
 * advertisement, installer failover list) remains the pinned list.
 */
export function enrollmentAddresses(
  port?: number,
  ifaces?: NodeJS.Dict<os.NetworkInterfaceInfo[]>,
  preferredIp?: string | null,
): LanUrl[] {
  const configured = configuredPublicUrl();
  if (!widensOrigin()) return agentServerAddresses(port, ifaces, preferredIp);
  const { urls: discovered, primary } = getLanUrls(port ?? backendPort(), ifaces, preferredIp);
  const lan = discovered.some(a => !a.virtual) ? discovered.filter(a => !a.virtual) : discovered;
  if (!configured) return lan.length > 0 ? lan : [{ url: primary, ip: 'localhost', iface: 'loopback' }];
  let host = configured;
  try { host = new URL(configured).hostname.replace(/^\[|\]$/g, ''); } catch { /* already validated */ }
  const entry: LanUrl = { url: configured, ip: host, iface: 'configured' };
  const extras = configured.startsWith('https://') ? [] : lan.filter(a => a.url !== configured);
  const list = [entry, ...extras];
  // getLanUrls already ranked the discovered entries; lift the default-route
  // address above the configured one so a stale lease is never the default —
  // but never a virtual one: a full-tunnel VPN owns the default route and its
  // source address is not something a LAN target can reach.
  const preferred = (preferredIp || '').trim();
  if (preferred) {
    const idx = list.findIndex(a => a.ip === preferred);
    if (idx > 0 && !list[idx].virtual) list.unshift(...list.splice(idx, 1));
  }
  return list;
}

/**
 * The HTTP payload for `GET /agent/server-urls`.
 *
 * `urls` stays a plain string list (the AG-007 test and every existing consumer
 * read it that way); `addresses` carries the interface label the wizard shows.
 * Both are views of ONE ordering decision, so they cannot disagree.
 *
 * `widening` is the fact the wizard would otherwise have to INFER from those
 * labels: "this server will honour an explicit `?serverUrl=` that is not the
 * configured origin". It is the same predicate `enrollmentAddresses` widens on
 * and `resolveServerUrl` honours, stated once here rather than reconstructed
 * from `iface` on the client — a client that guessed it from the labels reads a
 * payload WITHOUT `addresses` (the tolerated legacy shape, `iface: ''`) as
 * "widening", which is how it ends up appending a parameter that a pinned
 * deployment answers with `400 BOOTSTRAP_ORIGIN_CONFLICT`.
 */
export function enrollmentServerUrls(
  port?: number,
  ifaces?: NodeJS.Dict<os.NetworkInterfaceInfo[]>,
  preferredIp?: string | null,
): { urls: string[]; addresses: LanUrl[]; primary: string; widening: boolean } {
  const addresses = enrollmentAddresses(port, ifaces, preferredIp);
  return {
    urls: addresses.map(a => a.url),
    addresses,
    primary: addresses[0]?.url ?? '',
    widening: widensOrigin(),
  };
}

/**
 * Test-only seam for the route → payload probe wiring.
 *
 * The injectable `probe` below covers the function, but the ROUTE has no
 * argument to inject into: deleting the probe argument at the route level left
 * every suite green, so the one line that makes the reported symptom disappear
 * had no test. Honoured only under `NODE_ENV=test`, exactly like
 * `VMR_TEST_MSU_ROOT` and `VMR_TEST_AGENT_MIRROR` — setting it in production is
 * a no-op, not a redirection.
 */
function probeOverrideForTest(): string | null {
  if (process.env.NODE_ENV !== 'test') return null;
  const v = (process.env.VMR_TEST_ROUTE_PROBE_IP || '').trim();
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(v) ? v : null;
}

/**
 * The route's whole decision, in one place: ask the OS which adapter it is
 * actually using, then build the payload.
 *
 * This exists so the wiring cannot be half-wired. The route used to read
 * `enrollmentServerUrls(undefined, undefined, await probeDefaultRouteAddress())`
 * — and deleting that third argument (the entire feature) left every test
 * green, because the ordering function and the route were each covered and the
 * line between them was not. `probe` is injectable for exactly that reason: a
 * test can hand it an answer and assert the ordering used it, with no module
 * mocking and no booted app. The route itself takes no arguments, so
 * `probeOverrideForTest` is what lets a route-level test do the same.
 *
 * In production the list is a list of one, so the probe cannot reorder anything
 * and is not run at all.
 */
export async function enrollmentPayload(opts?: {
  port?: number;
  ifaces?: NodeJS.Dict<os.NetworkInterfaceInfo[]>;
  probe?: () => Promise<string | null>;
}): Promise<{ urls: string[]; addresses: LanUrl[]; primary: string; widening: boolean }> {
  const override = probeOverrideForTest();
  let preferred: string | null = null;
  if (widensOrigin()) {
    const probe = opts?.probe ?? (override ? async () => override : probeDefaultRouteAddress);
    try { preferred = await probe(); } catch { preferred = null; }
  }
  return enrollmentServerUrls(opts?.port, opts?.ifaces, preferred);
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

/** True when a URL's host is this machine (never reachable from another host). */
export function isLoopbackOrigin(url: string | null | undefined): boolean {
  if (!url) return false;
  try {
    const h = new URL(url).hostname.toLowerCase().replace(/^\[|\]$/g, '');
    return h === '' || h === 'localhost' || h === '::1' || h.startsWith('127.');
  } catch {
    return false;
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
  // A LOOPBACK configured origin must not win in development. `run-windows.ps1`
  // pins VMR_PUBLIC_URL=http://localhost:3001 when unset (so installer origin
  // pinning is deterministic), which made every downloaded installer bake
  // `localhost` into the agent's config: a remote host then pointed at ITSELF
  // and could never enroll, while the console had been reached at a perfectly
  // good LAN address. Loopback is kept only as the last resort below, when this
  // host genuinely has no other address.
  if (configured && !isLoopbackOrigin(configured)) return configured;
  const p = port ?? backendPort();
  const host = (req.get('host') || '').split(':')[0].toLowerCase().replace(/^\[|\]$/g, '');
  const loopback = host === '' || host === 'localhost' || host === '127.0.0.1' || host === '::1' || host.startsWith('127.');
  if (!loopback && host) {
    const proto = req.protocol || 'http';
    return `${proto}://${host}:${p}`;
  }
  const lan = getLanUrls(p);
  // `getLanUrls().primary` already falls back to http://localhost:<port>, so an
  // address is returned unless the host truly has no LAN interface - in which
  // case an explicitly configured loopback origin is the better answer.
  if (lan.urls.length) return lan.primary;
  return configured ?? lan.primary;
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
