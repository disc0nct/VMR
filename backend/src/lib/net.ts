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
 * Configured public base URL for server-baked URLs (bundle links, install
 * scripts). VMR_PUBLIC_URL wins, SERVER_URL is the legacy alias. Must be an
 * absolute http(s) URL; anything else reads as unset (fail-open to the
 * historical Host/LAN behavior, never a garbage origin).
 */
export function configuredPublicUrl(): string | null {
  const raw = (process.env.VMR_PUBLIC_URL || process.env.SERVER_URL || '').trim().replace(/\/+$/, '');
  if (!raw) return null;
  try {
    const u = new URL(raw);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    return raw;
  } catch {
    return null;
  }
}

/**
 * Resolve the server base URL to bake into agent install scripts.
 * Precedence: explicit ?serverUrl= > configured VMR_PUBLIC_URL/SERVER_URL >
 * request Host (non-loopback only) > primary LAN URL. The Host header is
 * attacker-controlled, so deployments behind NAT/reverse-proxies set
 * VMR_PUBLIC_URL to pin bundle URLs baked into signed params; the loopback
 * fallback (LAN primary, never localhost) is unchanged when unset.
 */
export function resolveServerUrl(req: { protocol: string; get: (h: string) => string | undefined; query: any }, port?: number): string {
  const explicit = typeof req.query?.serverUrl === 'string' ? req.query.serverUrl.trim() : '';
  // S2: explicit ?serverUrl= is anonymous reflected input baked into scripts
  // executed as Administrator/root — honor it ONLY when it is a valid
  // absolute http(s) URL, otherwise fall through (never reflect garbage).
  if (explicit && !invalidServerUrl(explicit)) return explicit.replace(/\/$/, '');
  const configured = configuredPublicUrl();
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
