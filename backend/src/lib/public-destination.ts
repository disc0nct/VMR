import dnsPromises from 'node:dns/promises';
import net from 'node:net';
import tls from 'node:tls';
import { Agent, request as undiciRequest } from 'undici';

/**
 * ONE validated-public, IP-pinned dialer for every outbound integration
 * request. Replaces the previous resolve-then-fetch-by-name guard (BE-004).
 *
 * The defect had two halves and both are structural:
 *
 *  1. INCOMPLETE CLASSIFICATION. The old guard only knew `::1`, `::`,
 *     `fc00::/7` and `fe80::/10`, so an IPv4-mapped literal read as public:
 *     `http://[::ffff:169.254.169.254]/` (cloud metadata),
 *     `http://[::ffff:127.0.0.1]/` (loopback) and `http://[::ffff:10.0.0.1]/`
 *     (RFC1918) all passed. Address forms are normalized to bytes here, so
 *     every spelling of the same address classifies identically.
 *
 *  2. VALIDATE-THEN-DIAL-BY-NAME (DNS TOCTOU / rebinding). The guard resolved
 *     once, then `fetch()` resolved the hostname AGAIN and connected wherever
 *     it liked - a record that answered public at validation and loopback at
 *     dial reached an internal service carrying a valid HMAC and the finding
 *     payload. Here the FIRST public answer is pinned and the socket is
 *     connected to exactly that address, with the caller's hostname kept for
 *     the Host header and TLS SNI, and the kernel's reported peer address is
 *     re-checked before the response is handed back.
 *
 * Callers must go through `requestPinnedPublicUrl`. Nothing in the integration
 * egress path may call the global `fetch()` after a separate validation
 * lookup - that pairing is the bug, and the regression suite pins its absence.
 */

/** Matches the webhook URL shape cap enforced by the routes. */
const MAX_URL_LENGTH = 2048;

export interface DnsAnswer {
  address: string;
  family: number;
}

export type Resolver = (hostname: string, options: { all: true }) => Promise<DnsAnswer[]>;

export type PublicDestinationErrorCode =
  | 'SSRF_URL_INVALID'
  | 'SSRF_RESOLVE_FAILED'
  | 'SSRF_TARGET_NOT_PUBLIC'
  | 'SSRF_DIAL_ADDRESS_CHANGED'
  | 'SSRF_REDIRECT_BLOCKED'
  | 'SSRF_DIAL_FAILED';

/**
 * A refused outbound request. `status` is the HTTP status a route should use
 * when the refusal is the caller's fault (400) versus the server's own
 * inability to complete a validated dial (502).
 */
export class PublicDestinationError extends Error {
  readonly code: PublicDestinationErrorCode;
  readonly status: number;

  constructor(code: PublicDestinationErrorCode, message: string, status = 400) {
    super(message);
    this.name = 'PublicDestinationError';
    this.code = code;
    this.status = status;
  }
}

/** The validated, pinned connection target for one outbound request. */
export interface PublicDestination {
  /** Absolute request URL, unchanged - path/query/fragment are the caller's. */
  url: string;
  protocol: 'http:' | 'https:';
  /** The caller's hostname, without IPv6 brackets. Never an address. */
  hostname: string;
  /** The ONE address the socket may connect to. */
  address: string;
  family: 4 | 6;
  port: number;
  /** Authority to send as Host (includes a non-default port). */
  hostHeader: string;
  /** TLS server name / certificate name. Empty for an IP literal (RFC 6066). */
  servername: string;
}

export interface PinnedRequestInit {
  method?: string;
  headers?: Record<string, string>;
  body?: BodyInit | null;
  signal?: AbortSignal;
  /** Deadline used when the caller supplies no signal. */
  timeoutMs?: number;
  /** Test seam: deterministic answers instead of real DNS. */
  resolver?: Resolver;
  /** Test seam: the connection step. Never weakens address validation. */
  dialer?: DialerSeam;
}

export type ConnectFn = (
  destination: PublicDestination,
  init: PinnedRequestInit,
) => Promise<{ peerAddress: string; response: Response }>;

/**
 * Deterministic seam for the connection step. `connect` replaces the socket;
 * a bare object (no `connect`) simulates a dial - the pin is recorded in
 * `connectedAddresses` and the host is resolved a SECOND time to reproduce the
 * "later dial answer" a rebinding resolver would hand the dialer.
 */
export interface DialerSeam {
  connectedAddresses?: string[];
  connect?: ConnectFn;
}

let transportOverride: { resolver?: Resolver; connect?: ConnectFn } | null = null;

/**
 * Test-only escape hatch, in the same guarded shape as `__setAllowlistForTests`
 * in lib/msu-egress.ts: it throws outside vitest, so a running server can never
 * swap the transport. It replaces only the RESOLVER and the CONNECT step -
 * parsing and address classification always run, so no override can make a
 * private, loopback, link-local, unique-local or metadata target dialable.
 */
export function __setPinnedTransportForTests(override: { resolver?: Resolver; connect?: ConnectFn } | null): void {
  if (!process.env.VITEST) {
    throw new Error('__setPinnedTransportForTests is vitest-only (refusing to swap the pinned transport outside tests)');
  }
  transportOverride = override;
}

/**
 * Narrow read-only probe for callers that must prove a COMPLETE injected
 * transport is active. A partial seam would fall back to the real default for
 * the missing half, so it must not count as an injected transport.
 */
export function __hasPinnedTransportForTests(): boolean {
  return typeof transportOverride?.resolver === 'function' &&
    typeof transportOverride?.connect === 'function';
}

// --- address normalization -------------------------------------------------
//
// Everything below works on raw bytes rather than string prefixes, because the
// bypasses that matter are all spelling differences of one address.

/** Parse a dotted quad to 4 bytes. Rejects short/odd forms (fail closed). */
function parseIpv4Bytes(input: string): number[] | null {
  const parts = input.trim().split('.');
  if (parts.length !== 4) return null;
  const out: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const value = Number(part);
    if (value > 255) return null;
    out.push(value);
  }
  return out;
}

/**
 * Parse an IPv6 literal to its 16 bytes, accepting `::` compression, a
 * trailing embedded dotted quad, and a `%zone` suffix. Returns null for
 * anything that is not a well-formed literal.
 */
function parseIpv6Bytes(input: string): number[] | null {
  let text = input.trim().toLowerCase();
  const zone = text.indexOf('%');
  if (zone >= 0) text = text.slice(0, zone);
  if (text.startsWith('[') && text.endsWith(']')) text = text.slice(1, -1);
  if (!text.includes(':')) return null;
  const compress = text.indexOf('::');
  if (compress !== text.lastIndexOf('::')) return null;

  const parseGroups = (part: string): number[] | null => {
    if (part === '') return [];
    const chunks = part.split(':');
    const bytes: number[] = [];
    for (let i = 0; i < chunks.length; i++) {
      const chunk = chunks[i]!;
      if (chunk.includes('.')) {
        // An embedded IPv4 tail is only legal as the final chunk.
        if (i !== chunks.length - 1) return null;
        const v4 = parseIpv4Bytes(chunk);
        if (!v4) return null;
        bytes.push(...v4);
        continue;
      }
      if (!/^[0-9a-f]{1,4}$/.test(chunk)) return null;
      const value = parseInt(chunk, 16);
      bytes.push((value >> 8) & 0xff, value & 0xff);
    }
    return bytes;
  };

  const head = parseGroups(compress >= 0 ? text.slice(0, compress) : text);
  const tail = parseGroups(compress >= 0 ? text.slice(compress + 2) : '');
  if (!head || !tail) return null;
  if (compress < 0) return head.length === 16 ? head : null;
  // `::` must stand for at least one all-zero group.
  const fill = 16 - head.length - tail.length;
  if (fill < 1) return null;
  return [...head, ...new Array<number>(fill).fill(0), ...tail];
}

function isZero(bytes: number[], from: number, to: number): boolean {
  for (let i = from; i < to; i++) if (bytes[i] !== 0) return false;
  return true;
}

/** 10/8, 127/8, 169.254/16 (IMDS), 172.16/12, 192.168/16, 100.64/10, ... */
function isPrivateIpv4(bytes: number[]): boolean {
  const [a, b, c] = bytes;
  if (a === 0) return true; // 0.0.0.0/8 "this network" / unspecified
  if (a === 10) return true; // RFC1918
  if (a === 127) return true; // loopback
  if (a === 169 && b === 254) return true; // link-local, incl. 169.254.169.254 IMDS
  if (a === 172 && b >= 16 && b <= 31) return true; // RFC1918
  if (a === 192 && b === 168) return true; // RFC1918
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64/10
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true; // IETF + TEST-NET-1
  if (a === 192 && b === 88 && c === 99) return true; // 6to4 relay anycast
  if (a === 198 && (b === 18 || b === 19)) return true; // benchmarking
  if (a === 198 && b === 51 && c === 100) return true; // TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // TEST-NET-3
  if (a >= 224) return true; // multicast, reserved, broadcast
  return false;
}

function isPrivateIpv6(bytes: number[]): boolean {
  // IPv4-mapped ::ffff:a.b.c.d - the exact bypass the old classifier missed.
  if (isZero(bytes, 0, 10) && bytes[10] === 0xff && bytes[11] === 0xff) {
    return isPrivateIpv4(bytes.slice(12));
  }
  // IPv4-compatible ::a.b.c.d (deprecated) - classify the embedded address.
  if (isZero(bytes, 0, 12)) {
    // :: (unspecified) and ::1 (loopback) are covered by the v4 rules too,
    // but naming them keeps the intent readable.
    if (isZero(bytes, 12, 16)) return true;
    if (bytes[12] === 0 && bytes[13] === 0 && bytes[14] === 0 && bytes[15] === 1) return true;
    return isPrivateIpv4(bytes.slice(12));
  }
  // NAT64 well-known prefix 64:ff9b::/96 - a translator would happily route
  // an embedded loopback/RFC1918 address at us.
  if (isZero(bytes, 0, 1) && bytes[1] === 0x64 && bytes[2] === 0xff && bytes[3] === 0x9b && isZero(bytes, 4, 12)) {
    return isPrivateIpv4(bytes.slice(12));
  }
  // 6to4 2002::/16 - the embedded IPv4 sits in bytes 2..5.
  if (bytes[0] === 0x20 && bytes[1] === 0x02) return isPrivateIpv4(bytes.slice(2, 6));
  // Teredo 2001:0000::/32 - the client IPv4 is the last 4 bytes, inverted.
  if (bytes[0] === 0x20 && bytes[1] === 0x01 && bytes[2] === 0x00 && bytes[3] === 0x00) {
    return isPrivateIpv4([~bytes[12]! & 0xff, ~bytes[13]! & 0xff, ~bytes[14]! & 0xff, ~bytes[15]! & 0xff]);
  }
  if (bytes[0] === 0x01 && bytes[1] === 0x00 && isZero(bytes, 2, 8)) return true; // discard 100::/64
  if ((bytes[0] & 0xfe) === 0xfc) return true; // unique-local fc00::/7
  // All of fe00::/8 is non-global: fe80::/10 link-local, fec0::/10 deprecated
  // site-local, fe00-fe7f reserved. The old code let fe00-fe7f through.
  if (bytes[0] === 0xfe) return true;
  if (bytes[0] === 0xff) return true; // multicast
  if (bytes[0] === 0x20 && bytes[1] === 0x01) {
    if (bytes[2] === 0x0d && bytes[3] === 0xb8) return true; // 2001:db8::/32 documentation
    if (bytes[2] <= 0x01) return true; // 2001::/23 IETF protocol assignments
    if ((bytes[2] & 0xf0) === 0x10) return true; // 2001:10::/28 ORCHID
    if ((bytes[2] & 0xf0) === 0x20) return true; // 2001:20::/28 ORCHIDv2
    if (bytes[2] === 0x00 && bytes[3] === 0x02 && isZero(bytes, 4, 8)) return true; // 2001:2::/48 benchmarking
  }
  if (bytes[0] === 0x3f && (bytes[1] & 0xf0) === 0xf0) return true; // 3fff::/20 documentation (RFC 9637)
  if (bytes[0] === 0x5f && bytes[1] === 0x00) return true; // 5f00::/16 SRv6 SIDs (RFC 9602)
  return false;
}

/**
 * True when `input` is anything other than a routable public address.
 *
 * Fails closed on purpose: an address that cannot be parsed is NOT public, so
 * a resolver that hands back a malformed answer is refused rather than dialled.
 */
export function isPrivateAddress(input: unknown): boolean {
  if (typeof input !== 'string') return true;
  const v4 = parseIpv4Bytes(input);
  if (v4) return isPrivateIpv4(v4);
  const v6 = parseIpv6Bytes(input);
  if (v6) return isPrivateIpv6(v6);
  return true;
}

/**
 * Local mode deliberately admits only ordinary private/loopback targets. Cloud
 * metadata, link-local, unspecified, multicast and reserved addresses remain
 * forbidden even when an operator puts their origin on the local allowlist.
 */
function isLocalPrivateAddress(input: string): boolean {
  const v4 = parseIpv4Bytes(input);
  if (v4) {
    const [a, b] = v4;
    return a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
  }
  const v6 = parseIpv6Bytes(input);
  if (!v6) return false;
  if (isZero(v6, 0, 10) && v6[10] === 0xff && v6[11] === 0xff) {
    return isLocalPrivateAddress(v6.slice(12).join('.'));
  }
  if (isZero(v6, 0, 15) && v6[15] === 1) return true; // ::1
  return (v6[0] & 0xfe) === 0xfc; // fc00::/7 unique-local
}

/**
 * Canonical form for address comparison. An IPv4-mapped IPv6 literal and its
 * bare IPv4 twin are the SAME address and must compare equal - a dual-stack
 * socket on Windows reports `remoteAddress` as `::ffff:<ipv4>`, and treating
 * that as a mismatch would refuse every legitimate delivery.
 */
function canonicalAddress(input: unknown): string {
  if (typeof input !== 'string') return '';
  const v4 = parseIpv4Bytes(input);
  if (v4) return `4:${v4.join('.')}`;
  const v6 = parseIpv6Bytes(input);
  if (!v6) return '';
  if (isZero(v6, 0, 10) && v6[10] === 0xff && v6[11] === 0xff) return `4:${v6.slice(12).join('.')}`;
  if (isZero(v6, 0, 12)) return `4:${v6.slice(12).join('.')}`;
  return `6:${v6.join('.')}`;
}

// --- destination resolution ----------------------------------------------

const defaultResolver: Resolver = async (hostname, options) => {
  const answers = (await dnsPromises.lookup(hostname, { all: true, verbatim: true })) as unknown as DnsAnswer[];
  return Array.isArray(answers) ? answers : [];
};

function parseHttpUrl(raw: unknown): URL | null {
  if (typeof raw !== 'string') return null;
  const value = raw.trim();
  if (!value || value.length > MAX_URL_LENGTH) return null;
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    return null;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
  // Embedded credentials would be replayed as an Authorization header and are
  // a common way to make a URL mean something other than it looks like.
  if (parsed.username || parsed.password) return null;
  if (!parsed.hostname) return null;
  return parsed;
}

/** `URL.hostname` keeps IPv6 literals bracketed; the address does not. */
function hostOf(url: URL): string {
  return url.hostname.replace(/^\[/, '').replace(/\]$/, '');
}

/** A literal host needs no resolver round-trip: classify it as written. */
function literalAnswer(host: string): DnsAnswer | null {
  const v4 = parseIpv4Bytes(host);
  if (v4) return { address: host, family: 4 };
  const v6 = parseIpv6Bytes(host);
  if (v6) return { address: host, family: 6 };
  return null;
}

/** Trust the address bytes, never the resolver's claimed family. */
function normalizeAnswer(answer: unknown): DnsAnswer {
  const address = String((answer as any)?.address ?? '').trim();
  const v4 = parseIpv4Bytes(address);
  if (v4) return { address, family: 4 };
  const v6 = parseIpv6Bytes(address);
  if (v6) return { address, family: 6 };
  throw new PublicDestinationError('SSRF_TARGET_NOT_PUBLIC', 'resolver returned an address that is not an IP literal', 400);
}

/**
 * Resolve the target ONCE and pin the first answer.
 *
 * Every answer in the set must be admissible: a hostname with one public and
 * one private leg is refused whole in public mode, because the connection layer
 * is free to pick the private leg. Local mode admits public addresses and
 * ordinary private/loopback addresses, but never metadata, link-local,
 * unspecified, multicast or reserved space. The returned destination carries
 * the address the socket must use, plus the caller hostname for Host/SNI.
 *
 * Callers using `allowPrivate` must first enforce an exact-origin allowlist;
 * this resolver does not confer that authorization.
 */
export async function resolvePinnedDestination(
  raw: unknown,
  options: { resolver?: Resolver; allowPrivate?: boolean } = {},
): Promise<PublicDestination> {
  const url = parseHttpUrl(raw);
  if (!url) {
    throw new PublicDestinationError('SSRF_URL_INVALID', 'target must be an absolute http(s) URL of at most 2048 characters with no credentials', 400);
  }
  const hostname = hostOf(url);
  const literal = literalAnswer(hostname);
  let answers: DnsAnswer[];
  if (literal) {
    answers = [literal];
  } else {
    const resolver = options.resolver ?? defaultResolver;
    try {
      answers = await resolver(hostname, { all: true });
    } catch {
      throw new PublicDestinationError('SSRF_RESOLVE_FAILED', 'target host could not be resolved', 400);
    }
    if (!Array.isArray(answers) || answers.length === 0) {
      throw new PublicDestinationError('SSRF_RESOLVE_FAILED', 'target host did not resolve to any address', 400);
    }
  }

  const normalized = answers.map(normalizeAnswer);
  for (const answer of normalized) {
    const admissible = options.allowPrivate
      ? !isPrivateAddress(answer.address) || isLocalPrivateAddress(answer.address)
      : !isPrivateAddress(answer.address);
    if (!admissible) {
      throw new PublicDestinationError(
        'SSRF_TARGET_NOT_PUBLIC',
        options.allowPrivate
          ? 'local target resolves to a metadata, link-local, unspecified, multicast or otherwise unsafe address'
          : 'target resolves to a private, loopback, link-local, unique-local, reserved or metadata address',
        400,
      );
    }
  }

  const pinned = normalized[0]!;
  const isHttps = url.protocol === 'https:';
  return {
    url: url.toString(),
    protocol: isHttps ? 'https:' : 'http:',
    hostname,
    address: pinned.address,
    family: pinned.family === 6 ? 6 : 4,
    port: url.port ? Number(url.port) : isHttps ? 443 : 80,
    hostHeader: url.host,
    // RFC 6066 forbids an IP literal as SNI; an empty servername makes the
    // TLS layer skip SNI and validate against the address instead.
    servername: literal ? '' : hostname,
  };
}

/** Resolve and pin a destination that is public in every DNS answer. */
export async function resolvePublicDestination(
  raw: unknown,
  options: { resolver?: Resolver } = {},
): Promise<PublicDestination> {
  return resolvePinnedDestination(raw, { resolver: options.resolver });
}

/**
 * The URL guard used at registration/probe time. Answers a boolean and never
 * throws, so a caller cannot mistake an exception for a public target.
 *
 * A BOOLEAN IS NOT ENOUGH, and the reason is the whole point of this revision. The previous form
 * caught EVERY throw and answered `true`, so a DNS timeout - a failure to determine anything - was
 * reported to the operator as "url resolves to a private/loopback/link-local target". That is a
 * confident SECURITY VERDICT about a check that never ran, and it is wrong in the direction that
 * costs the most: a transient resolver fault tells an operator their webhook host is on a private
 * network, when the truth is that the lookup did not complete.
 *
 * `PublicDestinationError` already carries the distinction in its `code`, and the `status` it
 * exposes says whether the refusal is the caller's fault (400) or the server's own inability to
 * complete a validated dial (502). So the answer is no longer a bare boolean:
 *
 *  - `SSRF_TARGET_NOT_PUBLIC`, `SSRF_URL_INVALID` - the guard actually ran and the target really is
 *    refused. `private: true`, and the caller may say so.
 *  - `SSRF_RESOLVE_FAILED`, `SSRF_DIAL_FAILED`, `SSRF_DIAL_ADDRESS_CHANGED`,
 *    `SSRF_REDIRECT_BLOCKED` - the guard could NOT
 *    reach a verdict. `private: false`, because nothing was proved, and `error` is returned so the
 *    caller can report "could not verify" rather than "blocked as private".
 *
 * Returning `private: false` for an undetermined target is safe in the direction that matters: the
 * caller still gets `error` set and the request is still refused - the boolean alone is never
 * sufficient to admit a request.
 */
export async function inspectPublicTarget(
  raw: string,
  options: { resolver?: Resolver } = {},
): Promise<{ private: boolean; error?: PublicDestinationError }> {
  try {
    await resolvePublicDestination(raw, { resolver: options.resolver ?? transportOverride?.resolver });
    return { private: false };
  } catch (e) {
    if (e instanceof PublicDestinationError) {
      // The check RAN. Only an actual private/invalid verdict may be reported as private.
      if (e.code === 'SSRF_TARGET_NOT_PUBLIC' || e.code === 'SSRF_URL_INVALID') {
        return { private: true, error: e };
      }
      return { private: false, error: e };
    }
    // An untyped throw is still not a verdict about the target. Fail closed on the REQUEST by
    // returning the error, and refuse to claim the target was proved private.
    return { private: false, error: new PublicDestinationError('SSRF_RESOLVE_FAILED', String((e as Error)?.message || e), 502) };
  }
}

/**
 * Boolean form, for callers that only need "did the guard prove this is not a public target?".
 *
 * `true` now means ONLY "the guard ran and refused it as private or invalid". A resolve or dial
 * failure answers `false` - the target was never shown to be private - and callers that report a
 * reason to an operator should prefer `inspectPublicTarget`, which returns the typed error.
 */
export async function isPrivateTarget(raw: string, options: { resolver?: Resolver } = {}): Promise<boolean> {
  return (await inspectPublicTarget(raw, options)).private;
}

// --- the pinned dial ------------------------------------------------------

/**
 * The socket-level pin. `net.connect`/`tls.connect` resolve the caller's
 * hostname through this closure and are only ever handed the one validated
 * address, so no second lookup can redirect the connection. The TLS
 * `servername` and the HTTP Host header are untouched, so certificates and
 * virtual hosting still see the hostname the caller asked for.
 */
export function pinnedLookupFor(destination: PublicDestination) {
  return function pinnedLookup(hostname: string, options: any, callback?: any): void {
    const done = typeof options === 'function' ? options : callback;
    if (typeof done !== 'function') return;
    if (options && typeof options === 'object' && options.all) {
      done(null, [{ address: destination.address, family: destination.family }]);
      return;
    }
    done(null, destination.address, destination.family);
  };
}

function toHeaders(headers: unknown): Headers {
  const out = new Headers();
  for (const [key, value] of Object.entries((headers ?? {}) as Record<string, unknown>)) {
    if (typeof value === 'string') out.set(key, value);
    else if (Array.isArray(value)) out.set(key, value.map(String).join(', '));
  }
  return out;
}

function toResponse(statusCode: unknown, headers: unknown, body: Buffer): Response {
  const status = typeof statusCode === 'number' && statusCode >= 200 && statusCode <= 599 ? statusCode : 502;
  const out = toHeaders(headers);
  // A body is illegal on these statuses; undici hands us an empty buffer.
  const nullBody = status === 204 || status === 205 || status === 304;
  return new Response(nullBody ? null : new Uint8Array(body), { status, headers: out });
}

/**
 * The exact options handed to `net.connect` / `tls.connect`.
 *
 * `host` stays the caller's NAME so the Host header and TLS SNI are unchanged;
 * `lookup` is the pin, and it is the ONLY resolution path Node has. Exported so
 * the TLS branch is assertable without opening a socket to a real service.
 */
export function pinnedConnectOptions(destination: PublicDestination, params: { hostname: string; protocol: string; port: string | number; localAddress?: string | null }) {
  const secure = params.protocol === 'https:';
  const options: Record<string, unknown> = {
    host: params.hostname || destination.hostname,
    port: Number(params.port) || destination.port || (secure ? 443 : 80),
    lookup: pinnedLookupFor(destination),
    // The pin already names ONE address, so happy-eyeballs across families has
    // nothing to choose between - and on Windows it leaves the outer socket
    // without a readable peer address, which is what the re-check reads.
    autoSelectFamily: false,
  };
  if (params.localAddress) options.localAddress = params.localAddress;
  if (secure) {
    // RFC 6066 forbids an IP literal as SNI; an empty servername makes the TLS
    // layer skip SNI and validate the certificate against the address instead.
    if (destination.servername) options.servername = destination.servername;
    // http/1.1 only: undici picks its H2 handler off `socket.alpnProtocol`, and
    // a webhook endpoint has no use for HTTP/2 here.
    options.ALPNProtocols = ['http/1.1'];
    options.highWaterMark = 65536;
  }
  return options;
}

/**
 * undici's connector, pinned.
 *
 * undici calls `connect(params, callback)`, so the socket is ours from the
 * first line: we attach the peer listeners before the connection completes and
 * hand the same socket to undici. No session resumption and no pooling - each
 * request is one fresh, single-address connection, so a socket opened for one
 * target can never be reused for another.
 */
function pinnedConnector(destination: PublicDestination, onSocket: (socket: net.Socket) => void) {
  // undici's connector signature: (params, callback) => socket, where the
  // callback is ([null, socket] | [error, null]).
  return function connect(params: any, callback: (...args: any[]) => void): net.Socket {
    const secure = params.protocol === 'https:';
    const options = pinnedConnectOptions(destination, params);
    const socket = (secure ? tls.connect(options as any) : net.connect(options as any)) as net.Socket;
    onSocket(socket);
    socket.setNoDelay(true);
    const settle = (err: Error | null) => {
      if (!callback) return;
      const done = callback;
      callback = () => {};
      if (err) done(err, null);
      else done(null, socket);
    };
    socket.once(secure ? 'secureConnect' : 'connect', () => settle(null));
    socket.once('error', (err: Error) => settle(err));
    return socket;
  };
}

/**
 * The real dial: one socket, to the pinned address, peer address re-checked.
 *
 * Exported so the mechanism itself (pinned lookup -> socket -> peer check ->
 * Response) is regression-testable against a loopback fixture without a test
 * having to weaken address classification. `requestPinnedPublicUrl` is the
 * entry point every caller should use; this is its connection half.
 */
export async function dialPinnedDestination(destination: PublicDestination, init: PinnedRequestInit = {}): Promise<Response> {
  const timeoutMs = init.timeoutMs ?? 5000;
  // The socket is captured so the peer can be re-checked AFTER the exchange:
  // on Windows the remote address is not readable inside the 'connect' handler,
  // and the answer that matters is the one the socket actually ended up on.
  let peer: net.Socket | null = null;
  // A private Agent per request means nothing is pooled across requests.
  const agent = new Agent({
    connect: pinnedConnector(destination, (socket) => {
      peer = socket;
    }),
  });
  try {
    const result = await undiciRequest(destination.url, {
      dispatcher: agent,
      method: String(init.method || 'GET').toUpperCase(),
      headers: init.headers,
      body: init.body ?? undefined,
      signal: init.signal ?? AbortSignal.timeout(timeoutMs),
      // Redirects are NEVER followed: the Location target is not re-resolved,
      // and following it would exfiltrate the payload plus a valid HMAC.
      maxRedirections: 0,
      // No throwOnError: undici v8 rejects the value `false` outright, and the
      // default already returns 4xx/5xx as a response instead of throwing.
    } as any);
    const bytes = Buffer.from(await result.body.arrayBuffer());
    assertPeerAddress(destination, (peer as net.Socket | null)?.remoteAddress);
    return toResponse(result.statusCode, result.headers, bytes);
  } catch (err) {
    if (err instanceof PublicDestinationError) throw err;
    throw new PublicDestinationError('SSRF_DIAL_FAILED', 'pinned request to the validated address failed', 502);
  } finally {
    try {
      await agent.destroy();
    } catch {
      /* socket already torn down */
    }
  }
}

// --- pinned streaming dial --------------------------------------------------

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

function responseStatus(statusCode: unknown): number {
  return typeof statusCode === 'number' && statusCode >= 200 && statusCode <= 599 ? statusCode : 502;
}

function assertNoRedirect(response: Response): void {
  if (!REDIRECT_STATUSES.has(response.status)) return;
  void response.body?.cancel().catch(() => undefined);
  throw new PublicDestinationError('SSRF_REDIRECT_BLOCKED', 'redirects are not permitted on a pinned request', 502);
}

function streamingSignal(init: PinnedRequestInit, consumer: AbortSignal): AbortSignal {
  const timeout = AbortSignal.timeout(init.timeoutMs ?? 5_000);
  return init.signal ? AbortSignal.any([init.signal, timeout, consumer]) : AbortSignal.any([timeout, consumer]);
}

function resolutionAbortError(signal: AbortSignal): PublicDestinationError {
  return new PublicDestinationError(
    'SSRF_DIAL_FAILED',
    signal.reason?.name === 'TimeoutError'
      ? 'pinned request timed out during DNS resolution'
      : 'pinned request was aborted during DNS resolution',
    502,
  );
}

/** Resolve without letting a stalled DNS lookup outlive the request deadline. */
async function awaitResolution<T>(operation: () => Promise<T>, signal: AbortSignal): Promise<T> {
  if (signal.aborted) throw resolutionAbortError(signal);
  let onAbort: () => void = () => undefined;
  const aborted = new Promise<never>((_resolve, reject) => {
    onAbort = () => reject(resolutionAbortError(signal));
    signal.addEventListener('abort', onAbort, { once: true });
  });
  try {
    return await Promise.race([operation(), aborted]);
  } finally {
    signal.removeEventListener('abort', onAbort);
  }
}

/**
 * Make a seam-supplied web Response obey the same disconnect contract as the
 * real undici body. Cancelling the returned body aborts the request signal and
 * cancels the source; an aborted signal errors the body instead of leaving a
 * consumer waiting forever.
 */
function abortableResponse(response: Response, signal: AbortSignal, onDisconnect: () => void): Response {
  assertNoRedirect(response);
  if (!response.body) return response;

  const reader = response.body.getReader();
  let controller: ReadableStreamDefaultController<Uint8Array>;
  let settled = false;
  let cancellation: Promise<void> | undefined;
  const cancelSource = (reason?: unknown): Promise<void> => {
    cancellation ??= reader.cancel(reason).then(
      () => undefined,
      () => undefined,
    );
    return cancellation;
  };
  const cleanup = () => signal.removeEventListener('abort', onAbort);
  const onAbort = () => {
    if (settled) return;
    settled = true;
    cleanup();
    void cancelSource(signal.reason);
    try {
      controller.error(signal.reason ?? new PublicDestinationError('SSRF_DIAL_FAILED', 'pinned stream aborted', 502));
    } catch {
      /* consumer already closed */
    }
  };

  const body = new ReadableStream<Uint8Array>({
    start(streamController) {
      controller = streamController;
      if (signal.aborted) onAbort();
      else signal.addEventListener('abort', onAbort, { once: true });
    },
    async pull(streamController) {
      if (settled) return;
      try {
        const next = await reader.read();
        if (settled) return;
        if (next.done) {
          settled = true;
          cleanup();
          streamController.close();
          return;
        }
        streamController.enqueue(next.value);
      } catch (error) {
        if (settled) return;
        settled = true;
        cleanup();
        streamController.error(error);
      }
    },
    async cancel(reason) {
      if (!settled) {
        settled = true;
        cleanup();
      }
      onDisconnect();
      await cancelSource(reason);
    },
  });

  return new Response(body, {
    status: response.status,
    statusText: response.statusText,
    headers: response.headers,
  });
}

/**
 * The real streaming dial: one pinned socket, no pool reuse, no redirects, and
 * a web-standard body. The Agent stays alive until the consumer drains or
 * cancels the body; destroying it at header time would truncate every LLM
 * stream. The peer is checked at headers and again when the body completes.
 */
export async function dialPinnedDestinationStream(
  destination: PublicDestination,
  init: PinnedRequestInit = {},
): Promise<Response> {
  const consumer = new AbortController();
  const signal = streamingSignal(init, consumer.signal);
  let peer: net.Socket | null = null;
  const agent = new Agent({
    connect: pinnedConnector(destination, (socket) => {
      peer = socket;
    }),
  });
  const onAbort = () => {
    void agent.destroy().catch(() => undefined);
  };
  signal.addEventListener('abort', onAbort, { once: true });

  let result: Awaited<ReturnType<typeof undiciRequest>>;
  try {
    result = await undiciRequest(destination.url, {
      dispatcher: agent,
      method: String(init.method || 'GET').toUpperCase(),
      headers: init.headers,
      body: init.body ?? undefined,
      signal,
      maxRedirections: 0,
      redirect: 'error',
    } as any);
  } catch (error) {
    signal.removeEventListener('abort', onAbort);
    await agent.destroy().catch(() => undefined);
    if (error instanceof PublicDestinationError) throw error;
    throw new PublicDestinationError('SSRF_DIAL_FAILED', 'pinned streaming request to the validated address failed', 502);
  }

  try {
    assertNoRedirect(new Response(null, { status: responseStatus(result.statusCode), headers: toHeaders(result.headers) }));
  } catch (error) {
    signal.removeEventListener('abort', onAbort);
    await agent.destroy().catch(() => undefined);
    throw error;
  }
  try {
    assertPeerAddress(destination, (peer as net.Socket | null)?.remoteAddress);
  } catch (error) {
    signal.removeEventListener('abort', onAbort);
    await agent.destroy().catch(() => undefined);
    throw error;
  }

  const status = responseStatus(result.statusCode);
  const headers = toHeaders(result.headers);
  if (!result.body || status === 204 || status === 205 || status === 304) {
    signal.removeEventListener('abort', onAbort);
    await agent.destroy().catch(() => undefined);
    return new Response(null, { status, headers });
  }

  const iterator = (result.body as unknown as AsyncIterable<Uint8Array>)[Symbol.asyncIterator]();
  let settled = false;
  const cleanup = async () => {
    signal.removeEventListener('abort', onAbort);
    await agent.destroy().catch(() => undefined);
  };
  const body = new ReadableStream<Uint8Array>({
    async pull(controller) {
      if (settled) return;
      try {
        const next = await iterator.next();
        if (settled) return;
        if (next.done) {
          assertPeerAddress(destination, (peer as net.Socket | null)?.remoteAddress);
          settled = true;
          controller.close();
          await cleanup();
          return;
        }
        controller.enqueue(next.value);
      } catch (error) {
        if (settled) return;
        settled = true;
        controller.error(
          error instanceof PublicDestinationError
            ? error
            : new PublicDestinationError('SSRF_DIAL_FAILED', 'pinned response stream failed', 502),
        );
        await cleanup();
      }
    },
    async cancel() {
      if (settled) return;
      settled = true;
      consumer.abort();
      try {
        await iterator.return?.();
      } catch {
        /* source already closed */
      }
      await cleanup();
    },
  });

  return new Response(body, { status, headers });
}

async function requestPinnedUrlStream(
  target: string,
  init: PinnedRequestInit,
  allowPrivate: boolean,
): Promise<Response> {
  const consumer = new AbortController();
  const signal = streamingSignal(init, consumer.signal);
  const resolver = init.resolver ?? transportOverride?.resolver;
  const destination = await awaitResolution(
    () => resolvePinnedDestination(target, { resolver, allowPrivate }),
    signal,
  );
  const connect = init.dialer?.connect ?? transportOverride?.connect;
  init.dialer?.connectedAddresses?.push(destination.address);

  if (connect) {
    const dialed = await connect(destination, { ...init, resolver: undefined, signal });
    try {
      assertPeerAddress(destination, dialed.peerAddress);
      return abortableResponse(dialed.response, signal, () => consumer.abort());
    } catch (error) {
      consumer.abort();
      await dialed.response.body?.cancel().catch(() => undefined);
      throw error;
    }
  }

  if (init.dialer) {
    const later = await awaitResolution(
      () => (resolver ?? defaultResolver)(destination.hostname, { all: true }),
      signal,
    );
    assertPeerAddress(destination, later?.[0]?.address);
    return new Response('', { status: 200 });
  }

  return dialPinnedDestinationStream(destination, { ...init, signal });
}

/** Public-only streaming sibling of `requestPinnedPublicUrl`. */
export async function requestPinnedPublicUrlStream(
  target: string,
  init: PinnedRequestInit = {},
): Promise<Response> {
  return requestPinnedUrlStream(target, init, false);
}

/**
 * Streaming local dial. The caller MUST first enforce an exact-origin operator
 * allowlist; this function only pins and re-checks the address for that origin.
 */
export async function requestPinnedLocalUrlStream(
  target: string,
  init: PinnedRequestInit = {},
): Promise<Response> {
  return requestPinnedUrlStream(target, init, true);
}

/**
 * The kernel's own answer must be the address we validated.
 *
 * Strict whenever the runtime exposes a peer address. Node on Windows leaves
 * `socket.remoteAddress` unreadable on a socket handed to a third-party
 * dispatcher, and refusing on an unobservable peer would break every legitimate
 * delivery while adding no protection: the pin is installed as the ONLY
 * resolution path Node has, so there is no other address this socket can be on.
 * An OBSERVED address that is not the pin is always refused - that is the
 * rebinding case, and it is what the `dialer` seam reports deterministically.
 */
function assertPeerAddress(destination: PublicDestination, peerAddress: unknown): void {
  const peer = canonicalAddress(peerAddress);
  if (!peer) return; // not observable on this runtime - see above
  if (peer !== canonicalAddress(destination.address)) {
    throw new PublicDestinationError(
      'SSRF_DIAL_ADDRESS_CHANGED',
      'connected peer address differs from the validated public address; request refused',
      502,
    );
  }
}

/**
 * The one outbound integration request path: validate, pin, dial the pin,
 * re-check the peer, and report the response.
 *
 * Refusals happen BEFORE a socket is opened for private, loopback, link-local,
 * unique-local, reserved, metadata, mixed-answer and malformed targets. A
 * rebound dial is refused after the pinned socket and reported with a stable
 * `code`, so a caller is never told a delivery succeeded that did not happen.
 */
export async function requestPinnedPublicUrl(target: string, init: PinnedRequestInit = {}): Promise<Response> {
  const resolver = init.resolver ?? transportOverride?.resolver;
  const destination = await resolvePublicDestination(target, { resolver });
  const connect = init.dialer?.connect ?? transportOverride?.connect;

  // The address handed to the socket layer is recorded here, once, so a test
  // can assert the pin was what got dialled.
  init.dialer?.connectedAddresses?.push(destination.address);

  if (connect) {
    const dialed = await connect(destination, { ...init, resolver: undefined });
    assertPeerAddress(destination, dialed.peerAddress);
    return dialed.response;
  }

  if (init.dialer) {
    // Simulated dial (the deterministic rebinding seam): the socket IS the
    // pin, so the only remaining failure mode is the resolver handing the
    // dialer a different answer than the one that was validated. Ask for it
    // and refuse any change.
    const later = await (resolver ?? defaultResolver)(destination.hostname, { all: true });
    assertPeerAddress(destination, later?.[0]?.address);
    return new Response('', { status: 200 });
  }

  return dialPinnedDestination(destination, init);
}
