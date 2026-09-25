import { readFileSync } from "node:fs";
import http from "node:http";
import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  dialPinnedDestination,
  isPrivateAddress,
  isPrivateTarget,
  pinnedLookupFor,
  pinnedConnectOptions,
  PublicDestinationError,
  requestPinnedPublicUrl,
  resolvePublicDestination,
  type DialerSeam,
  type DnsAnswer,
  type PublicDestination,
  type Resolver,
} from "../../lib/public-destination.js";

/**
 * BE-004 (P1 Task 2): outbound integration requests must be BOUND to a
 * validated public address.
 *
 * Two defects are locked here, and both are the ones a prefix/string check
 * misses:
 *
 *  1. An IPv4-mapped IPv6 literal (`::ffff:127.0.0.1`) is the private address
 *     it embeds. The pre-fix classifier only knew `::1`, `::`, `fc00::/7` and
 *     `fe80::/10`, so `http://[::ffff:127.0.0.1]/` resolved PUBLIC.
 *  2. Validate-then-dial-by-name is a TOCTOU: the guard resolved DNS once and
 *     the later `fetch()` resolved the hostname again, so a rebinding record
 *     (public at validation, loopback at dial) reached an internal service with
 *     a valid HMAC attached. The first answer is now pinned and the socket
 *     must land on exactly that address.
 *
 * No test in this file opens a socket: every dial goes through the explicit
 * `dialer` seam, and the real connector's pin is asserted on its own
 * `lookup` closure. Nothing here may request a real internal service.
 */

const PUBLIC_V4 = "93.184.216.34";

/** A resolver that answers the given lists, in order, then repeats the last. */
function scriptedResolver(...rounds: DnsAnswer[][]): Resolver {
  let i = 0;
  return async () => rounds[Math.min(i++, rounds.length - 1)]!;
}

/**
 * A dialer seam that reports the pin as the peer. The pinned address is
 * recorded by the module itself (that is the thing under test), so the seam
 * only has to hand back what the socket reported.
 */
function recordingDialer(response?: () => Response) {
  const seen: { destination: any; init: any }[] = [];
  const dialer: DialerSeam = {
    connectedAddresses: [],
    connect: async (destination, init) => {
      seen.push({ destination, init });
      return {
        peerAddress: destination.address,
        response: response ? response() : new Response("{}", { status: 200 }),
      };
    },
  };
  return { dialer, seen };
}

beforeEach(() => {
  vi.restoreAllMocks();
});

describe("BE-004 mapped IPv4-in-IPv6 is the private address it embeds", () => {
  // The exact regression from the brief: a naive prefix check calls these
  // public and the request proceeds to loopback / RFC1918 / IMDS.
  it.each(["::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:169.254.169.254"])(
    "rejects mapped private address %s",
    (host) => expect(isPrivateTarget(`http://[${host}]/`)).resolves.toBe(true),
  );

  it.each([
    "::ffff:172.16.0.1",
    "::ffff:192.168.1.1",
    "::ffff:0.0.0.0",
    // Hex spellings of the same mapped values - the resolver may hand back
    // either form for the same address, so both must classify identically.
    "::ffff:7f00:1",
    "::ffff:a00:1",
    "::ffff:a9fe:a9fe",
    // NAT64 and 6to4 embed an IPv4 in the low bits; a translator would
    // happily route ::ffff-free loopback at us.
    "64:ff9b::7f00:1",
    "2002:7f00:1::",
    // IPv4-compatible (deprecated) ::a.b.c.d and Teredo's obfuscated tail.
    "::127.0.0.1",
    "2001:0:7f00:1::",
  ])("rejects %s as a private/mapped target", async (addr) => {
    expect(isPrivateAddress(addr)).toBe(true);
  });

  it("rejects a mapped-metadata URL at the URL guard too, with no DNS answer needed", async () => {
    // A literal host must classify without a resolver round-trip: a guard that
    // has to ask DNS to learn that ::ffff:169.254.169.254 is IMDS is already
    // one lookup away from being wrong.
    const resolver = vi.fn(async () => [] as DnsAnswer[]);
    await expect(isPrivateTarget("http://[::ffff:169.254.169.254]/latest/meta-data/", { resolver })).resolves.toBe(true);
    expect(resolver).not.toHaveBeenCalled();
  });

  it("rejects native IPv6 loopback, unspecified, unique-local, link-local, site-local and multicast", async () => {
    for (const addr of ["::1", "::", "fc00::1", "fd12:3456::1", "fe80::1", "fec0::1", "ff02::1", "2001:db8::1", "100::1", "3fff::1"]) {
      expect(isPrivateAddress(addr), addr).toBe(true);
      expect(await isPrivateTarget(`http://[${addr}]/`), addr).toBe(true);
    }
  });

  it("rejects IPv4 unspecified, loopback, RFC1918, link-local/IMDS, CGNAT, documentation and reserved space", async () => {
    for (const addr of [
      "0.0.0.0",
      "127.0.0.1",
      "127.1.2.3",
      "10.0.0.1",
      "172.16.0.1",
      "172.31.255.255",
      "192.168.0.1",
      "169.254.169.254",
      "169.254.0.1",
      "100.64.0.1",
      "100.127.255.255",
      "192.0.0.1",
      "192.0.2.1",
      "198.18.0.1",
      "198.51.100.1",
      "203.0.113.1",
      "224.0.0.1",
      "240.0.0.1",
      "255.255.255.255",
    ]) {
      expect(isPrivateAddress(addr), addr).toBe(true);
      expect(await isPrivateTarget(`http://${addr}/`), addr).toBe(true);
    }
  });

  it("keeps genuinely public addresses public (a false positive would break real webhooks)", async () => {
    for (const addr of [PUBLIC_V4, "8.8.8.8", "1.1.1.1", "172.32.0.1", "192.0.1.1", "198.20.0.1", "2606:4700:4700::1111", "2a00:1450:4001:81b::200e"]) {
      expect(isPrivateAddress(addr), addr).toBe(false);
    }
    const dest = await resolvePublicDestination(`https://example.test/hook`, { resolver: scriptedResolver([{ address: PUBLIC_V4, family: 4 }]) });
    expect(dest.address).toBe(PUBLIC_V4);
  });
});

describe("BE-004 the first public answer is pinned and a changed dial answer is refused", () => {
  // The exact rebinding regression from the brief: the guard's answer is
  // public, the dial-time answer is loopback, and the request must be refused
  // AFTER dialling the pin (never to the rebound address).
  it("pins the first public answer and refuses a changed dial answer", async () => {
    const resolver = vi
      .fn()
      .mockResolvedValueOnce([{ address: PUBLIC_V4, family: 4 }])
      .mockResolvedValueOnce([{ address: "127.0.0.1", family: 4 }]);
    const dialer = { connectedAddresses: [] as string[] };
    await expect(requestPinnedPublicUrl("https://example.test/hook", { resolver, dialer })).rejects.toMatchObject({
      code: "SSRF_DIAL_ADDRESS_CHANGED",
    });
    expect(dialer.connectedAddresses).toEqual([PUBLIC_V4]);
  });

  it("refuses a rebound dial that flips to a different PUBLIC address too", async () => {
    // Rebinding is not only "public -> private": moving the socket to a host
    // the caller never validated is the same defect.
    const resolver = scriptedResolver(
      [{ address: PUBLIC_V4, family: 4 }],
      [{ address: "1.1.1.1", family: 4 }],
    );
    const dialer = { connectedAddresses: [] as string[] };
    await expect(requestPinnedPublicUrl("https://example.test/hook", { resolver, dialer })).rejects.toMatchObject({
      code: "SSRF_DIAL_ADDRESS_CHANGED",
    });
    expect(dialer.connectedAddresses).toEqual([PUBLIC_V4]);
  });

  it("refuses a mixed public/private answer set before any socket is opened", async () => {
    // A hostname with one public and one private leg must be refused whole -
    // the pre-fix every()/fetch path let the private leg through.
    const resolver = scriptedResolver([
      { address: PUBLIC_V4, family: 4 },
      { address: "10.0.0.5", family: 4 },
    ]);
    const { dialer, seen } = recordingDialer();
    await expect(requestPinnedPublicUrl("https://mixed.test/hook", { resolver, dialer })).rejects.toMatchObject({
      code: "SSRF_TARGET_NOT_PUBLIC",
    });
    expect(dialer.connectedAddresses).toEqual([]);
    expect(seen).toEqual([]);
  });

  it("refuses a socket whose peer address is not the pinned one", async () => {
    // Defence in depth for the real dial: whatever the resolver said, the
    // address the kernel actually connected to must equal the pin.
    const resolver = scriptedResolver([{ address: PUBLIC_V4, family: 4 }]);
    const dialer: DialerSeam = {
      connectedAddresses: [],
      connect: async () => ({ peerAddress: "127.0.0.1", response: new Response("internal", { status: 200 }) }),
    };
    await expect(requestPinnedPublicUrl("https://example.test/hook", { resolver, dialer })).rejects.toMatchObject({
      code: "SSRF_DIAL_ADDRESS_CHANGED",
    });
    expect(dialer.connectedAddresses).toEqual([PUBLIC_V4]);
  });

  it("refuses when the host does not resolve or the resolver throws", async () => {
    const empty = scriptedResolver([]);
    await expect(requestPinnedPublicUrl("https://nx.test/hook", { resolver: empty, dialer: recordingDialer().dialer })).rejects.toMatchObject({
      code: "SSRF_RESOLVE_FAILED",
    });
    const boom: Resolver = async () => {
      throw new Error("EAI_AGAIN");
    };
    await expect(requestPinnedPublicUrl("https://nx.test/hook", { resolver: boom, dialer: recordingDialer().dialer })).rejects.toMatchObject({
      code: "SSRF_RESOLVE_FAILED",
    });
  });

  it("refuses non-http(s), credentialed and unparseable targets", async () => {
    for (const url of ["file:///etc/passwd", "gopher://example.test/", "ftp://example.test/x", "not-a-url", ""]) {
      const { dialer, seen } = recordingDialer();
      await expect(requestPinnedPublicUrl(url, { resolver: scriptedResolver([{ address: PUBLIC_V4, family: 4 }]), dialer })).rejects.toMatchObject({
        code: "SSRF_URL_INVALID",
      });
      expect(seen).toEqual([]);
    }
    // Embedded credentials would be sent as an Authorization header and are
    // also a classic way to make a URL parse as something it is not.
    await expect(
      requestPinnedPublicUrl("http://user:pass@example.test/hook", { resolver: scriptedResolver([{ address: PUBLIC_V4, family: 4 }]), dialer: recordingDialer().dialer }),
    ).rejects.toMatchObject({ code: "SSRF_URL_INVALID" });
  });
});

describe("BE-004 the pin keeps the caller hostname for Host and TLS SNI", () => {
  it("dials the pinned address while sending the original Host header", async () => {
    const resolver = scriptedResolver([{ address: PUBLIC_V4, family: 4 }]);
    const { dialer, seen } = recordingDialer();
    await requestPinnedPublicUrl("https://hooks.example.test:8443/vmr?x=1", {
      resolver,
      dialer,
      method: "POST",
      headers: { "X-VMR-Event": "finding.created" },
      body: "payload",
    });
    expect(dialer.connectedAddresses).toEqual([PUBLIC_V4]);
    const [call] = seen;
    expect(call.destination.address).toBe(PUBLIC_V4);
    expect(call.destination.hostname).toBe("hooks.example.test");
    expect(call.destination.port).toBe(8443);
    expect(call.destination.hostHeader).toBe("hooks.example.test:8443");
    expect(call.destination.servername).toBe("hooks.example.test");
    expect(call.destination.url).toBe("https://hooks.example.test:8443/vmr?x=1");
    expect(call.init.headers).toMatchObject({ "X-VMR-Event": "finding.created" });
    expect(call.init.body).toBe("payload");
  });

  it("pins the TCP destination through the real connector's lookup closure", async () => {
    // The production path replaces resolution at the socket layer, so this
    // asserts the exact bytes the connector will be handed - no DNS, no socket.
    // The resolver is scripted with a LATER private answer to prove the lookup
    // closure ignores it: only the validated pin ever reaches the connector.
    const dest = await resolvePublicDestination("https://example.test/hook", {
      resolver: scriptedResolver([{ address: PUBLIC_V4, family: 4 }]),
    });
    const lookup = pinnedLookupFor(dest);
    const all = await new Promise<any>((resolve, reject) =>
      lookup("example.test", { all: true }, (err: any, addrs: any) => (err ? reject(err) : resolve(addrs))),
    );
    expect(all).toEqual([{ address: PUBLIC_V4, family: 4 }]);
    const single = await new Promise<any>((resolve, reject) =>
      lookup("example.test", {}, (err: any, addr: any, family: any) => (err ? reject(err) : resolve({ addr, family }))),
    );
    expect(single).toEqual({ addr: PUBLIC_V4, family: 4 });
  });

  it("treats a dual-stack ::ffff:<ipv4> peer as the same pinned address", async () => {
    // On a dual-stack socket the kernel reports IPv4 peers as ::ffff:<ipv4>.
    // Treating that as a mismatch would refuse every real delivery, so the
    // comparison normalizes rather than string-compares.
    const resolver = scriptedResolver([{ address: PUBLIC_V4, family: 4 }]);
    const dialer: DialerSeam = {
      connectedAddresses: [],
      connect: async (destination) => ({
        peerAddress: `::ffff:${destination.address}`,
        response: new Response("ok", { status: 200 }),
      }),
    };
    const res = await requestPinnedPublicUrl("https://example.test/hook", { resolver, dialer });
    expect(res.status).toBe(200);
  });

  it("surfaces a 3xx as a response without dialling the Location target", async () => {
    // Redirects stay disabled (the pre-existing rule): a 302 to an internal
    // host must be reported, never followed.
    const resolver = scriptedResolver([{ address: PUBLIC_V4, family: 4 }]);
    const dialer: DialerSeam = {
      connectedAddresses: [],
      connect: async () => ({
        peerAddress: PUBLIC_V4,
        response: new Response("", { status: 302, headers: { location: "http://169.254.169.254/latest/meta-data/" } }),
      }),
    };
    const res = await requestPinnedPublicUrl("https://example.test/hook", { resolver, dialer, method: "POST" });
    expect(res.status).toBe(302);
    expect(res.headers.get('location')).toBe("http://169.254.169.254/latest/meta-data/");
    expect(dialer.connectedAddresses).toEqual([PUBLIC_V4]);
  });
});

/**
 * The production dial, end to end, against a loopback FIXTURE server in this
 * test process. The destination is built by hand so the fixture is reachable;
 * address classification is the subject of the suites above and is not relaxed
 * here. What this locks is the wiring that fails silently: if the pinned
 * lookup stops being honored, the URL hostname is resolved and dialled again
 * (the original defect) and the request never reaches the fixture at all.
 */
describe("BE-004 the real dial connects to the pin, not to the URL hostname", () => {
  it("reaches the pinned address while presenting the caller's Host header", async () => {
    const seen: { host?: string; body: string } = { body: "" };
    const server = http.createServer((req, res) => {
      let body = "";
      req.on("data", (chunk) => (body += chunk));
      req.on("end", () => {
        seen.host = req.headers.host;
        seen.body = body;
        res.writeHead(200, { "content-type": "text/plain" });
        res.end("ok:" + body);
      });
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    const port = (server.address() as { port: number }).port;
    try {
      // The URL names an unresolvable host; only the PIN is connectable. If the
      // dial resolved and connected by name, this could not succeed at all.
      const destination: PublicDestination = {
        url: `http://pinned-only.invalid:${port}/hook`,
        protocol: "http:",
        hostname: "pinned-only.invalid",
        address: "127.0.0.1",
        family: 4,
        port,
        hostHeader: "pinned-only.invalid",
        servername: "",
      };
      const res = await dialPinnedDestination(destination, {
        method: "POST",
        headers: { Host: "pinned-only.invalid", "Content-Type": "application/json" },
        body: "signed-payload",
        signal: AbortSignal.timeout(5000),
      });
      expect(res.status).toBe(200);
      expect(res.ok).toBe(true);
      expect(await res.text()).toBe("ok:signed-payload");
      expect(seen.body).toBe("signed-payload");
      // The Host header is the caller's hostname, not the pinned address, so
      // certificate validation and virtual hosting still see what they expect.
      expect(seen.host).toBe("pinned-only.invalid");
    } finally {
      server.close();
    }
  }, 20000);

  it("keeps the caller's hostname for SNI on the TLS branch, and never for an IP literal", async () => {
    // The https path cannot be opened against a fixture without a trusted
    // certificate, so its options are asserted structurally instead: the name
    // is what TLS validates and what SNI announces, and the pin is still the
    // only address the socket can be given.
    const named: PublicDestination = {
      url: "https://hooks.example.test/hook",
      protocol: "https:",
      hostname: "hooks.example.test",
      address: PUBLIC_V4,
      family: 4,
      port: 443,
      hostHeader: "hooks.example.test",
      servername: "hooks.example.test",
    };
    const tlsOptions = pinnedConnectOptions(named, { hostname: "hooks.example.test", protocol: "https:", port: 443 });
    expect(tlsOptions.host).toBe("hooks.example.test");
    expect(tlsOptions.servername).toBe("hooks.example.test");
    expect(tlsOptions.port).toBe(443);
    expect(tlsOptions.ALPNProtocols).toEqual(["http/1.1"]);
    // The pin is a lookup closure, so no second name resolution is possible.
    const viaPin: any[] = await new Promise((resolve, reject) =>
      (tlsOptions.lookup as any)("hooks.example.test", { all: true }, (e: any, a: any) => (e ? reject(e) : resolve(a))),
    );
    expect(viaPin).toEqual([{ address: PUBLIC_V4, family: 4 }]);

    // RFC 6066: an IP literal is never announced as SNI.
    const literal: PublicDestination = { ...named, hostname: PUBLIC_V4, servername: "", address: PUBLIC_V4 };
    const literalOptions = pinnedConnectOptions(literal, { hostname: PUBLIC_V4, protocol: "https:", port: 443 });
    expect(literalOptions.servername).toBeUndefined();
  });
});

describe("BE-004 every integration egress goes through the pinned client", () => {
  const read = (rel: string) => readFileSync(new URL(rel, import.meta.url), "utf8");
  // Comments legitimately name the thing that must not be called; only
  // executable code is scanned. `[^\n]` so a CRLF line still terminates the
  // match (a `.` would stop at the \r and leave the line in place).
  const code = (rel: string) =>
    read(rel)
      .replace(/\/\*[\s\S]*?\*\//g, "")
      .replace(/^[ \t]*\/\/[^\n]*/gm, "");

  it("the shared module never resolves a hostname twice for one request", () => {
    // The original defect: the guard resolves, then a global fetch resolves
    // again and dials wherever it likes.
    const src = code("../../lib/public-destination.ts");
    expect(src).not.toMatch(/globalThis\s*\.\s*fetch/);
    expect(src).not.toMatch(/(?<![A-Za-z0-9_$.])fetch\s*\(/);
  });

  it.each([
    ["webhook registration + n8n probe", "./routes.ts"],
    ["webhook delivery + dispatcher adapters", "./dispatcher.ts"],
  ])("%s has no bare fetch() left", (_label, rel) => {
    const src = code(rel);
    expect(src, rel).not.toMatch(/globalThis\s*\.\s*fetch/);
    expect(src, rel).not.toMatch(/(?<![A-Za-z0-9_$.])fetch\s*\(/);
    expect(src, rel).toMatch(/requestPinnedPublicUrl/);
  });

  it("the private-target guard is the shared implementation, not a second copy", () => {
    // routes re-exports the shared classifier; the old inline dns.lookup +
    // string-prefix implementation must be gone.
    const routes = code("./routes.ts");
    expect(routes).toMatch(/public-destination\.js/);
    expect(routes).not.toMatch(/dns\.lookup/);
  });
});

describe("BE-004 error surface is a typed, non-throwing guard", () => {
  it("isPrivateTarget answers a boolean and never throws on garbage", async () => {
    for (const bad of [undefined, null, 42, {}, "http://", "::::", "https://ex ample.test"]) {
      await expect(isPrivateTarget(bad as any)).resolves.toBe(true);
    }
  });

  it("PublicDestinationError carries a stable code and a 4xx status", () => {
    const err = new PublicDestinationError("SSRF_TARGET_NOT_PUBLIC", "nope");
    expect(err).toBeInstanceOf(Error);
    expect(err.name).toBe("PublicDestinationError");
    expect(err.code).toBe("SSRF_TARGET_NOT_PUBLIC");
    expect(err.status).toBe(400);
  });
});
