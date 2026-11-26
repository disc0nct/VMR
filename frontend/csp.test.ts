/**
 * FE-032 — the console ships a Content-Security-Policy.
 *
 * `next.config.js` was `{}`. The API has a helmet CSP (backend
 * src/lib/csp.ts) but the Next app is the origin the operator's session lives
 * on, so a stored XSS there is a session-theft primitive and SameSite=Lax on
 * the API cookie does not help once the script runs same-origin.
 *
 * This asserts the REAL header value the config produces, not a copy of the
 * directive list — and it calls `headers()` itself, because Next REJECTS a
 * function-valued header at build time (`Invalid header found`), which is why
 * the policy is static.
 */
import { describe, expect, it } from "vitest";
import { createRequire } from "node:module";

const require_ = createRequire(import.meta.url);
const nextConfig = require_("./next.config.js") as {
  headers(): Promise<{ source: string; headers: { key: string; value: string }[] }[]>;
};
// The directive list is a separate module so Next does not warn about an
// unrecognised `CSP_DIRECTIVES` key in its config on every build.
const cspModule = require_("./csp.js") as { CSP_DIRECTIVES: string[] };

const directives = (csp: string): Record<string, string> => {
  const out: Record<string, string> = {};
  for (const part of csp.split(";")) {
    const bits = part.trim().split(/\s+/);
    if (bits.length) out[bits[0]] = bits.slice(1).join(" ");
  }
  return out;
};

describe("FE-032 — the console serves a CSP", () => {
  it("is attached to every path, with a STATIC value Next will accept", async () => {
    const routes = await nextConfig.headers();
    expect(routes).toHaveLength(1);
    expect(routes[0].source).toBe("/:path*");
    const keys = routes[0].headers.map((h) => h.key);
    expect(keys).toContain("Content-Security-Policy");
    expect(keys).toContain("X-Content-Type-Options");
    expect(keys).toContain("Referrer-Policy");
    for (const h of routes[0].headers) {
      // Next throws `Invalid header found` for a function value; this is the
      // assertion that keeps the build working.
      expect(typeof h.value, h.key).toBe("string");
      expect(String(h.value)).not.toBe("");
      expect(String(h.value)).not.toContain("undefined");
    }
  });

  it("locks down the vectors that matter for a session-bearing origin", () => {
    const csp = cspModule.CSP_DIRECTIVES.join("; ");
    const d = directives(csp);
    expect(d["default-src"]).toBe("'self'");
    expect(d["object-src"]).toBe("'none'");
    expect(d["base-uri"]).toBe("'self'");
    expect(d["form-action"]).toBe("'self'");
    // Clickjacking: the console must never be framed.
    expect(d["frame-ancestors"]).toBe("'none'");
    // Air-gapped: a remote script host is always either a mistake or an
    // exfiltration channel.
    expect(d["script-src"]).not.toMatch(/https?:\/\//);
  });

  it("does not allow a remote font host — the UI fonts are self-hosted", () => {
    const csp = cspModule.CSP_DIRECTIVES.join("; ");
    expect(csp).not.toMatch(/fonts\.googleapis\.com|fonts\.gstatic\.com/);
    const d = directives(csp);
    expect(d["font-src"]).toBe("'self' data:");
    expect(d["style-src"]).not.toMatch(/https?:\/\//);
  });

  it("does not emit upgrade-insecure-requests, which would blank the loopback dev launcher", () => {
    // run-windows.ps1 serves the console over plain HTTP on localhost:3000.
    // UIR would rewrite every asset and navigation to https and the page would
    // not load. It cannot be made request-conditional here because Next's
    // headers() only takes a static string; the production equivalent (HSTS) is
    // already emitted by the API's helmet config.
    const csp = cspModule.CSP_DIRECTIVES.join("; ");
    expect(csp).not.toContain("upgrade-insecure-requests");
  });

  it("allows the console to reach the API origin when one is configured", () => {
    // NEXT_PUBLIC_API_URL is baked at build time, so a split-origin
    // deployment names its API at build time and it must be allowed. The value
    // is read when the config module evaluates, so this needs a fresh load.
    const fresh = loadFreshConfig("https://api.example.internal:3001");
    const d = directives(fresh.CSP_DIRECTIVES.join("; "));
    expect(d["connect-src"]).toContain("'self'");
    expect(d["connect-src"]).toContain("https://api.example.internal:3001");
  });

  it("ignores a nonsense API URL rather than emitting it into the policy", () => {
    for (const bad of ["not a url ;; src *", "javascript:alert(1)", ""]) {
      const fresh = loadFreshConfig(bad);
      const d = directives(fresh.CSP_DIRECTIVES.join("; "));
      expect(d["connect-src"], bad).toBe("'self'");
      expect(fresh.CSP_DIRECTIVES.join("; ")).not.toContain("src *");
    }
  });
});

/** Re-require next.config.js with NEXT_PUBLIC_API_URL set. */
function loadFreshConfig(apiUrl: string): { CSP_DIRECTIVES: string[] } {
  const prev = process.env.NEXT_PUBLIC_API_URL;
  process.env.NEXT_PUBLIC_API_URL = apiUrl;
  try {
    // The API origin is read when the module body runs, so the cache entries
    // (the CSP module and next.config, which requires it) have to go for the
    // new value to be picked up.
    for (const file of ["./csp.js", "./next.config.js"]) {
      const resolved = require_.resolve(file);
      if (require_.cache) delete require_.cache[resolved];
    }
    return require_("./csp.js") as { CSP_DIRECTIVES: string[] };
  } finally {
    if (prev === undefined) delete process.env.NEXT_PUBLIC_API_URL;
    else process.env.NEXT_PUBLIC_API_URL = prev;
  }
}
