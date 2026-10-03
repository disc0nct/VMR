/**
 * FE-032 — the localhost cookie/CORS combination, and a CSP.
 *
 * There is NO production exposure (TLS + Bearer on every write); this is a
 * live hole in the DEFAULT, non-production launcher that a real deployment is
 * copied from. Two halves, both behavioural:
 *
 *   1. The session cookie. It was `SameSite=None; Secure` on localhost, on the
 *      theory that browsers treat localhost as a secure context. SameSite=None
 *      is the ONLY value that attaches a cookie to a cross-site request, so the
 *      dev launcher carried the session cookie on a cross-site simple POST from
 *      any page a developer visited - and every write route here is
 *      cookie-authenticated. The console (:3000) and the API (:3001) are the
 *      same SITE (SameSite ignores the port), so Lax is sufficient and correct.
 *
 *   2. CORS. `main.ts` accepted any request with no `Origin` header. That is
 *      deliberate for non-browser clients (the Go agent, vmrctl, curl send no
 *      Origin and must keep working) — `cors` emits no Allow-Origin header in
 *      that case, so a browser still cannot read the response. The actual
 *      cross-site-write defence is csrfOriginVerdict, which fires only when a
 *      session COOKIE is the credential, so Bearer/cert clients are untouched.
 */
import { describe, expect, it } from "vitest";
import request from "supertest";
import { sessionCookieOptions } from "../src/modules/auth/routes.js";
import { cookieValue, csrfOriginVerdict, isCookieAuthenticated } from "../src/lib/csrf.js";
import { app } from "../src/main.js";

const LOOPBACK = [
  { headers: { host: "localhost:3001" } },
  { headers: { host: "127.0.0.1:3001" } },
  { headers: { host: "[::1]:3001" } },
];

describe("FE-032 — the session cookie is never cross-site", () => {
  it("is SameSite=Lax on every loopback host, not SameSite=None", () => {
    for (const req of LOOPBACK) {
      const opts = sessionCookieOptions(req);
      // The old code: `sameSite: isLocalhost ? 'none' : 'lax'`.
      expect(opts.sameSite, `host ${req.headers.host}`).toBe("lax");
      expect(opts.sameSite).not.toBe("none");
      expect(opts.httpOnly).toBe(true);
    }
  });

  it("is SameSite=Lax off loopback too (there is no second mode)", () => {
    expect(sessionCookieOptions({ headers: { host: "vms.example.internal:3001" } }).sameSite).toBe("lax");
    expect(sessionCookieOptions({ headers: { host: "vms.example.internal:3001" }, secure: true }).sameSite).toBe("lax");
  });

  it("sets Secure only when the transport really is https", () => {
    // The dev launcher is plain HTTP; forcing Secure there was wrong, and
    // claiming https on a cleartext request is worse - it is a false signal.
    for (const req of LOOPBACK) expect(sessionCookieOptions(req).secure).toBe(false);
    // Behind a TLS terminator: x-forwarded-proto wins.
    expect(sessionCookieOptions({ headers: { host: "vms:3001", "x-forwarded-proto": "https" } }).secure).toBe(true);
    expect(sessionCookieOptions({ headers: { host: "vms:3001", "x-forwarded-proto": "https, http" } }).secure).toBe(true);
    expect(sessionCookieOptions({ headers: { host: "vms:3001", "x-forwarded-proto": "http" } }).secure).toBe(false);
    expect(sessionCookieOptions({ headers: { host: "vms:3001" }, secure: true }).secure).toBe(true);
  });

  it("the console and the API are same-SITE, so Lax still carries the session", () => {
    // This is the whole reason None is unnecessary: SameSite compares the
    // registrable domain and ignores the port, so localhost:3000 ->
    // localhost:3001 is a same-site XHR and Lax sends the cookie.
    const consoleOrigin = "http://localhost:3000";
    const apiOrigin = "http://localhost:3001";
    const site = (o: string) => new URL(o).hostname;
    expect(site(consoleOrigin)).toBe(site(apiOrigin));
  });
});

describe("FE-032 — csrfOriginVerdict: cookie writes need a known Origin", () => {
  const allowed = ["http://localhost:3000", "http://127.0.0.1:3000", "http://[::1]:3000"];
  const cookie = { cookie: "vmr_token=abc123", host: "localhost:3001" };

  it("refuses a cookie-authenticated write from a cross-site origin", () => {
    const v = csrfOriginVerdict({
      method: "POST",
      headers: { ...cookie, origin: "https://evil.example" },
      allowedOrigins: allowed,
    });
    expect(v.blocked).toBe(true);
    if (v.blocked) expect(v.code).toBe("CSRF_ORIGIN_REFUSED");
  });

  it("refuses a cookie-authenticated write whose Referer is cross-site", () => {
    const v = csrfOriginVerdict({
      method: "POST",
      headers: { ...cookie, referer: "https://evil.example/attack.html" },
      allowedOrigins: allowed,
    });
    expect(v.blocked).toBe(true);
    if (v.blocked) expect(v.code).toBe("CSRF_ORIGIN_REFUSED");
  });

  it("allows a non-browser cookie client that declares no origin at all", () => {
    // Refusing here would break curl-with-a-cookie-jar, scripted tooling and
    // this repo's own supertest suites, and it buys nothing: the cookie is
    // SameSite=Lax, so a browser cannot produce this request at all.
    const v = csrfOriginVerdict({ method: "POST", headers: { ...cookie }, allowedOrigins: allowed });
    expect(v.blocked).toBe(false);
  });

  it("allows a Referer that is on the list", () => {
    const v = csrfOriginVerdict({
      method: "POST",
      headers: { ...cookie, referer: "http://localhost:3000/findings" },
      allowedOrigins: allowed,
    });
    expect(v.blocked).toBe(false);
  });

  it("allows the loopback console origins (AGENTS.md: always allowed)", () => {
    for (const origin of allowed) {
      const v = csrfOriginVerdict({ method: "POST", headers: { ...cookie, origin }, allowedOrigins: allowed });
      expect(v.blocked, origin).toBe(false);
    }
  });

  it("tolerates a trailing slash on the Origin, like the CORS list does", () => {
    const v = csrfOriginVerdict({
      method: "POST",
      headers: { ...cookie, origin: "http://localhost:3000/" },
      allowedOrigins: allowed,
    });
    expect(v.blocked).toBe(false);
  });

  it("NEVER blocks a Bearer or device-cert client — the fleet must keep working", () => {
    // The Go agent: device identity, no user cookie.
    const agent = csrfOriginVerdict({
      method: "POST",
      headers: { "x-vmr-cert-fingerprint": "aa:bb", host: "agent" },
      allowedOrigins: allowed,
    });
    expect(agent.blocked).toBe(false);
    // vmrctl / curl: Bearer, no Origin at all.
    const cli = csrfOriginVerdict({ method: "POST", headers: { authorization: "Bearer t" }, allowedOrigins: allowed });
    expect(cli.blocked).toBe(false);
    // An unauthenticated request is somebody else's problem.
    const anon = csrfOriginVerdict({ method: "POST", headers: { host: "x" }, allowedOrigins: allowed });
    expect(anon.blocked).toBe(false);
  });

  it("does not touch safe methods", () => {
    for (const method of ["GET", "HEAD", "OPTIONS", "TRACE"]) {
      const v = csrfOriginVerdict({ method, headers: { ...cookie }, allowedOrigins: allowed });
      expect(v.blocked, method).toBe(false);
    }
  });

  it("blocks every unsafe method on a cookie session, not just POST", () => {
    for (const method of ["POST", "PUT", "PATCH", "DELETE"]) {
      const v = csrfOriginVerdict({
        method,
        headers: { ...cookie, referer: "https://evil.example/attack.html" },
        allowedOrigins: allowed,
      });
      expect(v.blocked, method).toBe(true);
    }
  });

  it("identifies a cookie session correctly", () => {
    expect(isCookieAuthenticated({ cookie: "vmr_token=abc" })).toBe(true);
    expect(isCookieAuthenticated({ cookie: "other=1; vmr_token=abc; x=2" })).toBe(true);
    expect(isCookieAuthenticated({ cookie: "vmr_token=abc", authorization: "Bearer t" })).toBe(false);
    expect(isCookieAuthenticated({ cookie: "vmr_token=abc", "x-vmr-cert-fingerprint": "aa" })).toBe(false);
    expect(isCookieAuthenticated({ cookie: "unrelated=1" })).toBe(false);
    expect(isCookieAuthenticated({})).toBe(false);
    expect(isCookieAuthenticated(undefined)).toBe(false);
    // A bare `vmr_token=` is not a credential.
    expect(isCookieAuthenticated({ cookie: "vmr_token=" })).toBe(false);
    expect(cookieValue("vmr_token=a%20b", "vmr_token")).toBe("a b");
    expect(cookieValue(undefined, "vmr_token")).toBeNull();
  });
});

/**
 * The unit tests above prove the RULE. These prove the rule is actually
 * WIRED into the request pipeline — the failure mode this batch exists to
 * avoid is a correct helper that nothing calls.
 *
 * `GET /api/v1/health` is an unauthenticated, side-effect-free route, so the
 * only thing that can answer it is middleware: if the CSRF guard were absent
 * the cookie-bearing cross-site POST would reach the router and return 404
 * ("no such route"), and with the guard it is refused earlier with 403.
 */
describe("FE-032 — the CSRF guard is wired into the request pipeline", () => {
  it("refuses a cookie-authenticated POST that DECLARES a cross-site origin", async () => {
    // The guard refuses before the router. Without the middleware this request
    // would reach the router and answer 404 ("no such route").
    const res = await request(app)
      .post("/api/v1/health")
      .set("Cookie", "vmr_token=abc123")
      .set("Referer", "https://evil.example/attack.html")
      .set("Host", "localhost:3001");
    expect(res.status).toBe(403);
    expect(res.body?.code).toBe("CSRF_ORIGIN_REFUSED");
  });

  it("refuses a cookie-authenticated POST from a cross-site Origin", async () => {
    const res = await request(app)
      .post("/api/v1/health")
      .set("Cookie", "vmr_token=abc123")
      .set("Origin", "https://evil.example")
      .set("Host", "localhost:3001");
    // The CORS layer runs first and already refuses a disallowed origin, so
    // the code here is CORS's FORBIDDEN rather than the CSRF layer's - the
    // request is refused either way, and the layering is the point.
    expect(res.status).toBe(403);
    expect(res.body?.code).toBe("FORBIDDEN");
  });

  it("passes the loopback console through", async () => {
    // The console is on the allowed list, so the request must reach the router
    // and get the route's own answer (404 for a POST to a GET-only route),
    // NOT the CSRF refusal.
    const res = await request(app)
      .post("/api/v1/health")
      .set("Cookie", "vmr_token=abc123")
      .set("Origin", "http://localhost:3000")
      .set("Host", "localhost:3001");
    expect(res.status).not.toBe(403);
    expect(res.body?.code).not.toMatch(/^CSRF_/);
  });

  it("does not touch a cookie-bearing non-browser POST, or a Bearer client", async () => {
    // No Origin and no Referer: curl with a cookie jar / scripted tooling.
    // Allowed on purpose - see the doc comment in lib/csrf.ts.
    const noOrigin = await request(app)
      .post("/api/v1/health")
      .set("Cookie", "vmr_token=abc123")
      .set("Host", "localhost:3001");
    expect(noOrigin.status).not.toBe(403);
    const bearer = await request(app)
      .post("/api/v1/health")
      .set("Authorization", "Bearer whatever")
      .set("Referer", "https://evil.example/attack.html")
      .set("Host", "localhost:3001");
    expect(bearer.status).not.toBe(403);
    const anon = await request(app).post("/api/v1/health").set("Host", "localhost:3001");
    expect(anon.status).not.toBe(403);
  });

  it("does not touch safe methods carrying the cookie", async () => {
    const res = await request(app).get("/api/v1/health").set("Cookie", "vmr_token=abc123").set("Host", "localhost:3001");
    expect(res.status).toBe(200);
  });

  it("still serves a CORS-rejected origin cleanly, and emits no ACAO for a no-Origin request", async () => {
    // No Origin: allowed through (non-browser client) and, crucially, the
    // response carries NO Access-Control-Allow-Origin, so a browser cannot
    // read it cross-origin.
    const noOrigin = await request(app).get("/api/v1/health").set("Host", "localhost:3001");
    expect(noOrigin.headers["access-control-allow-origin"]).toBeUndefined();
    // Disallowed Origin: an honest 403, not a headerless 500.
    const bad = await request(app).get("/api/v1/health").set("Origin", "https://evil.example").set("Host", "localhost:3001");
    expect(bad.status).toBe(403);
    // Allowed loopback origin: reflected, with credentials.
    const good = await request(app).get("/api/v1/health").set("Origin", "http://127.0.0.1:3000").set("Host", "localhost:3001");
    expect(good.headers["access-control-allow-origin"]).toBe("http://127.0.0.1:3000");
    expect(good.headers["access-control-allow-credentials"]).toBe("true");
  });
});
