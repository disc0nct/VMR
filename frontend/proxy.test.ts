/**
 * The login gate in `proxy.ts`.
 *
 * Fix #8: the gate must preserve the query string (?next=pathname+search) or
 * deep links (/devices?os=Linux) degrade to the bare page after login.
 *
 * WHY THE SECOND TEST IS NOT A SOURCE SCAN ANY MORE. It used to read proxy.ts
 * and assert it matched /presence-only/i and /backend.*verif/. That proved two
 * words were somewhere in a file. The claim those words carry is a real one and
 * it is behavioural, so it is now asserted as behaviour: the gate is
 * PRESENCE-ONLY, which means a token of any content — including a string that
 * is not a JWT at all — passes straight through, and only an ABSENT cookie is
 * redirected. That is the observable consequence an operator would see, and it
 * is the thing that must not change silently: if somebody "improved" this gate
 * into verifying the signature here, the two behaviours below would swap and
 * this suite would say so, which a comment grep could never do.
 */
import { describe, it, expect } from "vitest";
import { proxy } from "./proxy";
import { NextRequest } from "next/server";

function get(url: string, token?: string): NextRequest {
  const req = new NextRequest(new Request(url));
  if (token !== undefined) req.cookies.set("vmr_token", token);
  return req;
}

const locationOf = (res: Response): string => res.headers.get("location") || "";

describe("proxy login gate (fix #8)", () => {
  it("redirect preserves pathname AND search string", async () => {
    const res = proxy(get("http://localhost:3000/devices?os=Linux&q=wks"));
    const loc = locationOf(res);
    expect(loc).toContain("/login");
    // The ?next= value must carry the full original path + query.
    expect(decodeURIComponent(loc)).toContain("/devices?os=Linux&q=wks");
  });

  it("does NOT leak the original query onto /login itself", async () => {
    // The deep link must survive in `?next=`, and must not also ride along as
    // live /login parameters — a login page that pre-fills itself from the
    // caller's ?os=&q= is a different bug with the same line of code.
    const loc = locationOf(proxy(get("http://localhost:3000/devices?os=Linux&q=wks")));
    const parsed = new URL(loc, "http://localhost:3000");
    expect(parsed.pathname).toBe("/login");
    expect([...parsed.searchParams.keys()]).toEqual(["next"]);
  });

  it("is PRESENCE-ONLY: a token of any content passes, only an absent cookie redirects", async () => {
    // The documented contract, asserted as what it DOES. Real JWT verification
    // is backend-side by design — every API route verifies the signature and
    // expiry itself — so a gate that verified here would duplicate that logic
    // and drift from it. The observable proof of "presence-only" is that a
    // string which is emphatically not a JWT is accepted.
    const garbage = proxy(get("http://localhost:3000/devices?os=Linux", "not-a-jwt"));
    expect(locationOf(garbage), "a present-but-invalid token must NOT be redirected by this gate").toBe("");

    const real = proxy(get("http://localhost:3000/devices?os=Linux", "eyJhbGciOiJIUzI1NiJ9.e30.sig"));
    expect(locationOf(real), "a well-formed token must behave the same as a garbage one: this gate does not read it").toBe("");

    // ...and the positive control in the other direction, in the same test: no
    // cookie means no pass, so the two assertions above are not both vacuous.
    expect(locationOf(proxy(get("http://localhost:3000/devices?os=Linux")))).toContain("/login");
  });

  it("leaves the public paths and static assets alone", async () => {
    // Same reason as the presence-only case: the gate's decisions are what it
    // does with each class of request, and both classes above are only meaningful
    // because these three are NOT redirected.
    expect(locationOf(proxy(get("http://localhost:3000/login")))).toBe("");
    expect(locationOf(proxy(get("http://localhost:3000/_next/static/chunk.js")))).toBe("");
    expect(locationOf(proxy(get("http://localhost:3000/favicon.ico")))).toBe("");
    expect(locationOf(proxy(get("http://localhost:3000/logo.svg"))), "a static asset must not be bounced to login").toBe("");
  });
});
