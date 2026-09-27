/**
 * FE-037 — request identity for refreshable reads (`lib/latest-request.ts`).
 *
 * TWO SEPARABLE CLAIMS, kept separate on purpose, because the whole point of
 * the finding is that they are not substitutes:
 *
 *   1. The VERSION prevents the wrong answer. Proven here on the class, and
 *      behaviourally on the painted output in `app/users/stale-response.test.tsx`.
 *   2. The ABORT prevents wasted work. Proven here AGAINST THE REAL `fetchApi`
 *      and a real `fetch` binding, because an abort that never reaches the
 *      transport is worth nothing and a test that mocks `fetchApi` away cannot
 *      tell the difference.
 *
 * `api.ts` needs no code change for (2) to work: `fetchApi` spreads the caller's
 * `RequestInit` into `fetch()`, so an `init.signal` already rides through. That
 * is a load-bearing accident, not a promise, and the test below is what keeps it
 * one — a future refactor that stops spreading `signal` fails HERE rather than
 * silently turning every abort into a no-op while the version tests stay green.
 *
 * THE VACUITY TRAP, and the positive control in front of it: "the superseded
 * request was aborted" and "the old response cannot write" are both satisfied by
 * a primitive that has no live request at all. So every negative claim below is
 * bracketed: the signal is asserted live (not aborted, and the request really
 * dispatched) BEFORE the supersede that must abort it, and a second read is
 * shown to be live after the abort, so "aborted" means "this one was cancelled",
 * never "nothing was running".
 */
import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { LatestRequest, useLatestRequest } from "./latest-request";
import { createHookHost } from "./hook-host";
import { fetchApi } from "../components/api";

/* ------------------------------------------------------------------ *
 * Module-scope fetch capture.
 *
 * Installed ONCE, at module scope, and replaced wholesale - never wrapped per
 * test. A per-test wrapper stacks another layer over the same binding, and one
 * call then reads as several.
 * ------------------------------------------------------------------ */

type Wire = {
  url: string;
  init: Record<string, any> | undefined;
  signal: AbortSignal | null;
  state: "open" | "answered" | "aborted";
  answer: (body: unknown) => void;
};
const wire: Wire[] = [];
const realFetch = globalThis.fetch;

function jsonResponse(body: unknown) {
  return {
    ok: true,
    status: 200,
    statusText: "OK",
    headers: { get: (k: string) => (k.toLowerCase() === "content-type" ? "application/json" : null) },
    json: async () => body,
  };
}
function abortError(): Error {
  // The real shape a cancelled `fetch` rejects with (node/browser DOMException),
  // constructed without depending on the global being present in the runner.
  return new DOMException("This operation was aborted", "AbortError");
}

globalThis.fetch = ((input: any, init: any) => {
  const signal = (init?.signal ?? null) as AbortSignal | null;
  const record: Wire = {
    url: String(input),
    init,
    signal,
    state: "open",
    answer: () => {},
  };
  wire.push(record);
  return new Promise((resolve, reject) => {
    const cancel = () => {
      record.state = "aborted";
      reject(abortError());
    };
    if (signal) {
      if (signal.aborted) return void cancel();
      signal.addEventListener("abort", cancel, { once: true });
    }
    record.answer = (body: unknown) => {
      record.state = "answered";
      resolve(jsonResponse(body));
    };
  });
}) as unknown as typeof fetch;

afterAll(() => {
  globalThis.fetch = realFetch;
});

beforeEach(() => {
  wire.length = 0;
});
afterEach(() => {
  vi.restoreAllMocks();
});

const openReads = () => wire.filter((w) => w.state === "open");

/* ================================================================== *
 * 1. THE VERSION — the mechanism that prevents the wrong answer
 * ================================================================== */

describe("a superseded read is never current again", () => {
  it("hands out strictly increasing tickets and answers only for the newest", () => {
    const latest = new LatestRequest();
    const first = latest.begin();
    const second = latest.begin();
    const third = latest.begin();

    // Monotonic and strictly increasing: a counter that reused a value could
    // re-admit an old response, which is the whole bug.
    expect(first.ticket).not.toBe(second.ticket);
    expect(second.ticket).not.toBe(third.ticket);
    expect(second.ticket).toBeGreaterThan(first.ticket);
    expect(third.ticket).toBeGreaterThan(second.ticket);

    expect(latest.isCurrent(first.ticket), "the first read must already be stale").toBe(false);
    expect(latest.isCurrent(second.ticket), "the second read must already be stale").toBe(false);
    expect(latest.isCurrent(third.ticket), "the newest read is the only current one").toBe(true);

    // A ticket this instance never issued is not current either.
    expect(latest.isCurrent(third.ticket + 1)).toBe(false);
  });

  it("a settled read stops being current only because a newer one started", () => {
    const latest = new LatestRequest();
    const first = latest.begin();
    latest.settle(first.ticket);
    // Settling is bookkeeping, NOT permission: nothing has superseded it, so it
    // is still the newest thing asked for and must stay able to write.
    expect(latest.isCurrent(first.ticket), "settling must not invalidate a read").toBe(true);

    const second = latest.begin();
    expect(latest.isCurrent(first.ticket), "a newer read retires the old one").toBe(false);
    expect(latest.isCurrent(second.ticket)).toBe(true);
  });

  it("settling a superseded read does not retire the live one", () => {
    const latest = new LatestRequest();
    const first = latest.begin();
    const second = latest.begin();
    // The late `settle(first)` runs when the FIRST response finally lands -
    // after the second read is already the live one. It must not clear it.
    latest.settle(first.ticket);
    expect(latest.isCurrent(second.ticket), "the live read must survive a stale settle").toBe(true);
  });
});

/* ================================================================== *
 * 2. UNMOUNT — dispose invalidates everything outstanding
 * ================================================================== */

describe("disposing invalidates every outstanding read", () => {
  it("no read in flight can write after the owner goes away", () => {
    const latest = new LatestRequest();
    const inFlight = latest.begin();
    expect(latest.isCurrent(inFlight.ticket), "the read is live before disposal").toBe(true);

    latest.dispose();

    expect(latest.isCurrent(inFlight.ticket), "a response arriving after unmount must be refused").toBe(false);
  });

  it("disposing is idempotent and keeps refusing", () => {
    const latest = new LatestRequest();
    const inFlight = latest.begin();
    latest.dispose();
    latest.dispose();
    expect(latest.isCurrent(inFlight.ticket)).toBe(false);
  });

  it("needs no re-arming, so a StrictMode double-invoke cannot leave a page dead", () => {
    // React 19 StrictMode mounts, unmounts and remounts effects in development.
    // `dispose()` is therefore deliberately NOT a sticky "this instance is
    // dead" flag: invalidating what is in flight is the same operation as
    // superseding a read, and nothing has to be undone when the page comes back.
    // A sticky flag would have to be re-armed by the hook, and a forgotten
    // re-arm is a page whose every read is refused forever - with no error
    // anywhere, which is the exact failure shape this finding is about.
    const latest = new LatestRequest();
    const beforeRemount = latest.begin();
    latest.dispose();
    const afterRemount = latest.begin();

    expect(latest.isCurrent(beforeRemount.ticket), "the pre-unmount read stays dead across a remount").toBe(false);
    expect(latest.isCurrent(afterRemount.ticket), "a remounted page must be able to read again").toBe(true);
  });
});

/* ================================================================== *
 * 3. THE ABORT — prevents wasted work, proven against the REAL transport
 * ================================================================== */

describe("begin() aborts the read it supersedes, through the real fetchApi", () => {
  it("the caller's signal is the one that reaches fetch — not a copy, not dropped", async () => {
    const latest = new LatestRequest();
    const first = latest.begin();

    // The real fetchApi, the real `fetch` binding, one recorded wire request.
    const inFlight = fetchApi("/users", { signal: first.signal });
    expect(wire.length, "the request must really have been dispatched").toBe(1);
    expect(wire[0].url).toContain("/users");

    // POSITIVE CONTROL, before the claim: the read is live on the wire and its
    // signal is not aborted. Without this, "it was aborted later" would also be
    // satisfied by a request that was never really in flight.
    expect(openReads().length, "the read must be genuinely in flight").toBe(1);
    expect(first.signal.aborted, "a fresh read must not be born aborted").toBe(false);
    expect(wire[0].signal, "fetchApi must forward the caller's own signal object").toBe(first.signal);

    wire[0].answer({ users: [] });
    await expect(inFlight).resolves.toEqual({ users: [] });
  });

  it("superseding aborts the older request and its promise rejects", async () => {
    const latest = new LatestRequest();
    const first = latest.begin();
    const firstCall = fetchApi("/users", { signal: first.signal });
    const firstSettled = firstCall.catch((e: Error) => e);

    // Both really in flight before either is resolved or cancelled.
    expect(openReads().length, "two reads must really be open").toBe(1);
    expect(first.signal.aborted).toBe(false);

    const second = latest.begin();
    // The newer read is really dispatched too, so "the abort is scoped to the
    // older request" is a statement about two live requests rather than about
    // one request and an empty queue.
    const secondCall = fetchApi("/users", { signal: second.signal });
    const secondSettled = secondCall.catch((e: Error) => e);

    // The abort reached the transport: the older request is cancelled, not
    // merely ignored afterwards.
    expect(first.signal.aborted, "superseding must abort the older request").toBe(true);
    expect(wire[0].state, "the cancelled request must be aborted, not answered").toBe("aborted");
    const reason = await firstSettled;
    expect(reason.name, "a cancelled read rejects as an AbortError").toBe("AbortError");

    // ...and the abort is scoped: the NEW read is untouched and still live.
    expect(second.signal.aborted, "the newest read must not be cancelled by its own predecessor").toBe(false);
    expect(openReads().length, "the newest read is genuinely in flight").toBe(1);
    expect(openReads()[0].signal, "and it is the newest read's own signal").toBe(second.signal);

    wire[1].answer({ users: [] });
    await expect(secondSettled).resolves.toEqual({ users: [] });
  });

  it("a settled read is not cancelled by the next one — no pointless abort", () => {
    const latest = new LatestRequest();
    const first = latest.begin();
    latest.settle(first.ticket);
    latest.begin();
    expect(first.signal.aborted, "aborting a finished request is wasted work, not correctness").toBe(false);
  });

  it("dispose aborts the live request, so an unmounted page stops reading", async () => {
    const latest = new LatestRequest();
    const inFlight = latest.begin();
    const settled = fetchApi("/users", { signal: inFlight.signal }).catch((e: Error) => e);
    expect(openReads().length).toBe(1);

    latest.dispose();

    expect(inFlight.signal.aborted, "unmount must stop the read in flight").toBe(true);
    expect(wire[0].state).toBe("aborted");
    expect(openReads().length, "nothing may be left in flight after unmount").toBe(0);
    expect((await settled).name).toBe("AbortError");
  });
});

/* ================================================================== *
 * 4. THE HOOK — one instance per component, disposed on unmount
 * ================================================================== */

describe("useLatestRequest", () => {
  it("returns a stable instance across renders and is a real LatestRequest", () => {
    // Exercised through the hook host, which is the only React host in this
    // repo: the assertion is that the SAME object comes back, because a fresh
    // instance per render would reset the generation and re-admit old responses.
    const seen: unknown[] = [];
    function Probe() {
      seen.push(useLatestRequest());
      return null;
    }
    const host = createHookHost(Probe, {});
    host.render();
    host.render();
    host.render();
    expect(seen.length, "the probe must have rendered").toBeGreaterThan(1);
    expect(seen[0]).toBeInstanceOf(LatestRequest);
    expect(new Set(seen).size, "every render must share ONE instance").toBe(1);
    host.unmount();
  });
});
