/**
 * FE-037 — a response that is no longer the newest cannot write the roster.
 *
 * THE DEFECT, and the exact interleaving reproduced below. `app/users/page.tsx`
 * fires ONE `load()` from FOUR places (mount, after create, after patch, after
 * disable/delete), and `fetchApi` carries no request identity of any kind, so
 * whichever response RESOLVED LAST wrote the state. A slow mount read that
 * landed after the fast post-create read replaced a roster already containing
 * the new account with a snapshot taken before it - while the message strip
 * still read "Created alice@corp (Analyst)". The console reverted to a
 * pre-mutation state and said the mutation succeeded.
 *
 * THE TEST IS DRIVEN BY DEFERRED RESOLVERS THE TEST OWNS. `fetchApi` is mocked
 * to return a promise that settles only when this file says so, so the ordering
 * is produced, not waited for. Nothing here sleeps on a real network and nothing
 * races the event loop: the two rosters are released in the order that breaks
 * the page, deterministically.
 *
 * `pump()` RENDERS FIRST, drains a COUNT of microtasks, then renders again.
 * Effects - and therefore every request they issue - only start inside a render
 * pass, so draining first would wait on a chain that had not begun and every
 * assertion below would pass vacuously.
 *
 * THE POSITIVE CONTROL, and why it is not optional. "The newest response wins"
 * is satisfied by a page that never issues a second request, and by a page whose
 * second request already finished before the first. So every race here first
 * proves that TWO roster reads were issued and that BOTH are still open at the
 * same instant, with only then one of them being released. The control is
 * `expectBothReadsInFlight()` and it is called before ANY resolver fires.
 *
 * WHICH MECHANISM THESE TESTS PROVE. The transport in this file is a bare
 * deferred promise: it IGNORES the abort signal and never rejects on it. Every
 * stale response below therefore ARRIVES, in full, and is still refused - so
 * all of it is carried by the version check. The abort is proven separately, in
 * `lib/latest-request.test.ts`, against the real `fetchApi` and a real `fetch`.
 * The one place this file touches the abort is a direct `signal.aborted` read,
 * which proves the unmount teardown fired without depending on the transport
 * honouring anything.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createHookHost, findNode, installDomStub, treeHasText } from "../../lib/hook-host";
import { PopupToast } from "../../components/toast";
import { Skeleton } from "@heroui/react";

vi.mock("../../components/auth", () => ({
  useAuth: () => ({
    user: { email: "admin@vmr.local", role: "SuperAdmin" },
    loaded: true,
    isSuperAdmin: true,
    load: () => {},
  }),
  AuthProvider: ({ children }: any) => children,
  getToken: () => "test-token",
  authHeaders: () => ({}),
  notifyAuthChange: () => {},
}));

// The hook host has no context tracking (lib/hook-host.ts: `useContext` returns
// undefined), and Next's real `useRouter` reads `.back` off the context value it
// never receives. The page only navigates on the denied-role and 403 paths,
// which these tests never reach.
vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: () => {}, replace: () => {}, back: () => {}, prefetch: () => {} }),
  usePathname: () => "/users",
  useSearchParams: () => new URLSearchParams(),
}));

vi.mock("../../components/api", async () => {
  const actual = await vi.importActual<any>("../../components/api");
  return { ...actual, fetchApi: vi.fn(), fetchRaw: vi.fn(), getApiBase: () => "" };
});

import { fetchApi } from "../../components/api";
import UsersPage from "./page";

const api = vi.mocked(fetchApi);

/* ------------------------------------------------------------------ fixtures */

const ROOT = { id: "u-root", email: "root@corp", role: "SuperAdmin", mfaEnabled: true, disabled: false };
const ALICE = { id: "u-alice", email: "alice@corp", role: "Analyst", mfaEnabled: false, disabled: false };

/**
 * `GET /users` always sends `users` (users/routes.ts: `res.json({ users, total,
 * roles, source })`), which is what `requireArrayField(d, "users")` enforces -
 * so these are real answers, not the `{}` that the neighbouring false-state fix
 * (this file's `rosterUnreadable`) exists to catch.
 */
const roster = (...users: any[]) => ({ users, total: users.length, roles: ["SuperAdmin", "Analyst"], source: "db" });

/* ------------------------------------------------------- deferred resolvers */

type Pending = {
  n: number;
  path: string;
  method: string;
  init: any;
  state: "open" | "settled";
  resolve: (v: any) => void;
  reject: (e: any) => void;
};

let log: Pending[] = [];
let seq = 0;

const reads = (): Pending[] => log.filter((p) => p.method === "GET" && p.path === "/users");
const writes = (): Pending[] => log.filter((p) => p.method !== "GET");

/** Drain a COUNT of microtasks. Never a duration - a duration is a flake. */
async function drain(rounds = 60): Promise<void> {
  for (let i = 0; i < rounds; i++) await Promise.resolve();
}

/** Render, drain, render again: the shape that starts effects and paints them. */
async function pump(host: any): Promise<void> {
  host.render();
  await drain();
  host.render();
}

/* -------------------------------------------------------------- observables */

/**
 * The roster Card's own count. A SLOT PROP, so `treeHasText`/`allText` cannot
 * see it - but it is the strongest available answer to "which roster is
 * painted": only the server's own list can produce "2 accounts", and it moves
 * the instant a stale write lands.
 */
function rosterCount(host: any): string | undefined {
  const card = findNode(host.tree(), (e) => typeof e.props.subtitle === "string" && /\baccounts\b/.test(e.props.subtitle));
  return card ? String(card.props.subtitle) : undefined;
}

/** The message strip's own `message` prop - also a slot prop. */
function toastMessage(host: any): string {
  const el = findNode(host.tree(), (e) => e.type === PopupToast);
  return el ? String((el.props as any).message ?? "") : "";
}

/** The loading branch, identified by the component the page actually renders. */
const isLoading = (host: any): boolean => findNode(host.tree(), (e) => e.type === Skeleton) !== null;
/** The roster table, which only exists once a read has been allowed to paint. */
const rosterIsPainted = (host: any): boolean => findNode(host.tree(), (e) => e.props["aria-label"] === "Users") !== null;

/* ------------------------------------------------------------------ driving */

const hosts: any[] = [];
const mount = (): any => {
  const host = createHookHost(UsersPage, {});
  hosts.push(host);
  return host;
};

/** Drive the page's OWN create form: type into its fields, submit its Form. */
function submitCreate(host: any, email: string): void {
  const emailField = findNode(host.tree(), (e) => e.props.type === "email");
  if (!emailField) throw new Error("users page: the email TextField is not in the rendered tree");
  host.act(() => (emailField.props.onChange as (v: string) => void)(email));
  const passwordField = findNode(host.tree(), (e) => e.props.type === "password");
  if (!passwordField) throw new Error("users page: the password TextField is not in the rendered tree");
  host.act(() => (passwordField.props.onChange as (v: string) => void)("Sup3rSecret!"));
  const form = findNode(host.tree(), (e) => typeof e.props.onSubmit === "function");
  if (!form) throw new Error("users page: the create Form is not in the rendered tree");
  host.act(() => (form.props.onSubmit as (e: any) => void)({ preventDefault: () => {} }));
}

/**
 * Reach the state the bug needs: the mount read still open, the create already
 * reported, and the post-create read also open. Returns the POST so a caller can
 * assert on it.
 */
async function mountWithCreateInFlight(host: any): Promise<Pending> {
  await pump(host);
  submitCreate(host, ALICE.email);
  const post = writes()[0];
  if (!post) throw new Error("users page: submitting the create form issued no POST");
  post.resolve({ user: ALICE });
  await pump(host);
  return post;
}

/** THE POSITIVE CONTROL. Called before any resolver fires, every time. */
function expectBothReadsInFlight(): [Pending, Pending] {
  const all = reads();
  expect(all.length, "two roster reads must really have been issued (mount, then after the create)").toBe(2);
  const stillOpen = all.filter((p) => p.state === "open");
  expect(
    stillOpen.length,
    "both roster reads must be IN FLIGHT AT THE SAME TIME, or there is no race to lose",
  ).toBe(2);
  return [all[0], all[1]];
}

beforeEach(() => {
  installDomStub();
  log = [];
  seq = 0;
  api.mockReset();
  // A transport that settles ONLY when this file says so, and that deliberately
  // IGNORES `init.signal` - so no test below can be passing because of an abort.
  api.mockImplementation((path: any, init?: any) => new Promise((resolve, reject) => {
    seq += 1;
    const record: Pending = {
      n: seq,
      path: String(path),
      method: String(init?.method ?? "GET").toUpperCase(),
      init,
      state: "open",
      resolve: (v: any) => { record.state = "settled"; resolve(v); },
      reject: (e: any) => { record.state = "settled"; reject(e); },
    };
    log.push(record);
  }));
});

afterEach(() => {
  for (const h of hosts.splice(0)) {
    try { h.unmount(); } catch { /* already down */ }
  }
  vi.restoreAllMocks();
});

/* ================================================================== *
 * 1. THE REPORTED INTERLEAVING — newest first, stale last
 * ================================================================== */

describe("the create's roster survives the slower mount read that lands after it", () => {
  it("a response that is no longer the newest does not write state", async () => {
    const host = mount();
    await mountWithCreateInFlight(host);
    const [mountRead, createRead] = expectBothReadsInFlight();

    // The mutation the console is about to claim succeeded.
    expect(toastMessage(host), "the create's own success must already be on screen").toBe(
      "Created alice@corp (Analyst)",
    );

    // The NEWEST read answers first, carrying the account that was just created.
    createRead.resolve(roster(ROOT, ALICE));
    await pump(host);
    expect(rosterCount(host), "the newest answer must paint").toBe("2 accounts");
    expect(treeHasText(host.tree(), "alice@corp"), "the created account must be on screen").toBe(true);

    // ...and the OLD one lands last. This is the whole bug, and it is the only
    // line between the fix and the revert.
    mountRead.resolve(roster(ROOT));
    await pump(host);

    expect(rosterCount(host), "a response that is no longer the newest must not write state").toBe("2 accounts");
    expect(treeHasText(host.tree(), "alice@corp"), "the created account must not be reverted away").toBe(true);
    // The claim stays honest: the mutation really is reported, and the roster
    // really agrees with it.
    expect(toastMessage(host), "the success message and the roster must not contradict each other").toBe(
      "Created alice@corp (Analyst)",
    );
  });
});

/* ================================================================== *
 * 2. THE OTHER ORDER — stale first, and the SPINNER
 * ================================================================== */

describe("a superseded read paints nothing at all, not even the end of the spinner", () => {
  it("the loading state belongs to the newest read, so a stale `finally` cannot clear it", async () => {
    const host = mount();
    await mountWithCreateInFlight(host);
    const [mountRead, createRead] = expectBothReadsInFlight();

    // The STALE read answers first. It must write nothing.
    mountRead.resolve(roster(ROOT));
    await pump(host);
    expect(isLoading(host), "the newest read is still outstanding, so the skeleton must stay up").toBe(true);
    expect(rosterIsPainted(host), "a superseded answer must not paint a roster").toBe(false);
    expect(rosterCount(host), "the roster must not have been written by the superseded read").toBe("0 accounts");
    expect(toastMessage(host), "a superseded answer must not report a failure either").toBe(
      "Created alice@corp (Analyst)",
    );

    // The newest answers, and the skeleton retires - so "still loading" above
    // was the component's decision and not a tree that never drew a row.
    createRead.resolve(roster(ROOT, ALICE));
    await pump(host);
    expect(isLoading(host), "the newest answer must retire the skeleton").toBe(false);
    expect(rosterIsPainted(host), "the roster table must now be on screen").toBe(true);
    expect(rosterCount(host)).toBe("2 accounts");
    expect(treeHasText(host.tree(), "alice@corp")).toBe(true);
  });
});

/* ================================================================== *
 * 3. WHICH MECHANISM IS LOAD-BEARING
 * ================================================================== */

describe("the version check is what protects the roster, not the abort", () => {
  it("an ABORTED request whose response still arrives is still refused", async () => {
    // This is the distinction the finding insists on, asserted rather than
    // described. The abort really fired...
    const host = mount();
    await mountWithCreateInFlight(host);
    const [mountRead, createRead] = expectBothReadsInFlight();
    const staleSignal = mountRead.init.signal as AbortSignal | undefined;
    expect(staleSignal, "every roster read must carry a signal, or the abort is not wired at all").toBeInstanceOf(AbortSignal);
    expect(staleSignal!.aborted, "the superseded read must really have been aborted").toBe(true);

    // ...and the response still arrives anyway, because this transport ignores
    // the signal exactly as a response that had already been read would.
    createRead.resolve(roster(ROOT, ALICE));
    await pump(host);
    expect(rosterCount(host)).toBe("2 accounts");
    mountRead.resolve(roster(ROOT));
    await pump(host);

    expect(rosterCount(host), "aborting is not refusing: the stale body landed and must still be refused").toBe(
      "2 accounts",
    );
    expect(treeHasText(host.tree(), "alice@corp")).toBe(true);
  });
});

describe("a mutation is never versioned, because a write must not be cancellable", () => {
  it("the POST carries no signal, while the refresh after it does", async () => {
    const host = mount();
    await pump(host);
    submitCreate(host, ALICE.email);

    const post = writes()[0];
    // POSITIVE CONTROL for the negative claim below: the write really happened.
    expect(post, "the create must really have been issued").toBeTruthy();
    expect(post!.path).toBe("/users");
    expect(post!.method).toBe("POST");
    expect(
      post!.init.signal,
      "a cancellable POST is a write abandoned after the operator was told it succeeded",
    ).toBeUndefined();

    // ...and the READ that follows the mutation is still versioned, so the
    // guard is not skipped by routing everything through one code path.
    post!.resolve({ user: ALICE });
    await pump(host);
    const refresh = reads()[1];
    expect(refresh, "the create must have triggered a roster refresh").toBeTruthy();
    expect(refresh!.init.signal, "a refresh read must carry a signal").toBeInstanceOf(AbortSignal);
  });
});

/* ================================================================== *
 * 4. UNMOUNT
 * ================================================================== */

describe("a response that lands after unmount writes nothing", () => {
  it("CONTROL: with the page still mounted, that same late response DOES paint", async () => {
    // Without this, "nothing was painted after unmount" would also be satisfied
    // by a resolver that never lands, or by a probe that cannot see a roster.
    const host = mount();
    await mountWithCreateInFlight(host);
    const [mountRead, createRead] = expectBothReadsInFlight();
    createRead.resolve(roster(ROOT, ALICE));
    await pump(host);
    expect(rosterCount(host), "the newest answer must paint while the page is alive").toBe("2 accounts");
    mountRead.resolve(roster(ROOT));
    await pump(host);
    expect(rosterCount(host), "and a late stale answer must not undo it while the page is alive").toBe("2 accounts");
  });

  it("after unmount even the NEWEST outstanding read is refused, and nothing warns", async () => {
    const consoleError = vi.spyOn(console, "error");
    const consoleWarn = vi.spyOn(console, "warn");

    const host = mount();
    await mountWithCreateInFlight(host);
    const [mountRead, createRead] = expectBothReadsInFlight();
    // The page is fully live at this instant, with two reads outstanding and the
    // create already reported - so what follows is a real teardown, not a page
    // that failed to start.
    expect(toastMessage(host)).toBe("Created alice@corp (Analyst)");
    expect(rosterCount(host)).toBe("0 accounts");
    const newestSignal = createRead.init.signal as AbortSignal;

    host.unmount();
    // The teardown stopped the read that was in flight. Read off the signal
    // itself, so it does not depend on this transport honouring the abort.
    expect(newestSignal.aborted, "unmount must stop the roster read still in flight").toBe(true);

    // Both responses land now, on a page that no longer exists.
    createRead.resolve(roster(ROOT, ALICE));
    mountRead.resolve(roster(ROOT));
    await drain();

    // Read the component's real state by rendering it once more. The host's
    // effect cells are already `ran`, so the page's own `load()` does NOT fire
    // again - which is what makes this a probe of state and not a third request.
    host.render();
    expect(reads().length, "the probe re-render must not re-fire the page's own load()").toBe(2);

    expect(rosterCount(host), "a response that lands after unmount must not write state").toBe("0 accounts");
    expect(treeHasText(host.tree(), "alice@corp"), "nor may it appear in the roster").toBe(false);
    expect(toastMessage(host), "and it must not rewrite the message strip either").toBe("Created alice@corp (Analyst)");

    // Unmounting mid-flight must be silent: no React warning, no unhandled
    // rejection surfacing as an error.
    expect(consoleError.mock.calls, "unmounting mid-flight must not log an error").toEqual([]);
    expect(consoleWarn.mock.calls, "unmounting mid-flight must not warn").toEqual([]);
  });
});
