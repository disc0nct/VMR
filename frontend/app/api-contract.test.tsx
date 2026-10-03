/**
 * A malformed SUCCESSFUL body must reach the operator as an error.
 *
 * This is the transport that manufactured the campaign's "the console reported
 * a healthy empty state" findings. `fetchApi` used to end its success path with
 * `res.json().catch(() => undefined)`, so a 2xx whose body was not JSON — an
 * HTML error page from a reverse proxy, a truncated response, a `text/plain`
 * "OK" from a misrouted request — resolved to `undefined`, and each call site's
 * `d.users || []` / `j.dispatches || []` turned that into an empty table with
 * no error anywhere on screen.
 *
 * These assertions drive the REAL pages (Users, Integrations, Lifecycle) with
 * the REAL `components/api` over a stubbed global `fetch` that answers with
 * real `Response` objects, so the status, the content-type header, the JSON
 * parse and the page's own empty/table branch all come from the code the
 * browser runs. Nothing here reads a source file, and no page is re-rendered
 * by a hand-written stub: the observable is the page's real element tree.
 *
 * The rule under test, per route: an explicitly empty list is a real answer and
 * must still render the empty state; a body the route's contract does not
 * describe must render an ERROR and must NOT render the empty claim.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createHookHost, findNode, installDomStub, nodeText, treeHasText, walk } from "../lib/hook-host";
import { QueryParamsReader } from "../lib/filter-query";
import { PopupToast } from "../components/toast";
import { EmptyState, ErrorState } from "../components/ui";

const nav = vi.hoisted(() => ({ url: "" }));

vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: () => {}, replace: () => {}, back: () => {}, prefetch: () => {} }),
  usePathname: () => "/",
  useSearchParams: () => new URLSearchParams(nav.url),
}));

// The only mock here is the app's own session context (the harness has no
// context tracking — see lib/hook-host.ts). `components/api` is NOT mocked:
// the real client, including its response contract, is what is under test.
const USER = { email: "admin@vmr.local", role: "SuperAdmin" };
vi.mock("../components/auth", () => ({
  useAuth: () => ({ user: USER, loaded: true, isSuperAdmin: true, load: () => {} }),
  AuthProvider: ({ children }: any) => children,
  getToken: () => "test-token",
  authHeaders: () => ({}),
  notifyAuthChange: () => {},
}));

import UsersPage from "./users/page";
import IntegrationsPage from "./integrations/page";
import EolPage from "./eol/page";

/* ------------------------------------------------------------------ *
 * A real HTTP transport, one route table per test
 * ------------------------------------------------------------------ */

const HTML_PROXY_PAGE = '<!doctype html><html><head><title>502 Bad Gateway</title></head><body><h1>502 Bad Gateway</h1><p>nginx</p></body></html>';

/** A proxy 200: status says success, the body is somebody else's error page. */
function htmlOk(): Response {
  return new Response(HTML_PROXY_PAGE, { status: 200, headers: { "content-type": "text/html; charset=utf-8" } });
}
/** A 200 whose body is valid JSON but not the shape the route promises. */
function jsonBody(value: unknown): Response {
  return new Response(JSON.stringify(value), { status: 200, headers: { "content-type": "application/json" } });
}
/** A well-formed 2xx. */
function ok(value: unknown): Response {
  return jsonBody(value);
}
/** The backend's own 404 for an unrouted path, so a miss is loud in a test. */
function notFound(path: string): Response {
  return jsonBody({ error: `no fixture for ${path}`, code: "NOT_FOUND" });
}

type Route = (path: string) => Response;
let routes: Record<string, Route> = {};

function route(path: string, fn: Route) {
  routes[path] = fn;
}

beforeEach(() => {
  installDomStub();
  localStorage.clear();
  routes = {};
  vi.stubGlobal("fetch", vi.fn(async (input: unknown) => {
    const url = String(input);
    const path = url.replace(/^https?:\/\/[^/]+\/api\/v1/, "");
    return (routes[path] ?? notFound(path))(path);
  }));
});

const hosts: Array<{ unmount(): void }> = [];
afterEach(() => {
  while (hosts.length) hosts.pop()!.unmount();
  vi.unstubAllGlobals();
});

function mount<P extends object>(Component: (p: P) => unknown, props: P, seam?: unknown): any {
  const host = createHookHost(Component, props, seam ? { seam } : {});
  hosts.push(host);
  return host;
}

/** Render, let every real promise chain settle, render again. */
async function pump(host: any, rounds = 16): Promise<void> {
  host.render();
  for (let i = 0; i < rounds; i++) await Promise.resolve();
  host.render();
}

/* ------------------------------------------------------------------ *
 * Observables: the page's own output, not its source
 * ------------------------------------------------------------------ */

/** The title of the page's own empty state, or null when it renders none. */
function emptyStateTitles(host: any): string[] {
  const out: string[] = [];
  walk(host.tree(), (el) => {
    if (el.type === EmptyState && typeof el.props.title === "string") out.push(el.props.title);
    return undefined;
  });
  return out;
}

/** The page-level error banner's message, or null. */
function pageErrorMessage(host: any): string | null {
  const el = findNode(host.tree(), (e) => e.type === ErrorState && typeof e.props.message === "string");
  return el ? String(el.props.message) : null;
}

/** The popup toast's message, or null. */
function toastMessage(host: any): string | null {
  const el = findNode(host.tree(), (e) => e.type === PopupToast && typeof e.props.message === "string");
  return el && el.props.message ? String(el.props.message) : null;
}

/** Props the page hands its own child components — proof it kept rendering. */
function hasProp(host: any, key: string, value: unknown): boolean {
  return !!findNode(host.tree(), (el) => el.props[key] === value);
}

/** Assertive live regions the page announces, in document order. */
function alertText(host: any): string {
  const parts: string[] = [];
  walk(host.tree(), (el) => {
    if (el.props.role === "alert" || el.props.role === "status") parts.push(nodeText(el));
    return undefined;
  });
  return parts.join(" | ");
}

/* ------------------------------------------------------------------ *
 * Fixtures — the shapes the backend actually sends
 * ------------------------------------------------------------------ */

// users/routes.ts GET / -> res.json({ users, total, roles, source })
const USER_ROWS = [
  { id: "u1", email: "admin@vmr.local", role: "SuperAdmin", mfaEnabled: true, createdAt: "2026-01-01T00:00:00.000Z", tenantId: "t_default" },
  { id: "u2", email: "analyst@vmr.local", role: "Analyst", mfaEnabled: false, createdAt: "2026-01-02T00:00:00.000Z", tenantId: "t_default" },
];
function stubUsers(body: () => Response) {
  route("/users", body);
}

// integration/routes.ts GET /dispatches -> { dispatches, total }
//                      GET /logs      -> { logs, dispatches, total }
const DISPATCH_ROWS = [
  { id: "d1", provider: "wazuh", url: "https://wazuh.example/manager", ok: true, status: 200, event: "finding.dispatched", format: "CEF", timestamp: "2026-09-26T09:00:00.000Z", latencyMs: 42 },
];
function stubIntegrations(body: () => Response) {
  route("/integrations/dispatches?limit=5", body);
  // The page's documented fallback: if the dispatches window is unreadable it
  // retries /logs, so BOTH have to be broken for "unreadable" to be the truth.
  route("/integrations/logs?limit=5", body);
  route("/findings?status=open", () => ok({ findings: [] }));
}

// inventory/routes.ts GET / -> { devices, total, online, offline, source }
const DEVICE_ROWS = [
  { id: "dev-1", hostname: "WIN-EOL-01", os: "Windows", osVersion: "2012 R2", group: "fleet", lifecycle: { state: "eol", daysSinceEol: 210, osBuild: "7601" } },
];
function stubEol(overrides: Record<string, () => Response> = {}) {
  route("/devices", overrides["/devices"] ?? (() => ok({ devices: DEVICE_ROWS, total: 1, online: 0, offline: 1, source: "db" })));
  route("/lifecycle/summary", overrides["/lifecycle/summary"] ?? (() => ok({ fleetPctEol: 100, meanDaysPastEol: 210, kevOnEol: 1, exceptionCoverage: 0, byState: { eol: 1 }, generatedAt: "2026-09-26T00:00:00.000Z" })));
  route("/lifecycle/horizons?within=90", overrides["/lifecycle/horizons?within=90"] ?? (() => ok([])));
  route("/lifecycle/horizons?within=180", overrides["/lifecycle/horizons?within=180"] ?? (() => ok([])));
  route("/lifecycle/horizons?within=365", overrides["/lifecycle/horizons?within=365"] ?? (() => ok([])));
  route("/lifecycle/exceptions", overrides["/lifecycle/exceptions"] ?? (() => ok({ exceptions: [] })));
  // lifecycle/routes.ts GET /feed -> getFeedStatus(): an explicit verdict.
  route("/lifecycle/feed", overrides["/lifecycle/feed"] ?? (() => ok({
    updatedAt: "2026-09-26T00:00:00.000Z", status: "ok", detail: "12 added, 88 updated", rows: 3412,
    products: { ubuntu: { ok: true, rows: 12, writeFailures: 0, error: null, at: "2026-09-26T00:00:00.000Z", lastSuccessAt: "2026-09-26T00:00:00.000Z", runId: "lf_0" } },
    staleProducts: [], runId: "lf_0",
  })));
}

/* ================================================================== *
 * Users & RBAC
 * ================================================================== */

describe("users page — a malformed 200 is an error, not an empty directory", () => {
  it("renders the roster the route actually sent", async () => {
    stubUsers(() => ok({ users: USER_ROWS, total: 2, roles: [], source: "db" }));
    const host = mount(UsersPage, {});
    await pump(host);
    expect(treeHasText(host.tree(), "admin@vmr.local")).toBe(true);
    expect(treeHasText(host.tree(), "analyst@vmr.local")).toBe(true);
    expect(emptyStateTitles(host)).toEqual([]);
    expect(toastMessage(host)).toBeNull();
  });

  it("still renders 'No users found' for an EXPLICITLY empty roster", async () => {
    // The control that keeps the fix honest: `{ users: [] }` is a real answer
    // and must keep reading as a clean directory.
    stubUsers(() => ok({ users: [], total: 0, roles: [], source: "db" }));
    const host = mount(UsersPage, {});
    await pump(host);
    expect(emptyStateTitles(host)).toEqual(["No users found"]);
    expect(toastMessage(host)).toBeNull();
  });

  it.each([
    ["an HTML proxy page", htmlOk],
    ["a JSON body with no users key", () => jsonBody({})],
    ["a JSON body whose users is not a list", () => jsonBody({ users: "everyone" })],
    ["JSON null", () => new Response("null", { status: 200, headers: { "content-type": "application/json" } })],
    ["an empty 200 body", () => new Response("", { status: 200, headers: { "content-type": "application/json" } })],
  ])("shows an error and NOT the empty-directory claim for %s", async (_label, body) => {
    stubUsers(body);
    const host = mount(UsersPage, {});
    await pump(host);

    // The operator is told, in their own words, that the read failed...
    const message = toastMessage(host);
    expect(message, "no error was surfaced for a malformed 200").toBeTruthy();
    expect(String(message)).toMatch(/not an empty result/i);
    // ...and is NOT told the directory is empty.
    expect(emptyStateTitles(host)).not.toContain("No users found");
    // ...and the page did not crash: it is still rendering its own chrome.
    expect(hasProp(host, "title", "Users & RBAC"), "the page stopped rendering after the malformed read").toBe(true);
    expect(hasProp(host, "title", "Create user")).toBe(true);
  });
});

/* ================================================================== *
 * Integrations
 * ================================================================== */

describe("integrations page — an unreadable dispatch window is an error, not a silent SIEM", () => {
  it("renders the dispatch rows the route actually sent", async () => {
    stubIntegrations(() => ok({ dispatches: DISPATCH_ROWS, total: 1 }));
    const host = mount(IntegrationsPage, {});
    await pump(host);
    expect(treeHasText(host.tree(), "finding.dispatched")).toBe(true);
    expect(treeHasText(host.tree(), /1 most recent shown/)).toBe(true);
    expect(treeHasText(host.tree(), "Dispatch history unavailable")).toBe(false);
  });

  it("still renders the empty window for an EXPLICITLY empty dispatch list", async () => {
    stubIntegrations(() => ok({ dispatches: [], total: 0 }));
    const host = mount(IntegrationsPage, {});
    await pump(host);
    expect(treeHasText(host.tree(), /No dispatches/)).toBe(true);
    expect(treeHasText(host.tree(), "Dispatch history unavailable")).toBe(false);
  });

  it.each([
    ["an HTML proxy page", htmlOk],
    ["a JSON body with no dispatches key", () => jsonBody({})],
    ["a JSON body whose dispatches is not a list", () => jsonBody({ dispatches: 0 })],
  ])("announces an error and drops the empty-log claim for %s", async (_label, body) => {
    stubIntegrations(body);
    const host = mount(IntegrationsPage, {});
    await pump(host);

    // Assertive, so a screen reader hears it too.
    expect(alertText(host), "the failed read was not announced").toMatch(/not an empty result/i);
    // The empty claim is the harmful part: it tells the operator to go debug
    // their SIEM config when the API never answered.
    expect(treeHasText(host.tree(), /No dispatches/)).toBe(false);
    expect(treeHasText(host.tree(), "No Wazuh dispatches yet")).toBe(false);
  });
});

/* ================================================================== *
 * Lifecycle / EOL
 * ================================================================== */

describe("eol page — a malformed 200 is an error, not a clean fleet", () => {
  it("renders the at-risk roster the route actually sent", async () => {
    stubEol();
    const host = mount(EolPage, {}, QueryParamsReader);
    await pump(host);
    expect(treeHasText(host.tree(), "WIN-EOL-01")).toBe(true);
    expect(pageErrorMessage(host)).toBeNull();
    expect(emptyStateTitles(host)).not.toContain("No end-of-life hosts");
  });

  it("still renders 'No end-of-life hosts' when the roster is EXPLICITLY empty", async () => {
    stubEol({ "/devices": () => ok({ devices: [], total: 0, online: 0, offline: 0, source: "db" }) });
    const host = mount(EolPage, {}, QueryParamsReader);
    await pump(host);
    expect(emptyStateTitles(host)).toContain("No end-of-life hosts");
    expect(pageErrorMessage(host)).toBeNull();
  });

  it.each([
    ["an HTML proxy page", htmlOk],
    ["a JSON body with no devices key", () => jsonBody({})],
    ["a JSON body whose devices is not a list", () => jsonBody({ devices: {} })],
  ])("shows the page error and NOT 'No end-of-life hosts' for %s", async (_label, body) => {
    stubEol({ "/devices": body });
    const host = mount(EolPage, {}, QueryParamsReader);
    await pump(host);

    expect(pageErrorMessage(host), "the page rendered no error banner").toBeTruthy();
    expect(emptyStateTitles(host), "the page claimed a clean fleet on a failed read").not.toContain("No end-of-life hosts");
    // The page did not crash, and the summary stats it did read are still there.
    expect(hasProp(host, "title", "Lifecycle")).toBe(true);
    expect(hasProp(host, "label", "Fleet % EOL")).toBe(true);
  });

  it("drops the empty-window claim when a horizon read is unusable", async () => {
    // "No releases reach end of life in this window" is a statement about the
    // fleet's replacement plan, not about what the API managed to send.
    stubEol({ "/lifecycle/horizons?within=90": () => jsonBody({}) });
    const host = mount(EolPage, {}, QueryParamsReader);
    await pump(host);
    expect(treeHasText(host.tree(), "No releases reach end of life in this window")).toBe(false);
    expect(pageErrorMessage(host)).toBeTruthy();
  });

  it("keeps the lifecycle feed's own ok/degraded distinction untouched by any of this", async () => {
    // Regression guard on the seam this task had to share the file with: the
    // feed strips are the SERVER's verdict, and nothing about the response
    // contract may turn an unreadable feed into a degraded one (or a clean one).
    const degraded = {
      updatedAt: new Date().toISOString(), status: "degraded",
      detail: "1/2 products failed: debian", rows: 3412,
      products: {
        debian: { ok: false, rows: 0, writeFailures: 0, error: "v1 http 500, v0 http 500", at: null, lastSuccessAt: "2026-08-01T00:00:00.000Z", runId: "lf_0" },
        rhel: { ok: true, rows: 10, writeFailures: 0, error: null, at: new Date().toISOString(), lastSuccessAt: new Date().toISOString(), runId: "lf_0" },
      },
      staleProducts: ["debian"], runId: "lf_0",
    };
    stubEol();
    const degradedHost = mount(EolPage, {}, QueryParamsReader);
    routes["/lifecycle/feed"] = () => ok(degraded);
    await pump(degradedHost);
    expect(alertText(degradedHost)).toMatch(/Lifecycle feed degraded/);
    expect(treeHasText(degradedHost.tree(), "Lifecycle data as of")).toBe(false);

    // Same page, feed unreadable: the strips say NOTHING rather than claiming
    // health or inventing a degraded verdict.
    const brokenFeedHost = mount(EolPage, {}, QueryParamsReader);
    routes["/lifecycle/feed"] = htmlOk;
    await pump(brokenFeedHost);
    const announced = alertText(brokenFeedHost);
    expect(announced).not.toMatch(/Lifecycle feed degraded/);
    expect(announced).not.toMatch(/Lifecycle feed failed/);
    expect(announced).not.toMatch(/Lifecycle data as of/);
  });
});
