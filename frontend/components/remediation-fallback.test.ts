/**
 * Track D - the offline-fallback affordance, BEHAVIOURALLY.
 *
 * What this file used to be: a source-grep contract. It read
 * `app/remediations/page.tsx` and `components/remediation-fallback.ts` off
 * disk and asserted that certain CHARACTERS appeared somewhere in them
 * (`toContain("onPress={() => resolveFallback(t)}")`,
 * `toContain("disabled={!versionPinned}")`, `not.toContain("fetch(")`). Those
 * assertions pass if the text sits in a comment, a dead branch or a different
 * component, and fail the moment a handler is renamed - they proved the source
 * contains some characters, never that pressing the button resolves anything.
 *
 * What it is now: the REAL page component, driven through the test-only React
 * hook host (lib/hook-host.ts - real hook semantics, real element tree, real
 * unrendered props), plus the real pure helper. The operator's press is
 * `props.onPress()`; the observable effects are the requests the page issues
 * (mocked `components/api` boundary), the text the page renders, and the
 * enabled/disabled state of its own buttons. See lib/hook-host.ts for exactly
 * what the host does and does not reproduce (no mounting of HeroUI children,
 * so assertions read the page's own props/children, not DOM).
 *
 * The server half of the mirror (POST /remediations/:id/fallback-resolve
 * accept/refuse) is behaviourally locked by
 * backend/src/modules/remediation/offline-fallback.test.ts; the accept/refuse
 * table below is the same contract, asserted against the client mirror.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Alert, Chip } from "@heroui/react";
import { createHookHost, findNode, installDomStub, nodeText, treeHasText, walk } from "../lib/hook-host";
import { QueryParamsReader } from "../lib/filter-query";
import { capabilityFor, isRoleOnlyRefusal, minRoleFor } from "./rbac";
import { owningTooltip, tooltipReason } from "../lib/a11y-model";
import {
  isFallbackCandidate,
  isLocateVersionFailureMirror,
  fallbackSignalOf,
  resultPayloadOf,
  LOCATE_FAILURE_SOURCE,
  FALLBACK_ERROR_CODES,
} from "./remediation-fallback";

// ---------------------------------------------------------------- page harness

const nav = vi.hoisted(() => ({ url: "", lastUrl: null as string | null, sp: null as URLSearchParams | null }));
vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: () => {}, replace: () => {}, back: () => {}, prefetch: () => {} }),
  usePathname: () => "/remediations",
  useSearchParams: () => {
    if (nav.sp === null || nav.lastUrl !== nav.url) {
      nav.lastUrl = nav.url;
      nav.sp = new URLSearchParams(nav.url);
    }
    return nav.sp;
  },
}));

const USER = vi.hoisted(() => ({ current: { email: "operator@vmr.local", role: "Operator" } }));
vi.mock("./auth", () => ({
  // STABLE identity: a fresh user object per call changes useRole's dep arrays
  // and re-fires the page's load effect on every render.
  useAuth: () => ({ user: USER.current, loaded: true, isSuperAdmin: USER.current.role === "SuperAdmin", load: () => {} }),
  AuthProvider: ({ children }: any) => children,
  getToken: () => "test-token",
  authHeaders: () => ({}),
  notifyAuthChange: () => {},
}));

vi.mock("./api", async () => {
  const actual = await vi.importActual<any>("./api");
  return { ...actual, fetchApi: vi.fn(), fetchRaw: vi.fn(), getApiBase: () => "" };
});

import { fetchApi, fetchRaw } from "./api";
import RemediationsPage from "../app/remediations/page";

const api = vi.mocked(fetchApi);
const raw = vi.mocked(fetchRaw);

/** The `Response`-shaped object fetchRaw's caller actually reads. */
const jsonResponse = (status: number, body: any) => ({
  ok: status >= 200 && status < 300,
  status,
  statusText: status === 200 ? "OK" : "Error",
  json: async () => body,
});

const LOCATE_STDOUT = "E: Unable to locate package openssl";
const RESOLVE_PARAMS = { pkg: "openssl", kind: "deb", targetVersion: "1.1.1n-0+deb11u5", sha256: "b".repeat(64) };
const RESOLVE_BUNDLE = { origin: "security.debian.org", url: "https://security.debian.org/debian/pool/openssl.deb", sha256: "b".repeat(64), size: 8123 };

/** A queue row as the server serialises it (sqlite sends JSON as a string). */
const failedTask = (over: any = {}) => ({
  id: "t_fb1",
  status: "failed",
  action: "pkg_update",
  deviceId: "dev_fb1",
  findingId: "f_fb1",
  paramsJson: JSON.stringify({ pkg: "openssl", targetVersion: "1.1.1n-0+deb11u5" }),
  resultJson: JSON.stringify({ exitCode: 100, stdout: LOCATE_STDOUT }),
  createdAt: "2026-01-01T00:00:00.000Z",
  updatedAt: "2026-01-01T00:00:00.000Z",
  ...over,
});

/** Rows the mocked queue endpoint serves; set before mounting. */
let queue: any[] = [];
/** What POST .../fallback-resolve answers; set before pressing. */
let resolveAnswer: { status: number; body: any } = { status: 200, body: { taskId: "t_fb1", params: RESOLVE_PARAMS, bundle: RESOLVE_BUNDLE } };

const mount = (): any => createHookHost(RemediationsPage, {}, { seam: QueryParamsReader });

/** Render, drain the promise chain the load effect started, settle again. */
async function pump(host: any, rounds = 14): Promise<void> {
  host.render();
  for (let i = 0; i < rounds; i++) await Promise.resolve();
  host.render();
}

/** Every "Resolve fallback" control the page rendered, in tree order. */
const resolveButtons = (host: any): any[] => {
  const out: any[] = [];
  walk(host.tree(), (el) => {
    if (el.props["aria-label"] === "Resolve fallback") out.push(el);
  });
  return out;
};

const resolveButton = (host: any): any | null => resolveButtons(host)[0] ?? null;

/**
 * The bundle-review card's create control (found by its own visible label AND
 * its own handler: the label text is also carried by the tooltip's focusable
 * wrapper, and reading that wrapper's props would assert nothing about the
 * button).
 */
function createButton(host: any): any {
  const el = findNode(
    host.tree(),
    (e) => nodeText(e).trim() === "Create offline install task" && typeof e.props.onPress === "function",
  );
  if (!el) throw new Error("remediations page: no 'Create offline install task' control in the rendered tree");
  return el;
}

/** POSTs the page made to the task-create endpoint (never the GET queue). */
const createPosts = () => api.mock.calls.filter((c) => String(c[0]) === "/remediations" && (c[1] as any)?.method === "POST");

/** Every request URL the page issued, in order, over both API helpers. */
const allRequests = (): string[] => [...api.mock.calls, ...raw.mock.calls].map((c) => String(c[0]));

/** Every request the page issued that was not a plain read. */
const nonGetRequests = (): Array<{ url: string; method: string }> =>
  [...api.mock.calls, ...raw.mock.calls].map((c) => ({
    url: String(c[0]),
    method: String((c[1] as any)?.method ?? "GET"),
  })).filter((r) => r.method !== "GET");

/** The toast text the page is currently showing (PopupToast's `message` prop). */
function toastMessage(host: any): string {
  const el = findNode(host.tree(), (e) => typeof e.props.message === "string" && e.props.message !== "");
  return String(el?.props.message ?? "");
}

/** An element of the page's own tree that IS the given HeroUI component. */
function isComponentOfType(type: unknown) {
  return (el: { type: unknown }) => el.type === type;
}

beforeEach(() => {
  installDomStub();
  localStorage.clear();
  nav.url = "";
  nav.lastUrl = null;
  nav.sp = null;
  USER.current = { email: "operator@vmr.local", role: "Operator" };
  queue = [failedTask()];
  resolveAnswer = { status: 200, body: { taskId: "t_fb1", params: RESOLVE_PARAMS, bundle: RESOLVE_BUNDLE } };
  api.mockReset();
  raw.mockReset();
  api.mockImplementation(async (path: string) => {
    const p = String(path);
    if (p.startsWith("/remediations?")) return { tasks: queue, total: queue.length };
    if (p === "/remediations/counts") return { counts: {}, total: queue.length };
    if (p === "/remediations/digest") return null;
    if (p === "/devices") return { devices: [{ id: "dev_fb1", hostname: "FB-HOST-1" }] };
    if (p === "/findings") return { findings: [] };
    if (p === "/settings") return { settings: {} };
    if (p === "/remediations") return { task: { id: "t_new_offline" } };
    return {};
  });
  raw.mockImplementation(async () => jsonResponse(resolveAnswer.status, resolveAnswer.body) as unknown as Response);
  vi.useFakeTimers();
});

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

// ------------------------------------------------------------ visibility rule

describe("the Resolve fallback control appears exactly when the server would accept the resolve", () => {
  it("offers an enabled control on a failed locate/version task, and pressing it POSTs fallback-resolve", async () => {
    const host = mount();
    await pump(host);

    const btn = resolveButton(host);
    expect(btn, "no 'Resolve fallback' control rendered for a failed locate failure").not.toBeNull();
    expect(btn.props.disabled).toBeFalsy();
    expect(typeof btn.props.onPress).toBe("function");

    host.act(() => btn.props.onPress());
    await pump(host);

    // The press reached the endpoint - by URL, not by matching source text.
    expect(raw).toHaveBeenCalledTimes(1);
    expect(String(raw.mock.calls[0][0])).toBe("/remediations/t_fb1/fallback-resolve");
    expect((raw.mock.calls[0][1] as any).method).toBe("POST");
  });

  it("shows the control for every result shape the server gate accepts (mirrors the backend predicate)", async () => {
    const accepted = [
      { exitCode: 100, stdout: LOCATE_STDOUT },
      { exitCode: 1, stdout: "No match for argument: openssl" },
      { exitCode: 1, stdout: "ERROR: unable to select packages: openssl (no such package)" },
      { exitCode: 1, errorCode: "PACKAGE_NOT_MIRRORED" },
      { exitCode: 1, errorCode: "UPSTREAM_UNAVAILABLE" },
      { exitCode: 127, errorCode: "TOOL_MISSING" },
      { exitCode: 127, stdout: "winget : command not found" },
      { exitCode: 1, errorDetail: "fetch failed: 404" },
    ];
    for (const [i, resultJson] of accepted.entries()) {
      queue = [failedTask({ id: `t_ok_${i}`, resultJson: JSON.stringify(resultJson) })];
      const host = mount();
      await pump(host);
      expect(resolveButton(host), `no control for accepted result ${JSON.stringify(resultJson)}`).not.toBeNull();
    }
  });

  it("renders NO control for a failed task the server would 409 (no locate/version signal)", async () => {
    queue = [failedTask({ resultJson: JSON.stringify({ exitCode: 1, stdout: "connection timed out" }) })];
    const host = mount();
    await pump(host);
    expect(resolveButtons(host)).toHaveLength(0);
    expect(treeHasText(host.tree(), "Resolve fallback")).toBe(false);
  });

  it("renders NO control on a non-failed row, even with the same locate text", async () => {
    for (const status of ["success", "pending_approval", "dispatched", "verified"]) {
      queue = [failedTask({ status })];
      const host = mount();
      await pump(host);
      expect(resolveButtons(host), `control shown on a ${status} row`).toHaveLength(0);
    }
  });

  it("shows a disabled control (with the DERIVED role reason) to a Viewer instead of nothing", async () => {
    USER.current = { email: "viewer@vmr.local", role: "Viewer" };
    const host = mount();
    await pump(host);

    const btn = resolveButton(host);
    expect(btn, "a read-only role gets no affordance at all").not.toBeNull();
    expect(btn.props.disabled).toBe(true);
    /* FE-040. This asserted the literal "Requires Operator role to resolve
       fallback" — a hand-written restatement of the minimum, which is the
       defect the row is about. Nothing is transcribed here: the sentence is
       READ OFF THE TREE and each of its three load-bearing parts is checked
       against the table. The `does` clause is a per-row override by design
       (FE-010), so it is deliberately not compared — transcribing it beside
       the code is the habit this replaces. */
    const drawn = tooltipReason(owningTooltip(host.tree(), btn));
    expect(drawn, "the disabled control carries no explanation at all").not.toBe("");

    // POSITIVE CONTROL: the same table composes a sentence for this refusal
    // and composes NONE for the role that is allowed, so the three checks
    // below cannot all pass because the derivation stopped running.
    const refused = capabilityFor("Viewer", "resolve_fallback");
    expect(refused.allowed, "Viewer must be refused fallback-resolve").toBe(false);
    expect(refused.reason, "the table composes no sentence for a refused role").not.toBe("");
    expect(capabilityFor("Operator", "resolve_fallback").reason, "a permitted role gets no refusal").toBe("");

    expect(drawn, `the refusal does not name the action: ${drawn}`).toMatch(/^Resolve fallback: \S/);
    expect(drawn, `the refusal does not carry the table's minimum: ${drawn}`).toContain(`Requires the ${minRoleFor("resolve_fallback")} role`);
    expect(drawn, `the refusal does not name the reader: ${drawn}`).toContain("you are signed in as Viewer");
    expect(isRoleOnlyRefusal(drawn), `the refusal names a role and nothing else: ${drawn}`).toBe(false);
    expect(minRoleFor("resolve_fallback"), "the fallback-resolve route is Operator+ (an in-route bulkRoleOrder check)").toBe("Operator");
  });
});

// ------------------------------------------------- resolve -> review -> create

describe("pressing Resolve fallback renders the review card from the server's own answer", () => {
  it("merges params+bundle and shows origin, URL, SHA256, package and the failure signal", async () => {
    const host = mount();
    await pump(host);
    host.act(() => resolveButton(host).props.onPress());
    await pump(host);

    expect(treeHasText(host.tree(), "Fallback bundle ready - review before installing")).toBe(true);
    // Bundle half (bundle.*)
    expect(treeHasText(host.tree(), RESOLVE_BUNDLE.origin)).toBe(true);
    expect(treeHasText(host.tree(), RESOLVE_BUNDLE.url)).toBe(true);
    expect(treeHasText(host.tree(), RESOLVE_BUNDLE.sha256)).toBe(true);
    // Params half (params.*) - proves the two objects really merged onto one row
    expect(treeHasText(host.tree(), RESOLVE_PARAMS.pkg)).toBe(true);
    expect(treeHasText(host.tree(), RESOLVE_PARAMS.kind)).toBe(true);
    expect(treeHasText(host.tree(), RESOLVE_PARAMS.targetVersion)).toBe(true);
    // The signal line is the failure text the operator is looking at
    expect(treeHasText(host.tree(), "failure signal: Unable to locate package")).toBe(true);
    // The tenant opt-in flag is named where the gate bites
    expect(treeHasText(host.tree(), "allowThirdPartyFallback")).toBe(true);
  });

  it("renders the card with the HeroUI Alert + Chip components, not bare divs", async () => {
    const host = mount();
    await pump(host);
    host.act(() => resolveButton(host).props.onPress());
    await pump(host);

    const alert = findNode(host.tree(), (e) => isComponentOfType(Alert)(e) && e.props.status === "warning");
    expect(alert, "bundle card is not a HeroUI <Alert status=warning>").not.toBeNull();
    const chip = findNode(host.tree(), (e) => isComponentOfType(Chip)(e) && e.props.color === "warning");
    expect(chip, "bundle card has no HeroUI <Chip color=warning>").not.toBeNull();
  });

  it("creates the offline install task from the approve flow with merged params, then drops the card", async () => {
    const host = mount();
    await pump(host);
    host.act(() => resolveButton(host).props.onPress());
    await pump(host);

    const btn = createButton(host);
    expect(btn.props.disabled).toBeFalsy();
    host.act(() => btn.props.onPress());
    await pump(host);

    expect(createPosts()).toHaveLength(1);
    const body = (createPosts()[0][1] as any).json;
    expect(body).toEqual({
      deviceId: "dev_fb1",
      action: "offline_pkg_install",
      params: {
        pkg: RESOLVE_PARAMS.pkg,
        kind: RESOLVE_PARAMS.kind,
        sha256: RESOLVE_BUNDLE.sha256,
        url: RESOLVE_BUNDLE.url,
        targetVersion: RESOLVE_PARAMS.targetVersion,
      },
      findingId: "f_fb1",
    });
    expect(toastMessage(host)).toMatch(/pending approval/);
    // The resolved bundle is consumed: the review card is gone.
    expect(treeHasText(host.tree(), "Fallback bundle ready - review before installing")).toBe(false);
  });

  it("S8: an unpinned bundle disables the create control and issues NO doomed POST", async () => {
    resolveAnswer = {
      status: 200,
      body: { taskId: "t_fb1", params: { ...RESOLVE_PARAMS, targetVersion: "latest" }, bundle: RESOLVE_BUNDLE },
    };
    const host = mount();
    await pump(host);
    host.act(() => resolveButton(host).props.onPress());
    await pump(host);

    const btn = createButton(host);
    expect(btn.props.disabled).toBe(true);
    expect(treeHasText(host.tree(), "Pinned version required")).toBe(true);
    expect(treeHasText(host.tree(), "not 'latest'")).toBe(true);
    // The tooltip says why the control is inert, instead of leaving the
    // operator to guess.
    expect(treeHasText(host.tree(), "Disabled - the bundle has no pinned version")).toBe(true);
    expect(toastMessage(host)).toMatch(/Fallback bundle resolved/);

    // Even if the handler is reached, the guard refuses locally: the server
    // resolver 409s on a missing/'latest' targetVersion, so no request goes out.
    host.act(() => btn.props.onPress());
    await pump(host);
    expect(createPosts()).toHaveLength(0);
    expect(toastMessage(host)).toMatch(/Cannot create the offline install task/);
  });

  it("S8: a bundle with no targetVersion at all is refused the same way", async () => {
    const { targetVersion, ...noVersion } = RESOLVE_PARAMS;
    resolveAnswer = { status: 200, body: { taskId: "t_fb1", params: noVersion, bundle: RESOLVE_BUNDLE } };
    const host = mount();
    await pump(host);
    host.act(() => resolveButton(host).props.onPress());
    await pump(host);

    expect(createButton(host).props.disabled).toBe(true);
    host.act(() => createButton(host).props.onPress());
    await pump(host);
    expect(createPosts()).toHaveLength(0);
  });

  it("dismissing the review card removes it and the bundle is not re-posted", async () => {
    const host = mount();
    await pump(host);
    host.act(() => resolveButton(host).props.onPress());
    await pump(host);
    expect(treeHasText(host.tree(), "Fallback bundle ready - review before installing")).toBe(true);

    const dismiss: any = findNode(host.tree(), (e) => nodeText(e).trim() === "Dismiss" && typeof e.props.onPress === "function");
    expect(dismiss, "no Dismiss control on the review card").not.toBeNull();
    host.act(() => dismiss.props.onPress());
    await pump(host);

    expect(treeHasText(host.tree(), "Fallback bundle ready - review before installing")).toBe(false);
    expect(createPosts()).toHaveLength(0);
  });

  it("a 403 from the resolver is reported honestly and creates no card", async () => {
    resolveAnswer = { status: 403, body: { error: "forbidden", reason: "tenant has not opted in" } };
    const host = mount();
    await pump(host);
    host.act(() => resolveButton(host).props.onPress());
    await pump(host);

    expect(treeHasText(host.tree(), "Fallback bundle ready - review before installing")).toBe(false);
    expect(toastMessage(host)).toMatch(/tenant has not opted in/);
    expect(createPosts()).toHaveLength(0);
  });

  it("the console never downloads bundle bytes: no request is made for the resolved URL or digest", async () => {
    const host = mount();
    await pump(host);
    host.act(() => resolveButton(host).props.onPress());
    await pump(host);
    host.act(() => createButton(host).props.onPress());
    await pump(host);

    // The allowlist/redirect/byte-fetch rules belong to the server; prove the UI
    // stays out of it by checking what it actually asked for.
    const issued = allRequests();
    expect(issued.some((u) => u.includes("/agent/offline-pkg/"))).toBe(false);
    expect(issued.some((u) => u.includes(RESOLVE_BUNDLE.sha256))).toBe(false);
    expect(issued.some((u) => u.includes("security.debian.org"))).toBe(false);
    // The whole flow writes exactly twice: the resolve and the task create.
    expect(nonGetRequests().sort((a, b) => a.url.localeCompare(b.url))).toEqual([
      { method: "POST", url: "/remediations" },
      { method: "POST", url: "/remediations/t_fb1/fallback-resolve" },
    ]);
  });
});

// ------------------------------------------------------- mirror lock (helper)

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const readSrc = (rel: string) => fs.readFileSync(path.join(repoRoot, rel), "utf-8");

describe("mirror lock: frontend predicate stays in step with backend isLocateVersionFailure", () => {
  /**
   * The ONE assertion in this file that still reads a source file, kept
   * deliberately: the two predicates live in different processes and different
   * languages with NO shared module (the backend one is inside
   * `remediation/agent-offline-routes.ts`, a side-effect-free router module
   * whose export the frontend still cannot import), so the only way to detect a
   * one-sided edit is to compare the two literals. Everything else about the mirror is asserted below as BEHAVIOUR
   * (decisions on real payloads) and server-side by
   * backend/src/modules/remediation/offline-fallback.test.ts. A differential
   * test would have to import the whole backend app graph (express + Prisma +
   * every route module) into a DOM-less frontend suite, which is not a test
   * seam - it is a different process.
   */
  it("backend regex source equals the frontend LOCATE_FAILURE_SOURCE", () => {
    const backend = readSrc("../backend/src/modules/remediation/agent-offline-routes.ts");
    const m = /\/\((.+?)\)\/i\.test\(blob\)/.exec(backend);
    expect(m, "backend isLocateVersionFailure regex not found - re-sync the mirror").toBeTruthy();
    expect(m![1]).toBe(LOCATE_FAILURE_SOURCE);
  });

  it("decides the server's accept table, and rejects everything the server 409s", () => {
    // The backend code allow-list, asserted as decisions rather than as source
    // text: every machine code the resolver coerces to a locate failure, every
    // signature phrase in LOCATE_FAILURE_SOURCE, and the exit-code arms.
    for (const code of FALLBACK_ERROR_CODES) {
      expect(isLocateVersionFailureMirror({ exitCode: 1, errorCode: code })).toBe(true);
    }
    expect(isLocateVersionFailureMirror({ exitCode: 100, stdout: "anything at all" })).toBe(true);
    expect(isLocateVersionFailureMirror({ exitCode: 127, stdout: "anything at all" })).toBe(true);
    // A negative control per arm: no signal text, no output, or a generic failure.
    expect(isLocateVersionFailureMirror({ exitCode: 100, stdout: "   " })).toBe(false);
    expect(isLocateVersionFailureMirror({ exitCode: 1, stdout: "connection timed out" })).toBe(false);
    expect(isLocateVersionFailureMirror({ exitCode: 1, errorCode: "PRECHECK_FAILED" })).toBe(false);
  });
});

describe("the fallback helper module stays pure and offline", () => {
  it("never touches the network and never mutates its input", () => {
    const spy = vi.fn();
    const g: any = globalThis;
    const had = Object.prototype.hasOwnProperty.call(g, "fetch");
    const original = g.fetch;
    g.fetch = spy;
    try {
      const payload = Object.freeze({ exitCode: 100, stdout: LOCATE_STDOUT });
      const task = Object.freeze({ id: "t_1", status: "failed", resultJson: JSON.stringify(payload) });
      expect(isFallbackCandidate(task)).toBe(true);
      expect(isLocateVersionFailureMirror(task.resultJson)).toBe(true);
      expect(fallbackSignalOf(task)).toContain("Unable to locate package");
      expect(resultPayloadOf(task)).toEqual({ exitCode: 100, stdout: LOCATE_STDOUT });
      expect(spy).not.toHaveBeenCalled();
    } finally {
      if (had) g.fetch = original;
      else delete g.fetch;
    }
  });

  it("ignores fetch ordering/redirects entirely: it has no transport of its own", () => {
    // 404-then-success candidate ordering lives in the server resolver
    // (backend/src/lib/offline-pkg-sources.ts + the fallback-resolve route).
    // The frontend only merges the Track C {params, bundle} shape, so its
    // decision is a pure function of the payload - the same payload always
    // decides the same way, with no I/O in between.
    const payload = { exitCode: 1, stdout: "No match for argument: openssl" };
    const first = isLocateVersionFailureMirror(payload);
    const second = isLocateVersionFailureMirror({ ...payload });
    expect(first).toBe(true);
    expect(second).toBe(first);
  });
});

describe("isFallbackCandidate visibility rule (pure predicate)", () => {
  it("shows for apt locate text (sqlite string payload)", () => {
    expect(isFallbackCandidate(failedTask())).toBe(true);
  });
  it("shows for yum/dnf no-match text (postgres object payload)", () => {
    const t = failedTask({ resultJson: { exitCode: 1, stdout: "No match for argument: foo" } });
    expect(isFallbackCandidate(t)).toBe(true);
  });
  it("shows for TOOL_MISSING (manager never ran - offline bundle needs no manager)", () => {
    const t = failedTask({ resultJson: { exitCode: 127, stdout: "winget : command not found", errorCode: "TOOL_MISSING" } });
    expect(isFallbackCandidate(t)).toBe(true);
  });
  it("shows for exit 127 with output even without signature phrases", () => {
    const t = failedTask({ resultJson: { exitCode: 127, stdout: "something broke" } });
    expect(isFallbackCandidate(t)).toBe(true);
  });
  it("shows for PACKAGE_NOT_MIRRORED / UPSTREAM_UNAVAILABLE codes", () => {
    expect(isFallbackCandidate(failedTask({ resultJson: { exitCode: 1, errorCode: "PACKAGE_NOT_MIRRORED" } }))).toBe(true);
    expect(isFallbackCandidate(failedTask({ resultJson: { exitCode: 1, errorCode: "UPSTREAM_UNAVAILABLE" } }))).toBe(true);
  });
  it("shows regardless of action (the endpoint judges the result, not the action)", () => {
    expect(isFallbackCandidate(failedTask({ action: "patch_install" }))).toBe(true);
  });
  it("hides on success / pending / dispatched rows even with locate text", () => {
    expect(isFallbackCandidate(failedTask({ status: "success" }))).toBe(false);
    expect(isFallbackCandidate(failedTask({ status: "pending_approval" }))).toBe(false);
    expect(isFallbackCandidate(failedTask({ status: "dispatched" }))).toBe(false);
  });
  it("hides on failed tasks with no locate/version signature", () => {
    expect(isFallbackCandidate(failedTask({ resultJson: { exitCode: 1, stdout: "connection timed out" } }))).toBe(false);
    expect(isFallbackCandidate(failedTask({ resultJson: null }))).toBe(false);
    expect(isFallbackCandidate(failedTask({ resultJson: "not-json{{{" }))).toBe(false);
  });
  it("hides on null/garbage tasks", () => {
    expect(isFallbackCandidate(null)).toBe(false);
    expect(isFallbackCandidate(undefined)).toBe(false);
    expect(isFallbackCandidate("failed")).toBe(false);
  });
});

describe("isLocateVersionFailureMirror unit semantics", () => {
  it("matches version-not-found and 404 phrases", () => {
    expect(isLocateVersionFailureMirror({ exitCode: 1, stdout: "E: Version 2.0 of foo was not found" })).toBe(true);
    expect(isLocateVersionFailureMirror({ exitCode: 1, errorDetail: "fetch failed: 404" })).toBe(true);
    expect(isLocateVersionFailureMirror({ exitCode: 1, stdout: "No such package: bar" })).toBe(true);
  });
  it("returns the matched signal text, capped", () => {
    expect(fallbackSignalOf(failedTask())).toContain("Unable to locate package");
  });
  it("returns null without a payload", () => {
    expect(fallbackSignalOf(failedTask({ resultJson: null }))).toBeNull();
    expect(resultPayloadOf({})).toBeNull();
  });
});
