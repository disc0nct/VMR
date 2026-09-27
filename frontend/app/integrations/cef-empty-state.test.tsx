/**
 * P2 Task 13 — the CEF test control stays available for the scope it supports.
 *
 * The control this file is about exists for one job: prove the SIEM link works
 * BEFORE you have anything to send. Three states must all leave it usable, and
 * the two failure-shaped ones must not be dressed up as the third:
 *
 *   1. A CLEAN FLEET. No open findings at all. This is the case the control
 *      exists for, and the one that used to remove it: the action row was
 *      gated on `openFindings.length > 0`, so the only way to smoke-test the
 *      link was a fleet with something wrong on it.
 *   2. A POPULATED FLEET. The picker shows, and the event names a real finding.
 *   3. A FAILED READ. The findings request 500s, or a proxy answers 200 with
 *      HTML. Here the control must still be usable (it never needed the
 *      findings) AND the page must say the read failed — because the old
 *      `.catch(() => {})` plus `Array.isArray(d.findings) ? … : []` rendered a
 *      broken read as the note "No open findings", i.e. a failed read presented
 *      as a clean fleet.
 *
 * WHY EVERY ASSERTION HERE HAS A POSITIVE CONTROL. "The Viewer cannot dispatch"
 * passes if the page rendered nothing; "the synthetic probe is sent" passes if
 * the button was never there to click. So each test FIRST establishes the thing
 * exists — the button element is found in the page's own tree, its `disabled`
 * prop is read, the click produces an actual POST whose body is inspected — and
 * only then claims something about absence.
 *
 * `components/api` is NOT mocked, so the response contract under test is the
 * real one (`requireArrayField` and friends); only `fetch` is stubbed, with
 * real `Response` objects.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createHookHost, findNode, installDomStub, nodeText, treeHasText, walk } from "../../lib/hook-host";

vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: () => {}, replace: () => {}, back: () => {}, prefetch: () => {} }),
  usePathname: () => "/integrations",
  useSearchParams: () => new URLSearchParams(),
  useParams: () => ({}),
}));

// The only mock is the app's own session context: the hook host tracks no
// context (see lib/hook-host.ts), and the role table is not what is under test.
const USER = vi.hoisted(() => ({ current: { email: "analyst@vmr.local", role: "Analyst" } }));
vi.mock("../../components/auth", () => ({
  useAuth: () => ({ user: USER.current, loaded: true, isSuperAdmin: false }),
  AuthProvider: ({ children }: any) => children,
  getToken: () => "test-token",
  authHeaders: () => ({}),
  notifyAuthChange: () => {},
}));

import IntegrationsPage from "./page";

/* ------------------------------------------------------------------ *
 * The transport
 * ------------------------------------------------------------------ */

const json = (value: unknown, status = 200) =>
  new Response(JSON.stringify(value), { status, headers: { "content-type": "application/json" } });

const HTML_PROXY_200 = () =>
  new Response("<!doctype html><html><head><title>502</title></head><body>nginx</body></html>", {
    status: 200,
    headers: { "content-type": "text/html; charset=utf-8" },
  });

/** One open finding, shaped the way `GET /findings` returns it. */
const finding = (id: string, cve: string, risk: number) => ({
  id,
  status: "open",
  riskScore: risk,
  hostname: `host-of-${id}`,
  vulnerability: { cveId: cve },
});

/** What `GET /findings?status=open&limit=10` answers for a fleet of `total` open. */
function findingsBody(page: ReturnType<typeof finding>[], total = page.length) {
  return { findings: page, total, limit: 10, offset: 0, stats: { total }, scopedStats: { total }, source: "db" };
}

const EMPTY_DISPATCHES = { dispatches: [], total: 0 };

/** What the page's POST body was, per path. */
let posts: { path: string; body: any }[] = [];

beforeEach(() => {
  // The one DOM surface the harness provides (localStorage, document, window).
  // createHookHost installs it too, but the page reads localStorage in a
  // useState INITIALISER, which runs on the first render inside the host.
  installDomStub();
  localStorage.clear();
  posts = [];
  USER.current = { email: "analyst@vmr.local", role: "Analyst" };
  vi.stubGlobal("fetch", defaultFetch());
  vi.stubGlobal("URL", { createObjectURL: () => "blob:stub", revokeObjectURL: () => {} });
});

/**
 * The default wiring: the dispatch log and the findings read both succeed, with
 * `open` supplied by each test. Kept in one place so a test that only cares
 * about the findings read cannot accidentally break the dispatch poll (which is
 * a separate effect, and whose failure would otherwise blank the page).
 */
function defaultFetch(open: { kind: "list"; body: unknown } | { kind: "error"; status: number } | { kind: "html" } = { kind: "list", body: findingsBody([]) }) {
  return vi.fn(async (input: unknown, init?: any) => {
    const url = String(input);
    const path = url.replace(/^https?:\/\/[^/]+\/api\/v1/, "");
    if (path.startsWith("/integrations/dispatches") || path.startsWith("/integrations/logs")) return json(EMPTY_DISPATCHES);
    if (path.startsWith("/findings")) {
      if (open.kind === "error") return json({ error: "findings read failed", code: "INTERNAL" }, open.status);
      if (open.kind === "html") return HTML_PROXY_200();
      return json(open.body);
    }
    if ((init?.method || "GET").toUpperCase() === "POST") {
      let body: any = init?.body;
      try { body = JSON.parse(String(init?.body ?? "{}")); } catch { body = init?.body; }
      posts.push({ path, body });
      return json({ ok: true, stub: true, provider: "wazuh" });
    }
    return json({ error: `no fixture for ${path}` }, 404);
  });
}

const hosts: Array<{ unmount(): void }> = [];
afterEach(() => {
  while (hosts.length) hosts.pop()!.unmount();
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

/**
 * RENDER FIRST, THEN DRAIN. The findings read starts inside an effect, so a
 * drain before the first render waits on a chain that has not begun and every
 * assertion below would pass vacuously (see AGENTS.md, and
 * components/remediate-kb-modal.test.tsx for the run that cost 9 silently
 * passing tests).
 */
async function pump(host: any, rounds = 20): Promise<void> {
  host.render();
  for (let i = 0; i < rounds; i++) await Promise.resolve();
  host.render();
}

async function mount(): Promise<any> {
  const host = createHookHost(IntegrationsPage, {});
  hosts.push(host);
  await pump(host);
  return host;
}

/** The page's real "Test CEF Dispatch" button, or a thrown error naming the gap. */
function cefButton(host: any): any {
  const el = findNode(host.tree(), (e) => typeof e.props.onClick === "function" && nodeText(e).includes("Test CEF Dispatch"));
  if (!el) throw new Error("integrations page: the CEF dispatch control was not rendered at all");
  return el;
}

/** Click it and settle, returning the POST the page actually sent. */
async function clickCef(host: any): Promise<{ path: string; body: any } | undefined> {
  const before = posts.length;
  await host.act(() => cefButton(host).props.onClick());
  await pump(host);
  expect(posts.length, "the CEF control was clicked but no request was sent").toBeGreaterThan(before);
  return posts[posts.length - 1];
}

/** Every `Test connection` control on the six provider cards. */
function providerTestButtons(host: any): any[] {
  const out: any[] = [];
  walk(host.tree(), (el) => {
    if (el.props["aria-label"] === "Test connection" && typeof el.props.onClick === "function") out.push(el);
    return undefined;
  });
  return out;
}

/**
 * The page's own `role="alert"` text — the channel every failure on this page
 * speaks through, so an assertion about "the page said so" is about the a11y
 * surface an operator's screen reader would read, not about a class name.
 */
function cefNote(host: any): string {
  const out: string[] = [];
  walk(host.tree(), (el) => {
    if (el.props.role === "alert") out.push(nodeText(el));
    return undefined;
  });
  return out.join(" | ");
}

/**
 * The CEF dispatch RESULT line — the `role="status"` region the page announces
 * after a dispatch. Read through the role rather than a class name, so a
 * restyle cannot make this pass or fail for the wrong reason.
 */
function dispatchNote(host: any): string {
  const out: string[] = [];
  walk(host.tree(), (el) => {
    if (el.props.role === "status") out.push(nodeText(el));
    return undefined;
  });
  return out.filter((t) => /Dispatched|dispatch|NOT delivered/i.test(t)).join(" | ");
}

/* ================================================================== *
 * 1. A clean fleet — the control that exists FOR this case
 * ================================================================== */

describe("a fleet with no open findings — the CEF control is still there", () => {
  it("offers a labeled synthetic probe, and sends one when clicked", async () => {
    vi.stubGlobal("fetch", defaultFetch({ kind: "list", body: findingsBody([]) }));
    const host = await mount();

    // POSITIVE CONTROL 1: the control EXISTS and is enabled. Asserted by
    // finding the element and reading its own `disabled` prop, so a page that
    // rendered nothing at all cannot satisfy this.
    const btn = cefButton(host);
    expect(btn.props.disabled, "the CEF control rendered disabled for a write-tier role").toBeFalsy();

    // ...and the page says why a probe is what will be sent.
    expect(treeHasText(host.tree(), /synthetic probe/i)).toBe(true);

    // POSITIVE CONTROL 2: the click produced a real request, and its body is
    // the thing under test.
    const post = await clickCef(host);
    expect(post!.path).toContain("/integrations/wazuh/dispatch");
    expect(post!.body.format).toBe("CEF");
    const payload = post!.body.payload;
    // The synthetic payload must be UNMISTAKABLE in the event itself, not only
    // in the console's own sentence: this is what lands in the SIEM.
    expect(payload.synthetic).toBe(true);
    expect(payload.test).toBe(true);
    expect(payload.host).toBe("synthetic-probe");
    // And a real CVE-shaped label, so a SIEM rule keying on it is not handed
    // an empty string.
    expect(payload.cve).toMatch(/^CVE-/);
  });

  it("does NOT claim a finding when it sends a probe", async () => {
    vi.stubGlobal("fetch", defaultFetch({ kind: "list", body: findingsBody([]) }));
    const host = await mount();
    const post = await clickCef(host);
    // `findingId` is what downstream SIEM correlation joins on; a probe must not
    // carry one, or a probe event reads as remediation of a real finding.
    expect(post!.body.payload.findingId).toBeUndefined();
  });
});

/* ================================================================== *
 * 2. A populated fleet — the picker and the real event
 * ================================================================== */

describe("a fleet with open findings — the picker names a real one", () => {
  it("offers the finding and dispatches THAT finding, not a probe", async () => {
    const rows = [finding("f-open-1", "CVE-2026-0001", 91), finding("f-open-2", "CVE-2026-0002", 70)];
    vi.stubGlobal("fetch", defaultFetch({ kind: "list", body: findingsBody(rows) }));
    const host = await mount();

    // POSITIVE CONTROL: the picker is present, i.e. the page really read the
    // findings. Without it, a probe here would look correct by accident.
    expect(treeHasText(host.tree(), /CEF dispatch finding/i)).toBe(true);
    expect(treeHasText(host.tree(), /CVE-2026-0001/)).toBe(true);
    // The synthetic-probe copy must be GONE — it would contradict the picker.
    expect(treeHasText(host.tree(), /synthetic probe/i)).toBe(false);

    const post = await clickCef(host);
    expect(post!.body.payload.synthetic).toBeUndefined();
    expect(post!.body.payload.findingId).toBe("f-open-1");
    expect(post!.body.payload.cve).toBe("CVE-2026-0001");
    expect(post!.body.payload.host).toBe("host-of-f-open-1");
  });

  it("states how much of a paginated findings list the picker is drawing from", async () => {
    // 10 rows on screen out of 600 open. `GET /findings` caps at 500 with
    // `total` as the PRE-pagination count of the filtered set, so 600 is
    // reachable and the page must not read as though 10 were the fleet.
    const rows = Array.from({ length: 10 }, (_, i) => finding(`f-open-${i}`, `CVE-2026-1${String(i).padStart(3, "0")}`, 90));
    vi.stubGlobal("fetch", defaultFetch({ kind: "list", body: findingsBody(rows, 600) }));
    const host = await mount();

    // POSITIVE CONTROL: the picker rendered (so the count below is about the
    // real list, not about a page that rendered nothing).
    expect(treeHasText(host.tree(), /CVE-2026-1000/)).toBe(true);
    expect(treeHasText(host.tree(), /first 10 of 600 open findings/i)).toBe(true);
  });

  it.each([
    ["a smaller fleet than the page", 3, /first 3 of 3/],
    ["a list that is exactly the page", 10, /first 10 of 10/],
  ])("says nothing about truncation when the whole filtered set fits the page", async (_label, total, forbidden) => {
    const rows = Array.from({ length: Number(total) }, (_, i) => finding(`f-open-${i}`, `CVE-2026-2${String(i).padStart(3, "0")}`, 90));
    vi.stubGlobal("fetch", defaultFetch({ kind: "list", body: findingsBody(rows, Number(total)) }));
    const host = await mount();
    expect(treeHasText(host.tree(), /CVE-2026-2000/)).toBe(true);
    // The claim is only made when it is true. Announcing "first 10 of 10" on
    // every populated page would be noise that trains the reader to skip it.
    expect(treeHasText(host.tree(), forbidden)).toBe(false);
  });
});

/* ================================================================== *
 * 3. A failed read — the action survives, and the failure is not disguised
 * ================================================================== */

describe("a findings read that failed — the action survives and says so", () => {
  it.each([
    ["a 500 from the API", { kind: "error", status: 500 } as const],
    ["a 200 HTML proxy page", { kind: "html" } as const],
  ])("keeps the CEF control usable when the findings read returned %s", async (_label, mode) => {
    vi.stubGlobal("fetch", defaultFetch(mode));
    const host = await mount();

    // POSITIVE CONTROL: the control EXISTS and is enabled even though the read
    // failed — this is the behavioural claim, and it needs the element present
    // for it to mean anything.
    const btn = cefButton(host);
    expect(btn.props.disabled).toBeFalsy();

    // ...and clicking it really does dispatch the labeled probe.
    const post = await clickCef(host);
    expect(post!.body.payload.synthetic).toBe(true);
  });

  it("does not present a failed read as a fleet with nothing open", async () => {
    vi.stubGlobal("fetch", defaultFetch({ kind: "error", status: 500 }));
    const host = await mount();

    // The false empty is the defect: the old code rendered "No open findings —
    // Test CEF Dispatch will send a labeled synthetic probe event" out of a
    // read that never happened, so an operator read a broken pipeline as a
    // clean fleet.
    expect(treeHasText(host.tree(), /No open findings/i)).toBe(false);
    // POSITIVE CONTROL for the negative: the page DID say something here, and
    // the page is otherwise alive (the six provider cards are present).
    expect(providerTestButtons(host).length).toBe(6);
    expect(cefNote(host)).toMatch(/could not read open findings/i);
    // ...and the reader is still told the control is available, because it is.
    expect(cefNote(host)).toMatch(/still available/i);
  });

  it("distinguishes an empty fleet from an unreadable one on screen", async () => {
    // The control that keeps the fix honest: an explicit `[]` IS a real zero and
    // must keep reading as a clean fleet, or the new error state would train
    // operators to distrust a correct page.
    vi.stubGlobal("fetch", defaultFetch({ kind: "list", body: findingsBody([]) }));
    const host = await mount();
    expect(treeHasText(host.tree(), /No open findings/i)).toBe(true);
    expect(cefNote(host)).toBe("");
    expect(providerTestButtons(host).length).toBe(6);
  });
});

/* ================================================================== *
 * 3b. BE-045 — a 2xx is not a dispatch                                   *
 * ================================================================== */

/**
 * `defaultFetch`, with the dispatch POST's answer supplied per test. The rest of
 * the wiring (the findings read, the dispatch poll) is untouched, so a test
 * about the RESULT cannot pass by breaking the page.
 */
function fetchWithDispatchAnswer(
  answer: { status: number; body: unknown },
  open: ReturnType<typeof finding>[] = [finding("f-open-1", "CVE-2026-0001", 91)],
) {
  return vi.fn(async (input: unknown, init?: any) => {
    const url = String(input);
    const path = url.replace(/^https?:\/\/[^/]+\/api\/v1/, "");
    if (path.startsWith("/integrations/dispatches") || path.startsWith("/integrations/logs")) return json(EMPTY_DISPATCHES);
    if (path.startsWith("/findings")) return json(findingsBody(open));
    if ((init?.method || "GET").toUpperCase() === "POST") {
      let body: any = init?.body;
      try { body = JSON.parse(String(init?.body ?? "{}")); } catch { body = init?.body; }
      posts.push({ path, body });
      return json(answer.body, answer.status);
    }
    return json({ error: `no fixture for ${path}` }, 404);
  });
}

describe("BE-045: the CEF result is read from the receipt, not from the status code", () => {
  it("says DISPATCHED when the receipt says the SIEM took the event", async () => {
    vi.stubGlobal(
      "fetch",
      fetchWithDispatchAnswer({
        status: 200,
        body: {
          provider: "wazuh",
          delivered: true,
          status: 202,
          id: "evt-1",
          integration: { outcome: "delivered", reason: null, requestSent: true, providerStatus: 202, providerId: "evt-1" },
        },
      }),
    );
    const host = await mount();

    // POSITIVE CONTROL: the control EXISTS and is enabled, so the message below
    // is about the answer, not about a missing button.
    expect(cefButton(host).props.disabled).toBeFalsy();
    const post = await clickCef(host);
    expect(post!.body.format).toBe("CEF");

    expect(dispatchNote(host)).toMatch(/^Dispatched /);
    expect(dispatchNote(host)).toMatch(/CVE-2026-0001/);
    expect(dispatchNote(host)).toMatch(/HTTP 202/);
    expect(dispatchNote(host)).not.toMatch(/NOT delivered/i);
  });

  it("does NOT say DISPATCHED over an air-gapped 200 that delivered nothing", async () => {
    // The exact answer `POST /integrations/wazuh/dispatch` gives when WAZUH_URL is
    // unset. Pre-fix the page printed "Dispatched CEF for <CVE> to SIEM (stub if
    // no WAZUH_URL)" over it, which is the console repeating a delivery that never
    // happened.
    vi.stubGlobal(
      "fetch",
      fetchWithDispatchAnswer({
        status: 200,
        body: {
          provider: "wazuh",
          delivered: false,
          code: "INTEGRATION_NOT_CONFIGURED",
          error: "wazuh is not configured on this server, so no request was made and nothing was delivered.",
          integration: { outcome: "not-delivered", reason: "not-configured", requestSent: false, simulated: true, providerStatus: null, providerId: null },
        },
      }),
    );
    const host = await mount();

    // POSITIVE CONTROL: a request really was sent (clickCef asserts it), and the
    // control is present — so "the page did not say Dispatched" cannot be
    // satisfied by a page whose button never fired.
    expect(cefButton(host).props.disabled).toBeFalsy();
    await clickCef(host);

    expect(dispatchNote(host)).not.toMatch(/^Dispatched /);
    expect(dispatchNote(host)).toMatch(/NOT delivered/i);
    // ...and it names the reason, so the operator is not left guessing.
    expect(dispatchNote(host)).toMatch(/not-configured/);
  });

  it("does NOT say DISPATCHED when the receipt reports a refused delivery", async () => {
    vi.stubGlobal(
      "fetch",
      fetchWithDispatchAnswer({
        status: 503,
        body: {
          provider: "wazuh",
          delivered: false,
          code: "INTEGRATION_DELIVERY_REFUSED",
          error: "wazuh did not answer (connection failed or timed out).",
          integration: { outcome: "not-delivered", reason: "unreachable", retryable: true, requestSent: true, providerStatus: null },
        },
      }),
    );
    const host = await mount();
    expect(cefButton(host).props.disabled).toBeFalsy();
    await clickCef(host);
    // A 503 is not a 2xx, so this one is the pre-existing failure path — the
    // point is that it reads as a FAILURE and never as a dispatch.
    expect(dispatchNote(host)).toMatch(/failed|NOT delivered/i);
    expect(dispatchNote(host)).not.toMatch(/^Dispatched /);
  });
});

/* ================================================================== *
 * 4. Roles — a gate that is shown disabled, not one that vanishes
 * ================================================================== */

describe("the CEF dispatch is write-tier, and the gate is visible", () => {
  it.each(["Analyst", "Operator", "TenantAdmin", "SuperAdmin"])("lets %s dispatch", async (role) => {
    USER.current = { email: "a@vmr.local", role };
    vi.stubGlobal("fetch", defaultFetch({ kind: "list", body: findingsBody([finding("f-open-1", "CVE-2026-0001", 91)]) }));
    const host = await mount();

    // POSITIVE CONTROL: the control is present AND enabled for this role, so
    // the dispatch below is not vacuous.
    expect(cefButton(host).props.disabled, `${role} was denied a dispatch its role allows`).toBeFalsy();
    const post = await clickCef(host);
    expect(post!.path).toContain("/integrations/wazuh/dispatch");
  });

  it.each(["Auditor", "Viewer"])("shows %s the control DISABLED and sends nothing when clicked", async (role) => {
    USER.current = { email: "a@vmr.local", role };
    vi.stubGlobal("fetch", defaultFetch({ kind: "list", body: findingsBody([finding("f-open-1", "CVE-2026-0001", 91)]) }));
    const host = await mount();

    // POSITIVE CONTROL, and the point of the assertion: the button is RENDERED
    // for a read-only role rather than removed. A test that only checked for
    // absence would pass on a page that rendered nothing; this one cannot,
    // because it has just proved the element is here and is disabled.
    const btn = cefButton(host);
    expect(btn.props.disabled, `${role} was handed an ENABLED dispatch control`).toBe(true);
    // The reason is on the wrapper's title, so the operator learns why.
    const wrapper = findNode(host.tree(), (e) => typeof e.props.title === "string" && e.props.title.includes("Requires"));
    expect(String(wrapper?.props.title)).toMatch(/Operator role/);
    // Every provider card is present too, so "rendered nothing" is excluded.
    expect(providerTestButtons(host).length).toBe(6);

    // And the client's gate is not the only one: clicking still sends NO write.
    await host.act(() => btn.props.onClick());
    await pump(host);
    expect(posts.length, `${role} caused a dispatch POST`).toBe(0);
  });
});
