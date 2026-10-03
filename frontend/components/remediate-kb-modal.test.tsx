/**
 * The KB-fetch polling lifecycle (P2 Task 4 / BE-034, console half).
 *
 * `POST /api/v1/lifecycle/kb-fetch/:kb` used to await the whole transfer and
 * answer with the TERMINAL snapshot. It now answers 202 the instant the job is
 * durable: `{accepted:true, status:"queued", jobId, …}` and the bytes move in
 * the background. The modal therefore has to be told, by BEHAVIOUR, that:
 *
 *   1. a `queued` acceptance KEEPS POLLING. Before this change the poller only
 *      continued on `downloading`/`verifying`, so the new answer parked a job on
 *      screen that nothing was watching - the console silently stopped tracking
 *      its own fetch, forever, with no error anywhere.
 *   2. `ready` stops the poller and re-runs the shared KB-lookup refresh (the
 *      freshly cached MSU has to reach the list, or the row stays "not
 *      deployable" and the task it was fetched for still cannot dispatch).
 *   3. `error` stops the poller and renders the SERVER's own message, and offers
 *      the air-gap upload path back.
 *   4. a status the server has never sent - `retrying`, `queued-2` - ALSO keeps
 *      polling. That is the point of the continuation being a NEGATIVE test
 *      (`else if (!isTerminalKbFetch(j.status)) pollKb(kb)`) rather than an
 *      allow-list: a status invented tomorrow must not silently orphan the job.
 *      A suite that only walked today's four statuses would not notice the
 *      positive-condition form being reintroduced.
 *   5. a KB nobody has asked to fetch runs no poller at all.
 *   6. the AFFORDANCE follows the same rule as the poller (added by the lane
 *      that found the dead row). Watching a status correctly while rendering
 *      nothing for it is the same silent failure one step further out, so
 *      "busy" is a negative test against the same ONE `isTerminalKbFetch` - and
 *      the server's own `idle` (no job, nothing cached) is explicitly NOT work
 *      in progress, so a KB it reports idle is never locked up.
 *
 * Every case is driven through the test-only hook host (lib/hook-host.ts), so
 * these are the REAL component, the REAL `setInterval` the operator's browser
 * would run, and the REAL requests the console would issue - assertions read the
 * element tree and the request log, never the source file. The bodies below are
 * the shapes the backend actually writes (lib/msu-job.ts `MsuJobRecord`, the
 * accepted snapshot in modules/lifecycle/routes.ts).
 *
 * The vacuity guard matters here more than usual. "No further poll" is
 * satisfied by a component that never started one, or by one that never
 * rendered the row at all - the same trap that let a whole deleted route pass a
 * 404 test. So EVERY polling case below proves, in the same test and on the same
 * clock, that a poller IS live: either a fetch is observed firing, or the
 * assertion is bracketed either side of the interval boundary (999 ms: nothing,
 * 1000 ms: a request), or a second press on the same control demonstrably
 * starts one. The two affordance cases (6) are guarded from the other end: the
 * SAME section is proved live before the state changes, every control claimed
 * absent was armed and seen first, and the row is then repainted into a real
 * terminal state - so "the row has no controls" cannot be satisfied by a row
 * that was never there.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { allText, createHookHost, findNode, installDomStub, nodeText, treeHasText, walk } from "../lib/hook-host";

vi.mock("./api", async () => {
  const actual = await vi.importActual<any>("./api");
  return { ...actual, fetchApi: vi.fn() };
});

import { fetchApi } from "./api";
import { RemediateKbModal } from "./remediate-kb-modal";

const api = vi.mocked(fetchApi);

/* ------------------------------------------------------------------ fixtures */

const KB = "5000001";
const CVE = "CVE-2026-12345";
const JOB = "msujob_1a2b3c4d5e";

/** The finding the modal is opened for: an OS finding, so a KB is the fix. */
const finding = {
  id: "f_1",
  deviceId: "dev-web-07",
  status: "open",
  vulnerability: { cveId: CVE, pkg: "", severity: "high", fixedVersion: `KB${KB}` },
  evidenceJson: { os: { fullBuild: "10.0.19045.4291", fixedBuild: "10.0.19045.4291" } },
};

/**
 * A `MsuJobRecord` projection - the durable snapshot the poll endpoint answers
 * with, which is byte-for-byte the accepted shape the POST returns (`{accepted:
 * true, ...record}`), so one builder serves both and no test invents a field
 * the server does not send.
 */
const job = (over: Record<string, unknown> = {}) => ({
  jobId: JOB,
  kb: KB,
  status: "queued",
  percent: null,
  bytes: 0,
  totalBytes: null,
  errorCode: null,
  error: null,
  file: null,
  sha256: null,
  downloadUrl: null,
  cveId: CVE,
  attempts: 0,
  createdAt: "2026-09-26T10:00:00.000Z",
  updatedAt: "2026-09-26T10:00:00.000Z",
  startedAt: null,
  finishedAt: null,
  ...over,
});

/**
 * The server's answer for a KB with no job and nothing in the catalog: the
 * literal body `getFetchStatus` builds (backend/src/lib/msu-fetch.ts) and the
 * documented last case of GET /lifecycle/kb-fetch/:kb. Deliberately NOT a
 * `job()` projection - `MsuJobStatus` has no `idle` (lib/msu-job.ts says so in
 * as many words), so this body is spelled out rather than borrowed.
 */
const idleFetch = () => ({ kb: KB, status: "idle", percent: null, bytes: 0, totalBytes: null, error: null });

/** The KB lookup the modal auto-runs on open, and again on every `ready`. */
const lookupBody = (catalogued: string[]) => ({
  kbs: [KB],
  catalogued,
  source: "msrc",
  articles: [{ kb: KB, match: "best", product: "2026-09 Security Update (KB5000001)", rebootRequired: false }],
  bestKb: KB,
});

/* -------------------------------------------------------------- server script */

/** What POST /lifecycle/kb-fetch/:kb answers (the 202 accepted snapshot). */
let postAnswer: any = { accepted: true, ...job() };
/** What each successive GET /lifecycle/kb-fetch/:kb answers; last one repeats. */
let pollScript: any[] = [];
/** From which lookup call on, the server reports the KB as cached. 0 = never. */
let cataloguedFromLookup = 0;
let lookupCalls = 0;

/* ------------------------------------------------------------------ harness */

let active: any = null;

const mount = (): any => {
  active = createHookHost(RemediateKbModal, {
    finding,
    canAct: true,
    onClose: () => {},
    onCreated: () => {},
  });
  return active;
};

/**
 * Render, drain the promise chain the component started, render again.
 *
 * Render FIRST: effects - and therefore every request they issue - only start
 * inside a render pass, so draining microtasks before the first pass waits on a
 * chain that has not begun. The second render is what paints the state the
 * settled fetches produced.
 */
async function pump(host: any, rounds = 24): Promise<void> {
  host.render();
  for (let i = 0; i < rounds; i++) await Promise.resolve();
  host.render();
}

/**
 * Advance the modal's own 1s poll interval and let the resulting request (and
 * anything it kicks off) land. `vi.advanceTimersByTimeAsync` awaits the
 * microtask queue at every tick, so a fetch that resolves immediately is fully
 * applied by the time `pump` returns - no real waiting, no sleep, no flake.
 */
async function tick(host: any, ms = POLL_MS): Promise<void> {
  await vi.advanceTimersByTimeAsync(ms);
  await pump(host);
}

/** The component's documented poll cadence; asserted as a boundary in test 1. */
const POLL_MS = 1000;

type Req = { path: string; method: string };
const reqs = (): Req[] =>
  api.mock.calls.map((c) => ({ path: String(c[0]), method: String((c[1] as any)?.method ?? "GET").toUpperCase() }));

/** Poll requests the modal issued for `kb` - the poller, counted at the wire. */
const pollCount = (kb = KB): number =>
  reqs().filter((r) => r.method === "GET" && r.path === `/lifecycle/kb-fetch/${kb}`).length;
const postCount = (kb = KB): number =>
  reqs().filter((r) => r.method === "POST" && r.path === `/lifecycle/kb-fetch/${kb}`).length;
/** The shared KB-lookup refresh - the modal runs it on open and on every `ready`. */
const lookupCount = (): number => reqs().filter((r) => r.path.startsWith("/lifecycle/kb-lookup/")).length;

/** The whole rendered tree's text, children AND slot props (hook-host's allText). */
const text = (host: any): string => allText(host.tree());

/**
 * The control the modal rendered for `label`.
 *
 * Deliberately not a bare `findNode`: several controls sit in a wrapper whose
 * CONCATENATED descendant text equals the label (`<span class="flex gap-2">` +
 * `<Button>Fetch link</Button>`), and the depth-first walk reaches the wrapper
 * first. Reading `props` off the wrapper would assert nothing about a button, so
 * the innermost element that actually carries the handler wins.
 */
function labelTargets(host: any, label: string): any[] {
  const hits: any[] = [];
  walk(host.tree(), (el) => {
    if (nodeText(el).trim() === label) hits.push(el);
  });
  return hits;
}
function buttonByLabel(host: any, label: string): any {
  const hits = labelTargets(host, label);
  const el = hits.find((h) => typeof h.props.onPress === "function") ?? null;
  if (!el) throw new Error(`remediate-kb-modal: no "${label}" control in the rendered tree`);
  return el;
}
const hasButton = (host: any, label: string): boolean =>
  labelTargets(host, label).some((h) => typeof h.props.onPress === "function");

/** The MSU progress bar the modal renders for a busy fetch, by its own label. */
const progressBar = (host: any, status: string): any =>
  findNode(host.tree(), (e) => e.props["aria-label"] === `MSU ${status} KB${KB}`);

/** The air-gap drop zone the modal renders for a busy fetch, by its own label. */
const dropZone = (host: any): any =>
  findNode(host.tree(), (e) => e.props["aria-label"] === `Drop the KB${KB} .msu file here, or activate to browse`);

/** The paste-a-link field, by its own label. */
const pasteField = (host: any): any =>
  findNode(host.tree(), (e) => e.props["aria-label"] === `Direct .msu link for KB${KB}`);

/**
 * The KB's own fetch row, as evidence the surface under test really is on
 * screen. A polling assertion on an unrendered row proves nothing, so every
 * case below calls this first.
 */
function assertRowIsRendered(host: any): void {
  expect(treeHasText(host.tree(), `KB${KB}`), "the KB row is not in the rendered tree").toBe(true);
  expect(hasButton(host, "Fetch from Microsoft"), "the Fetch control is not in the rendered tree").toBe(true);
}

const pressFetch = (host: any): void => {
  host.act(() => buttonByLabel(host, "Fetch from Microsoft").props.onPress());
};

/* ------------------------------------------------------------------- set-up */

beforeEach(() => {
  installDomStub();
  api.mockReset();
  lookupCalls = 0;
  cataloguedFromLookup = 0;
  postAnswer = { accepted: true, ...job() };
  pollScript = [job()];
  api.mockImplementation(async (path: string, init?: any) => {
    const p = String(path);
    if (p.startsWith("/lifecycle/kb-lookup/")) {
      lookupCalls += 1;
      const cached = cataloguedFromLookup > 0 && lookupCalls >= cataloguedFromLookup;
      return lookupBody(cached ? [KB] : []);
    }
    if (p.startsWith("/lifecycle/kb-fetch/") && String(init?.method ?? "GET").toUpperCase() === "POST") {
      return postAnswer;
    }
    if (p.startsWith("/lifecycle/kb-fetch/")) {
      // Past the end of the script the last answer repeats, so "the poller
      // stopped" is decided by the request COUNT, never by a thrown lookup.
      const i = reqs().filter((r) => r.method === "GET" && r.path === p).length - 1;
      return pollScript[Math.min(i, pollScript.length - 1)];
    }
    return {};
  });
  vi.useFakeTimers();
});

afterEach(() => {
  // Unmount runs the component's own interval cleanup; a leaked fake interval
  // would otherwise fire into the next test's mock.
  if (active) {
    active.unmount();
    active = null;
  }
  vi.useRealTimers();
});

/* -------------------------------------------------------------------- tests */

describe("KB fetch: a queued acceptance is tracked to completion", () => {
  it("keeps polling a `queued` acceptance instead of stranding it on screen (P2 Task 4 regression)", async () => {
    // The 202 the new handler answers with, and a job that then walks the
    // states the worker persists. `queued` is the state that broke.
    postAnswer = { accepted: true, ...job({ status: "queued" }) };
    pollScript = [
      job({ status: "queued" }),
      job({ status: "downloading", percent: 40, bytes: 4194304 }),
      job({ status: "verifying", percent: 100, bytes: 10485760 }),
    ];

    const host = mount();
    await pump(host);
    assertRowIsRendered(host);
    expect(lookupCount()).toBe(1);

    pressFetch(host);
    await pump(host);

    // The acceptance reached the console, with the operator's own CVE on it.
    expect(postCount()).toBe(1);
    const post = api.mock.calls.find((c) => String((c[1] as any)?.method ?? "").toUpperCase() === "POST");
    expect((post?.[1] as any)?.json).toMatchObject({ cveId: CVE });
    // The modal is honest about what it is waiting for, not showing a transfer
    // that has not begun.
    expect(text(host)).toMatch(/Queued .* waiting for a download slot/);

    // ---- POSITIVE CONTROL, bracketed either side of the interval boundary.
    // Nothing has polled yet, and one tick short of the interval still does
    // not poll: so the two assertions below are about a TIMER, not a busy loop.
    expect(pollCount()).toBe(0);
    await tick(host, POLL_MS - 1);
    expect(pollCount()).toBe(0);

    // ...and one full interval DOES produce a request. This is the line the
    // pre-change component never reached: it started no poller for `queued`.
    await tick(host, 1);
    expect(pollCount()).toBe(1);

    // It is a live poller, not a single shot: it fires again, and again.
    await tick(host);
    expect(pollCount()).toBe(2);
    expect(text(host)).toMatch(/Downloading from Microsoft Catalog.*40%/);
    await tick(host);
    expect(pollCount()).toBe(3);
    expect(text(host)).toMatch(/Verifying checksum/);
  });

  it("shows a queued acceptance as live work, with no second way to start it", async () => {
    // A queued job is outstanding work, so the console has to present it as such:
    // a progress row, and no control that would submit the same transfer twice
    // (the server would either queue a duplicate job or answer `accepted:false`
    // for a KB it already has an active job for - either way a wasted press).
    postAnswer = { accepted: true, ...job({ status: "queued" }) };
    pollScript = [job({ status: "queued" })];

    const host = mount();
    await pump(host);
    assertRowIsRendered(host);

    // Arm the paste-a-link path so its submit button is the control under test.
    host.act(() => buttonByLabel(host, "paste direct link").props.onPress());
    const field = findNode(host.tree(), (e) => e.props["aria-label"] === `Direct .msu link for KB${KB}`);
    expect(field, "the direct-link field is not in the rendered tree").not.toBeNull();
    host.act(() => (field!.props.onChange as (v: string) => void)("https://download.windowsupdate.com/d/msu.msu"));

    // POSITIVE CONTROL: idle KB, typed link - the re-submit control is present
    // and enabled, so "absent later" is the busy state, not a missing control.
    expect(buttonByLabel(host, "Fetch link").props.isDisabled).toBe(false);

    pressFetch(host);
    await pump(host);

    // The queued job is on screen as work in progress, not as a dead row. This
    // is the assertion the pre-change component fails: its busy test did not
    // know `queued`, so a queued acceptance rendered no progress row at all.
    expect(progressBar(host, "queued"), "no progress bar for a queued job").not.toBeNull();
    expect(text(host)).toMatch(/Queued .* waiting for a download slot/);

    // No second route to the same transfer while the job is outstanding: the
    // one-click Fetch is gone, and so is the paste re-submit (the whole paste
    // block is withdrawn behind the same busy test, which is why the button's
    // own isDisabled carries a term that can never be true - see the report).
    expect(hasButton(host, "Fetch from Microsoft")).toBe(false);
    expect(hasButton(host, "Fetch link")).toBe(false);
    expect(
      findNode(host.tree(), (e) => e.props["aria-label"] === `Direct .msu link for KB${KB}`),
      "the direct-link field is still offered while a fetch is outstanding",
    ).toBeNull();
  });
});

describe("KB fetch: terminal states stop the poller", () => {
  it("stops on `ready` and re-runs the shared KB lookup refresh", async () => {
    postAnswer = { accepted: true, ...job({ status: "queued" }) };
    pollScript = [
      job({ status: "downloading", percent: 60, bytes: 6291456 }),
      job({ status: "ready", percent: 100, bytes: 10485760, file: "KB5000001.msu", sha256: "a".repeat(64), startedAt: "2026-09-26T10:00:01.000Z", finishedAt: "2026-09-26T10:00:40.000Z" }),
    ];

    const host = mount();
    await pump(host);
    assertRowIsRendered(host);
    pressFetch(host);
    await pump(host);
    expect(lookupCount()).toBe(1); // the open-time lookup, nothing else yet

    // POSITIVE CONTROL: mid-flight the poller is live and the refresh has NOT
    // fired - so the "refresh ran" assertion below cannot pass vacuously.
    await tick(host);
    expect(pollCount()).toBe(1);
    expect(text(host)).toMatch(/60%/);
    expect(lookupCount()).toBe(1);

    await tick(host);
    expect(pollCount()).toBe(2);
    expect(text(host)).toMatch(/Ready for dispatch/);
    // The cached MSU has to reach the shared lookup or the row stays
    // "not deployable" and the task it was fetched for still cannot dispatch.
    expect(lookupCount()).toBe(2);
    // Terminal: the row is no longer presented as work in progress.
    expect(progressBar(host, "downloading")).toBeNull();
    expect(text(host)).not.toMatch(/Downloading from Microsoft Catalog/);

    // And the poller is genuinely gone: five more intervals change nothing.
    const polls = pollCount();
    const looks = lookupCount();
    for (let i = 0; i < 5; i++) await tick(host);
    expect(pollCount()).toBe(polls);
    expect(lookupCount()).toBe(looks);
  });

  it("renders the refreshed lookup's own answer, so the KB becomes dispatchable", async () => {
    // The refresh's value is only real if the modal repaints from it. This
    // server only reports the KB as cached from the SECOND lookup on - i.e. only
    // after the fetch settled.
    cataloguedFromLookup = 2;
    postAnswer = { accepted: true, ...job({ status: "queued" }) };
    pollScript = [
      job({ status: "downloading", percent: 10, bytes: 1048576 }),
      job({ status: "ready", percent: 100, bytes: 10485760 }),
    ];

    const host = mount();
    await pump(host);
    // Before: nothing cached, and the row asks for a fetch.
    expect(treeHasText(host.tree(), "0 of 1 mapped KBs cached")).toBe(true);
    assertRowIsRendered(host);

    pressFetch(host);
    await pump(host);
    await tick(host);
    expect(pollCount()).toBe(1); // positive control: the poller was live

    await tick(host);
    expect(pollCount()).toBe(2);
    expect(lookupCount()).toBe(2);
    // The refreshed answer, painted: cached now, and the fetch section is gone
    // because there is nothing left to fetch.
    expect(treeHasText(host.tree(), "1 of 1 mapped KB(s) cached")).toBe(true);
    expect(hasButton(host, "Fetch from Microsoft")).toBe(false);
  });

  it("stops on `error` and shows the server's own message, not an invented one", async () => {
    const SERVER_ERROR = "Authenticode signature is not valid (SIGNATURE_INVALID) - the catalog entry for this KB is corrupt";
    postAnswer = { accepted: true, ...job({ status: "queued" }) };
    pollScript = [
      job({ status: "downloading", percent: 90, bytes: 9437184 }),
      job({ status: "error", percent: null, bytes: 9437184, error: SERVER_ERROR, errorCode: "SIGNATURE_INVALID", finishedAt: "2026-09-26T10:00:12.000Z" }),
    ];

    const host = mount();
    await pump(host);
    assertRowIsRendered(host);
    pressFetch(host);
    await pump(host);

    // POSITIVE CONTROL: the poller was live and the row was reporting progress.
    await tick(host);
    expect(pollCount()).toBe(1);
    expect(text(host)).toMatch(/90%/);

    await tick(host);
    expect(pollCount()).toBe(2);
    // The server's own words, verbatim, and none of the console's own prose.
    expect(text(host)).toContain(SERVER_ERROR);
    expect(text(host)).not.toMatch(/Network error/);
    // An errored fetch is not reported as work in progress any more.
    expect(text(host)).not.toMatch(/Downloading from Microsoft Catalog/);
    expect(progressBar(host, "downloading")).toBeNull();
    // ...and the air-gap way out is offered back: an error OPENS the upload
    // panel (its control therefore reads "hide upload") and drops the file zone.
    expect(hasButton(host, "hide upload")).toBe(true);
    expect(
      findNode(host.tree(), (e) => e.props["aria-label"] === `Drop the KB${KB} .msu file here, or activate to browse`),
      "the air-gap drop zone is not offered after a failed fetch",
    ).not.toBeNull();
    expect(hasButton(host, "paste direct link")).toBe(true);

    // `error` is terminal: no refresh, and five more intervals change nothing.
    const polls = pollCount();
    const looks = lookupCount();
    for (let i = 0; i < 5; i++) await tick(host);
    expect(pollCount()).toBe(polls);
    expect(lookupCount()).toBe(looks);
  });
});

describe("KB fetch: the poll continuation is a negative test", () => {
  it("keeps polling on a status the server has never sent", async () => {
    // Nothing in the backend emits `retrying` or `queued-2` today. They are
    // exactly the inputs that separate a fail-safe continuation
    // (`!isTerminalKbFetch(status)`) from the allow-list it replaced: an
    // allow-list form stops polling the moment a new state is invented, and the
    // job is orphaned with no error. This test is the one that would notice.
    postAnswer = { accepted: true, ...job({ status: "queued" }) };
    pollScript = [
      job({ status: "retrying", percent: null, bytes: 0 }),
      job({ status: "queued-2", percent: null, bytes: 0 }),
      job({ status: "retrying", percent: null, bytes: 0 }),
      job({ status: "ready", percent: 100, bytes: 10485760 }),
    ];

    const host = mount();
    await pump(host);
    assertRowIsRendered(host);
    pressFetch(host);
    await pump(host);

    // An unknown state is not a terminal one: the poller fires and KEEPS firing.
    // Three non-terminal answers the modal has never heard of, three requests.
    await tick(host);
    expect(pollCount()).toBe(1);
    await tick(host);
    expect(pollCount()).toBe(2);
    await tick(host);
    expect(pollCount()).toBe(3);

    // Only a real terminal state ends it, and then the refresh runs.
    await tick(host);
    expect(pollCount()).toBe(4);
    expect(lookupCount()).toBe(2);
    expect(text(host)).toMatch(/Ready for dispatch/);
    const polls = pollCount();
    for (let i = 0; i < 3; i++) await tick(host);
    expect(pollCount()).toBe(polls);
  });

  it("never claims a terminal state the server did not report", async () => {
    // The companion half of the property above. Treating an unknown status as
    // "not busy" is survivable (the poller runs); treating it as terminal is
    // not, so this locks the honest floor: no Ready, no error, no invented
    // message, and the job is still being tracked.
    postAnswer = { accepted: true, ...job({ status: "queued" }) };
    pollScript = [job({ status: "retrying", percent: null, bytes: 0, error: null })];

    const host = mount();
    await pump(host);
    assertRowIsRendered(host);
    pressFetch(host);
    await pump(host);
    await tick(host);
    expect(pollCount()).toBe(1);

    expect(text(host)).not.toMatch(/Ready for dispatch/);
    expect(text(host)).not.toMatch(/Downloading from Microsoft Catalog/);
    expect(text(host)).not.toMatch(/Verifying checksum/);
    // Still being tracked, so a second interval is still requested.
    await tick(host);
    expect(pollCount()).toBe(2);
  });
});

describe("KB fetch: no status means no poller of its own", () => {
  it("a KB nobody asked to fetch starts no poller - and the same clock demonstrably polls after a press", async () => {
    postAnswer = { accepted: true, ...job({ status: "queued" }) };
    pollScript = [job({ status: "queued" })];

    const host = mount();
    await pump(host);
    assertRowIsRendered(host);

    // Idle: the row is on screen, the open-time lookup ran, and the modal
    // polled nothing at all across five intervals.
    expect(lookupCount()).toBe(1);
    expect(progressBar(host, "queued")).toBeNull();
    expect(progressBar(host, "downloading")).toBeNull();
    for (let i = 0; i < 5; i++) await tick(host);
    expect(pollCount()).toBe(0);
    expect(postCount()).toBe(0);
    expect(lookupCount()).toBe(1);

    // POSITIVE CONTROL, same host and same clock: press Fetch and the very next
    // interval does produce a request. So "no poll above" was the component's
    // decision, not a dead test.
    pressFetch(host);
    await pump(host);
    await tick(host);
    expect(pollCount()).toBe(1);
  });

  it("treats a status-less answer as NON-terminal, so it polls rather than freezing", async () => {
    // A body that parses but carries no `status` is not evidence of completion.
    // The modal therefore (a) records the job as still downloading rather than
    // blank, and (b) keeps polling until a real terminal state arrives. Asserted
    // here because it is the other half of `!isTerminalKbFetch(undefined)` and
    // the reason the negative form is the safe one.
    postAnswer = { accepted: true, kb: KB }; // no `status` field at all
    pollScript = [job({ status: "ready", percent: 100, bytes: 10485760 })];

    const host = mount();
    await pump(host);
    assertRowIsRendered(host);
    pressFetch(host);
    await pump(host);

    // The optimistic row is showing work, not a dead end.
    expect(progressBar(host, "downloading")).not.toBeNull();
    expect(text(host)).toMatch(/Downloading from Microsoft Catalog/);
    expect(text(host)).not.toMatch(/Ready for dispatch/);

    // A poller IS running, which is the claim under test.
    await tick(host);
    expect(pollCount()).toBe(1);

    // ...and it ends only on a real terminal state.
    expect(text(host)).toMatch(/Ready for dispatch/);
    expect(lookupCount()).toBe(2);
    const polls = pollCount();
    for (let i = 0; i < 3; i++) await tick(host);
    expect(pollCount()).toBe(polls);
  });
});

describe("KB fetch: the busy affordance is the same derivation as the poller", () => {
  it("presents an unknown status as live work instead of a dead row", async () => {
    // The affordance half of the property the poll continuation already has.
    // The poller had become a negative test (`!isTerminalKbFetch`) while `busy`
    // stayed an allow-list of today's four states, so the two could disagree:
    // the console kept watching a transfer it had nothing to show for. The
    // symptom is a row with a bare KB number on it - no bar, no Fetch, no
    // upload, no drop zone - and not one error anywhere.
    //
    // `retrying` is a state no backend emits (nothing in JOB_STATUSES writes
    // it), which is exactly why it is the interesting input: it separates a
    // fail-safe busy test from an allow-list that has to be re-extended every
    // time the vocabulary grows.
    postAnswer = { accepted: true, ...job({ status: "queued" }) };
    pollScript = [
      job({ status: "retrying", percent: null, bytes: 0 }),
      job({ status: "retrying", percent: null, bytes: 0 }),
      job({ status: "ready", percent: 100, bytes: 10485760 }),
    ];

    const host = mount();
    await pump(host);
    // POSITIVE CONTROL, before anything changes: the fetch section itself is
    // on screen, asking for a fetch. "The row has no controls below" can only
    // ever mean a decision, never a missing section.
    assertRowIsRendered(host);

    // Arm every control the busy state is about to withdraw, and see each one
    // first - so each "gone" below is a decision, not a control that was never
    // rendered in the first place.
    host.act(() => buttonByLabel(host, "Upload MSU instead").props.onPress());
    expect(dropZone(host), "the drop zone is not renderable before the press").not.toBeNull();
    host.act(() => buttonByLabel(host, "paste direct link").props.onPress());
    const field = pasteField(host);
    expect(field, "the direct-link field is not in the rendered tree").not.toBeNull();
    host.act(() => (field!.props.onChange as (v: string) => void)("https://download.windowsupdate.com/d/msu.msu"));
    expect(buttonByLabel(host, "Fetch link").props.isDisabled).toBe(false);

    pressFetch(host);
    await pump(host);
    expect(pollCount()).toBe(0);
    await tick(host);
    expect(pollCount()).toBe(1);

    // THE CLAIM: a state the console has no prose for is still work in
    // progress, so it renders as work - the same derivation the poller runs.
    expect(progressBar(host, "retrying"), "no progress bar for an unknown status").not.toBeNull();
    // Honest about it: the server's own name, and no invented claim that bytes
    // are moving when it never said so (the `downloading` prose is a claim
    // about a download; an unknown state is not one).
    expect(text(host)).toContain("Working");
    expect(text(host)).toContain("retrying");
    expect(text(host)).not.toMatch(/Downloading from Microsoft Catalog/);
    expect(text(host)).not.toMatch(/Ready for dispatch/);
    expect(text(host)).not.toMatch(/Queued .* waiting for a download slot/);

    // ...and nothing is left for the operator to press on a dead row: no
    // second route to a transfer that is genuinely running.
    expect(hasButton(host, "Fetch from Microsoft")).toBe(false);
    expect(hasButton(host, "Fetch link")).toBe(false);
    expect(pasteField(host), "the direct-link field is still offered mid-transfer").toBeNull();
    expect(hasButton(host, "Upload MSU instead")).toBe(false);
    expect(hasButton(host, "hide upload")).toBe(false);
    expect(hasButton(host, "paste direct link")).toBe(false);
    expect(hasButton(host, "hide link")).toBe(false);
    expect(dropZone(host), "the air-gap drop zone is still offered mid-transfer").toBeNull();

    // A second identical answer changes nothing: the affordance does not
    // flicker away, and the poller is still watching the same state.
    await tick(host);
    expect(pollCount()).toBe(2);
    expect(progressBar(host, "retrying")).not.toBeNull();

    // REPAINT CONTROL: the same row, still being asserted against, reaches a
    // real terminal state. So everything above was read off a live row.
    await tick(host);
    expect(pollCount()).toBe(3);
    expect(text(host)).toMatch(/Ready for dispatch/);
    expect(progressBar(host, "retrying")).toBeNull();
  });

  it("treats the server's `idle` answer as no work at all, so the KB is not locked", async () => {
    // `idle` is a real answer from the poll route, not a hypothetical: it is
    // `getFetchStatus`'s own body for a KB with no job and nothing in the
    // catalog, and the documented last case of GET /lifecycle/kb-fetch/:kb. It
    // is NOT a job state (lib/msu-job.ts says so in as many words) and it is
    // not outstanding work, so the negative busy test has to name it: read as
    // busy, a KB the server reports idle would wear a live-transfer bar and
    // offer the operator nothing at all - the one state where the console must
    // hand the controls BACK.
    postAnswer = { accepted: true, ...job({ status: "queued" }) };
    pollScript = [idleFetch()];

    const host = mount();
    await pump(host);
    assertRowIsRendered(host);
    pressFetch(host);
    await pump(host);
    await tick(host);
    expect(pollCount()).toBe(1); // the `idle` answer really landed

    // Not work in progress, and nothing invented about it.
    expect(progressBar(host, "idle"), "an `idle` KB is presented as a live transfer").toBeNull();
    expect(text(host)).not.toContain("Working");
    expect(text(host)).not.toMatch(/Downloading from Microsoft Catalog/);
    expect(text(host)).not.toMatch(/Queued .* waiting for a download slot/);

    // ...and not locked: the row is back to offering what it offers for a KB
    // nobody has started, which is what `assertRowIsRendered` proved on the
    // very same host before the press.
    expect(hasButton(host, "Fetch from Microsoft")).toBe(true);
    expect(hasButton(host, "Upload MSU instead")).toBe(true);
    expect(hasButton(host, "paste direct link")).toBe(true);
  });
});
