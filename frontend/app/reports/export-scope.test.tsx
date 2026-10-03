/**
 * P2 Task 13 — the reports page's export controls match the scope the API
 * actually grants, and an export is a file or it is nothing.
 *
 * Three separate claims, each of which was false or unproven before:
 *
 *   1. ROLE. `GET /reports/export/csv` is `requireRole(SuperAdmin, TenantAdmin,
 *      Analyst, Operator)`, so Auditor and Viewer always 403. The console's gate
 *      used to be a SECOND, independently written role list
 *      (`EXPORT_ROLES` in lib/report-exports) alongside `PERM_MAP.export_reports`
 *      in components/rbac — two tables for one fact, the drift this repo has
 *      paid for four times. Both now ask `roleCan`.
 *   2. SCOPE. `GET /reports/evidence/bundle.zip` answers 400 `deviceId query is
 *      required` for every non-SuperAdmin role, and 404 for a device the caller
 *      does not own. The page now refuses an id that is not in the list it
 *      offers, before spending the round trip — and the server still decides.
 *   3. THE FILE. `res.ok` is not "a file". A proxy 200 with an HTML body was
 *      saved as `vmr-findings-all.csv`, and for the bundle it was saved as a zip
 *      AND its SHA-256 was printed inline as `sha256(bundle.zip)` — an integrity
 *      attestation for bytes that are not a bundle, which is worse than none
 *      because it looks verified.
 *
 * THE VACUITY TRAP, AND THE POSITIVE CONTROL IN EVERY PERMISSION TEST. "The
 * Auditor does not see the CSV button" passes on a page that rendered nothing,
 * and passes again if the page is in an error state. So every role test here
 * first proves the Auditor's page is ALIVE and that the controls they MAY use
 * are present and enabled — the PDF generator, and the bundle control once a
 * device they own is picked. Only then does it claim something about absence.
 *
 * `components/api` is NOT mocked, so the response contract under test is the
 * real one; only `fetch` is stubbed, with real `Response` objects.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createHookHost, findNode, installDomStub, nodeText, provesControlAbsent, treeHasText, walk } from "../../lib/hook-host";
import { Alert } from "@heroui/react";

vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: () => {}, replace: () => {}, back: () => {}, prefetch: () => {} }),
  usePathname: () => "/reports",
  useSearchParams: () => new URLSearchParams(),
  useParams: () => ({}),
}));

const USER = vi.hoisted(() => ({ current: { email: "analyst@vmr.local", role: "Analyst" } }));
vi.mock("../../components/auth", () => ({
  useAuth: () => ({ user: USER.current, loaded: true, isSuperAdmin: false }),
  AuthProvider: ({ children }: any) => children,
  getToken: () => "test-token",
  authHeaders: () => ({}),
  notifyAuthChange: () => {},
}));

import ReportsPage from "./page";

/* ------------------------------------------------------------------ *
 * The transport
 * ------------------------------------------------------------------ */

const json = (value: unknown, status = 200) =>
  new Response(JSON.stringify(value), { status, headers: { "content-type": "application/json" } });

const HTML_BODY = "<!doctype html><html><head><title>502 Bad Gateway</title></head><body>nginx</body></html>";

/** A minimal but well-formed report body, so the page's cards really render. */
function summaryOk(period = "30d") {
  return {
    source: "db",
    period,
    window: {
      period, days: Number(period.replace("d", "")) || null, from: "2026-08-27T12:00:00.000Z",
      to: "2026-09-26T12:00:00.000Z", bound: "from<=observedAt<to", timezone: "UTC",
      label: `${period} · window`,
    },
    generatedAt: "2026-09-26T12:00:00.000Z",
    burndown: [{ week: "S1", open: 1, closed: 0, riskAvg: 40 }],
    findings: { total: 412, totalUncapped: 412, totalCapped: false, criticalOpen: 4, kev: 2, introduced: 5, active: 14, fixedInWindow: 2 },
    devices: { total: 3, online: 2, offline: 1, coverage: 100, totalUncapped: 3, totalCapped: false },
    remediation: { autoRate: 12, playbookSuccessRate: 80, mttrHours: 4, validationRate: 50, createdInWindow: 6 },
    compliance: { cisScore: 88, slaCompliance: 96, conformite: 92, nonConformes: 3 },
    distribution: { os: { Windows: 2, Linux: 1, other: 0 }, criticality: { "2": 3 } },
    osSeverityMatrix: [{ os: "Windows", critical: 1, high: 1, medium: 0, low: 0 }],
    riskScore: 51,
  };
}

const complianceOk = (period = "30d") => ({
  period,
  window: { ...summaryOk(period).window },
  reports: [],
  cis: { score: 88, benchmarks: [{ id: "CIS-Win10-L1", passed: 46, total: 52 }] },
  sla: { compliance: 96 },
  distribution: {}, burndown: [],
});

/** Devices this account can see. `dev-foreign` is deliberately NOT among them. */
const OWN_DEVICES = [
  { id: "dev-own-1", hostname: "web-01" },
  { id: "dev-own-2", hostname: "db-02" },
];

type Wire = { devices?: unknown; csv?: () => Response; bundle?: () => Response };

let wire: Wire = {};

/** Every path the page asked for, and every POST it made. */
let asked: string[] = [];
let posts: { path: string; body: any }[] = [];
/** Anchors the page handed to `document.createElement`, i.e. real downloads. */
let downloads: { download: string; href: string }[] = [];

function installFetch() {
  vi.stubGlobal("fetch", vi.fn(async (input: unknown, init?: any) => {
    const url = String(input);
    const path = url.replace(/^https?:\/\/[^/]+\/api\/v1/, "");
    const method = String(init?.method || "GET").toUpperCase();
    if (method !== "GET") {
      let body: any = init?.body;
      try { body = JSON.parse(String(init?.body ?? "{}")); } catch { /* keep raw */ }
      posts.push({ path, body });
      return json({ ok: true });
    }
    asked.push(path);
    if (path.startsWith("/reports/summary")) return json(summaryOk((/period=([^&]+)/.exec(path)?.[1] ?? "30d") as any));
    if (path.startsWith("/reports/compliance")) return json(complianceOk((/period=([^&]+)/.exec(path)?.[1] ?? "30d") as any));
    if (path.startsWith("/reports/trends")) return json({ period: "30d", burndown: [{ week: "S1", open: 1, closed: 0, riskAvg: 40 }] });
    if (path.startsWith("/reports/export/csv")) return wire.csv ? wire.csv() : new Response("id,cve,package,risk,status,device,hostname\nf1,CVE-2026-0001,openssl,91,open,dev-own-1,web-01\n", { status: 200, headers: { "content-type": "text/csv" } });
    if (path.startsWith("/reports/evidence/bundle.zip")) {
      return wire.bundle ? wire.bundle() : new Response(new Uint8Array([0x50, 0x4b, 0x03, 0x04]), { status: 200, headers: { "content-type": "application/zip", "X-Bundle-SHA256": "a".repeat(64) } });
    }
    if (path.startsWith("/devices")) {
      if (wire.devices === undefined) return json({ devices: [], total: 0, online: 0, offline: 0, source: "db" });
      if (typeof wire.devices === "function") return (wire.devices as () => Response)();
      return json(wire.devices);
    }
    return json({ error: `no fixture for ${path}` }, 404);
  }));
  vi.stubGlobal("URL", { createObjectURL: () => "blob:stub", revokeObjectURL: () => {} });
}

// Installed ONCE, at module scope. Patching `appendChild` inside `beforeEach`
// would stack a fresh wrapper per test while every wrapper closed over the SAME
// module-level `downloads` binding — so one real download would be recorded N
// times and every count assertion below would be nonsense.
installDomStub();
const DOM_STUB: any = (globalThis as any).document;
DOM_STUB.createElement = (tag: string) => ({ tag, download: "", href: "", click: () => {}, remove: () => {} });
const realAppend = DOM_STUB.body.appendChild.bind(DOM_STUB.body);
DOM_STUB.body.appendChild = (el: any) => {
  if (el && el.download) downloads.push({ download: el.download, href: String(el.href) });
  return realAppend(el);
};

beforeEach(() => {
  localStorage.clear();
  asked = [];
  posts = [];
  downloads = [];
  wire = { devices: { devices: OWN_DEVICES, total: OWN_DEVICES.length, online: 2, offline: 0, source: "db" } };
  USER.current = { email: "analyst@vmr.local", role: "Analyst" };
  installFetch();
});

const hosts: Array<{ unmount(): void }> = [];
afterEach(() => {
  while (hosts.length) hosts.pop()!.unmount();
  vi.unstubAllGlobals();
});

async function pump(host: any, rounds = 20): Promise<void> {
  host.render();
  for (let i = 0; i < rounds; i++) await Promise.resolve();
  host.render();
}

async function mountAs(role: string): Promise<any> {
  USER.current = { email: `${role.toLowerCase()}@vmr.local`, role };
  const host = createHookHost(ReportsPage, {});
  hosts.push(host);
  await pump(host);
  return host;
}

/** The page's real control whose handler is `onClick` and whose text matches. */
function control(host: any, label: string): any {
  const el = findNode(host.tree(), (e) => typeof e.props.onClick === "function" && nodeText(e).includes(label));
  if (!el) throw new Error(`reports page: no "${label}" control was rendered`);
  return el;
}

/**
 * Optional form: null when absent, so an absence claim can be made explicitly.
 *
 * `control` is the ONE reader, and it is the reader `provesControlAbsent` is
 * given, so the gate is over the same read that made the claim. `positiveLabel`
 * is a control this page is known to render for EVERY role: it is the proof
 * that this search can produce presence on this tree, without which "the export
 * control is gone" is satisfied by a page that rendered no controls at all.
 */
const POSITIVE_CONTROL_LABEL = "Generate compliance PDF";

function maybeControl(host: any, label: string, positiveLabel: string = POSITIVE_CONTROL_LABEL): any {
  const search = (l: string) =>
    findNode(host.tree(), (e) => typeof e.props.onClick === "function" && nodeText(e).includes(l));
  const found = search(label);
  if (found) return found;
  // A `null` from here is an ABSENCE claim, and absence is only evidence if the
  // same read can also produce presence. `nodeText` answers "" for every
  // component element the page never rendered, so on a page that stopped
  // painting readable text this search returns null for everything.
  // `provesTextAbsent` is the WRONG guard for this claim and the difference is
  // not cosmetic: the page replaces the Export CSV button with a refusal
  // sentence that NAMES the action, so "Export CSV" is readable on the page
  // exactly when the control is gone, and a string-shaped gate short-circuits
  // on the label it was asked about. It returns a boolean this used to discard,
  // which made `false` and `true` indistinguishable - both yielded `null`.
  provesControlAbsent(host.tree(), search, label, positiveLabel);
  return null;
}

/** The device `<select>` the page renders for the bundle scope. */
function deviceSelect(host: any): any {
  const el = findNode(host.tree(), (e) => e.props["aria-label"] === "Evidence bundle device scope");
  if (!el) throw new Error("reports page: the evidence-bundle device scope select was not rendered");
  return el;
}

/**
 * The device ids the scope picker OFFERS.
 *
 * Read off the page's own `<option>` elements rather than off any state: the
 * claim under test is "this account is offered exactly its own devices", and a
 * picker fed from a foreign list is precisely the failure. There is one
 * `<select>` on the page, so the option set is unambiguous.
 */
function offeredDeviceIds(host: any): string[] {
  const ids: string[] = [];
  walk(host.tree(), (el) => {
    if (el.type === "option" && typeof el.props.value === "string" && el.props.value) ids.push(el.props.value);
    return undefined;
  });
  return ids;
}

/**
 * The `subtitle` a card is captioned with.
 *
 * `Card` is not rendered by this host, so its caption lives in a PROP and
 * `allText` — which descends children and slot props, not arbitrary props —
 * cannot see it. This reads the prop, which is what the page actually ships to
 * the operator.
 */
function cardSubtitle(host: any, titleStartsWith: string): string {
  const card = findNode(host.tree(), (e) => typeof e.props.title === "string" && e.props.title.startsWith(titleStartsWith));
  if (!card) throw new Error(`reports page: the "${titleStartsWith}…" card was not rendered`);
  return String(card.props.subtitle ?? "");
}

/**
 * The page's real report data, proven loaded.
 *
 * The KPI card's caption names the window the SERVER returned. It exists only
 * on a real `/reports/summary` response, so it is the one thing a permission
 * test can assert to prove the page is alive and not in an error state.
 */
function kpiSubtitle(host: any): string {
  return cardSubtitle(host, "KPIs");
}

/** Every text the page renders through a HeroUI `Alert` (its error channel). */
function alertText(host: any): string {
  const out: string[] = [];
  walk(host.tree(), (el) => {
    if (el.type === Alert) out.push(nodeText(el));
    return undefined;
  });
  return out.join(" | ");
}

/* ================================================================== *
 * 1. Roles: the CSV export gate, with the page proven alive
 * ================================================================== */

describe("the findings CSV export — the gate matches the route's requireRole", () => {
  it.each(["Analyst", "Operator", "TenantAdmin", "SuperAdmin"])("offers the export to %s", async (role) => {
    const host = await mountAs(role);
    const btn = maybeControl(host, "Export CSV");
    expect(btn, `${role} was refused an export the API allows`).toBeTruthy();
    expect(btn.props.disabled).toBeFalsy();
  });

  it.each(["Auditor", "Viewer"])("replaces the export with its reason for %s, and the page is otherwise alive", async (role) => {
    const host = await mountAs(role);

    // ---- POSITIVE CONTROL BLOCK. Without these the whole test is worthless:
    // an absent Export CSV button also "proves" the denial on a page that
    // rendered nothing, or one in an error state.
    //   (a) the page's data really loaded — the KPI card caption is the
    //       server's own window, which only exists on a real response.
    expect(kpiSubtitle(host)).toContain("Period 30d");
    //   (b) a control the read-only role MAY use is present and enabled: the
    //       compliance PDF route carries no requireRole.
    const pdf = control(host, "Generate compliance PDF");
    expect(pdf.props.disabled).toBeFalsy();
    //   (c) the bundle control is present too, and it is the same card the CSV
    //       claim is about — so "the card rendered" is established.
    expect(control(host, "Bundle verify").props.disabled, "the bundle control is absent, so the card did not render").toBe(true);
    // ---- end positive controls

    // The claim under test, now that the card is known to be rendered.
    expect(maybeControl(host, "Export CSV"), `${role} was handed a CSV export control`).toBeNull();
    // ...and the reason is the DERIVED one: it names the action, what the action
    // would do, the role the API demands, and the reader. FE-010 moved this span
    // off a hand-written `minRoleFor(...)` sentence, so the assertion is made
    // against the same composition the page uses rather than against a spelling.
    const { capabilityFor } = await import("../../components/rbac");
    const { reasonText } = await import("../../lib/unavailable-action");
    const derived = reasonText("Export CSV", capabilityFor(role, "export_reports"));
    expect(treeHasText(host.tree(), derived), `${role} was not shown the derived refusal`).toBe(true);
    expect(treeHasText(host.tree(), /Requires the Analyst role/i), `${role} was not told the minimum is an Analyst`).toBe(true);
  });

  it("refuses to report the export as absent when the search itself proves nothing", async () => {
    // THE MISSING PROOF, and the reason this gate is not decorative. Every
    // other test in this file asks a question the page can answer: the PDF
    // control is present, so the search is known to work, so "the CSV control
    // is gone" is a fact. Delete the `provesControlAbsent` call and the whole
    // file still passes - measured - because no test in it ever reached a state
    // where the gate could refuse.
    //
    // So drive the CALLER into that state: the same absence claim, with a
    // positive control the page does not render. `null` here would mean "the
    // search returned nothing for every label, including the one it was told
    // this page ships" - a page with no controls, which is not what the test
    // meant to say.
    const host = await mountAs("Viewer");

    // ---- POSITIVE CONTROL. The control the search is pointed at really is on
    // the page, so the refusal below is about the search going blind and not
    // about a control that was never there.
    expect(control(host, POSITIVE_CONTROL_LABEL), "the positive control must be on the page for this test to mean anything").toBeTruthy();
    expect(maybeControl(host, "Export CSV"), "the control under test is genuinely absent for a Viewer").toBeNull();
    // ...and now the same claim, with that control renamed to one the page does
    // not ship. The absence is still true; the PROOF of it is gone.
    expect(() => maybeControl(host, "Export CSV", "A control this page never rendered"), "a search that finds nothing proved no absence").toThrow();
  });

  it("states the requirement from the canonical table, not a second copy of it", async () => {    // The drift this closes: `EXPORT_ROLES` in lib/report-exports and
    // `PERM_MAP.export_reports` in components/rbac both answered "who may
    // export". This asserts the console and the table cannot disagree — if the
    // minimum role in PERM_MAP changes, the copy on screen changes with it.
    const { capabilityFor, minRoleFor } = await import("../../components/rbac");
    const { reasonText } = await import("../../lib/unavailable-action");
    const host = await mountAs("Viewer");
    // The WHOLE sentence is the table's now, so the role clause is a
    // consequence of the composition rather than the thing being asserted: a
    // change to ACTION_LABEL, to ACTION_DOES, or to the reader clause fails
    // here too, which is the point of deriving it.
    expect(treeHasText(host.tree(), reasonText("Export CSV", capabilityFor("Viewer", "export_reports")))).toBe(true);
    expect(treeHasText(host.tree(), new RegExp(`Requires the ${minRoleFor("export_reports")} role`, "i"))).toBe(true);
  });
});

/* ================================================================== *
 * 2. The evidence bundle's scope
 * ================================================================== */

describe("the evidence bundle — a device the caller can see, or a stated refusal", () => {
  it.each(["Auditor", "Viewer", "Analyst", "Operator", "TenantAdmin"])("refuses an unscoped bundle for %s, and offers exactly its own devices", async (role) => {
    const host = await mountAs(role);

    // POSITIVE CONTROL: the picker rendered WITH this account's devices, so
    // "only its own devices" is a claim about a real list.
    const select = deviceSelect(host);
    expect(select.props.disabled, "the scope picker never became usable").toBeFalsy();
    const offered = offeredDeviceIds(host);
    expect(offered, "the picker offered no device at all").toEqual(["dev-own-1", "dev-own-2"]);
    expect(offered, "a device this account cannot see was offered").not.toContain("dev-foreign");

    // Nothing picked → refused, with the reason, and NOT requested.
    const bundle = control(host, "Bundle verify");
    expect(bundle.props.disabled, "an unscoped bundle was offered to a non-SuperAdmin role").toBe(true);
    const before = asked.length;
    await host.act(() => bundle.props.onClick());
    await pump(host);
    expect(asked.filter((p) => p.startsWith("/reports/evidence/bundle.zip"))).toHaveLength(0);
    expect(alertText(host)).toMatch(/unscoped evidence bundle is SuperAdmin-only/i);
    expect(asked.length, "the click produced a request of some kind").toBe(before);
  });

  it.each(["Auditor", "Viewer", "Analyst", "Operator", "TenantAdmin"])("downloads %s's own device's bundle, because the ROUTE has no requireRole", async (role) => {
    // The asymmetry worth pinning: the evidence bundle is NOT write-tier. An
    // auditor's evidence bundle is the artifact an audit exists to produce, so
    // encoding "auditors may not bundle" would have HIDDEN a control the server
    // allows — the mirror image of the defect the whole exercise is about.
    const host = await mountAs(role);
    await host.act(() => deviceSelect(host).props.onChange({ target: { value: "dev-own-1" } }));
    await pump(host);

    const bundle = control(host, "Bundle verify");
    expect(bundle.props.disabled, `${role} was refused a device-scoped bundle the API allows`).toBeFalsy();
    await host.act(() => bundle.props.onClick());
    await pump(host);

    const reqs = asked.filter((p) => p.startsWith("/reports/evidence/bundle.zip"));
    expect(reqs).toHaveLength(1);
    expect(reqs[0]).toContain("deviceId=dev-own-1");
    // The artifact is named for its SCOPE, not for the report period.
    expect(downloads.map((d) => d.download)).toContain("vmr-evidence-all-dev-own-1.zip");
    expect(downloads[0].download, "the bundle was captioned with a report period it does not honour").not.toMatch(/\b(7d|30d|90d)\b/);
  });

  it("refuses a device that is not in the list this account can see, without spending the round trip", async () => {
    const host = await mountAs("TenantAdmin");
    // A hand-typed or stale id. The server answers 404 (`deviceInTenant`); the
    // console states the same refusal first. Driven through the page's own
    // select handler, so the assertion is about the page's behaviour and not
    // about the helper in isolation.
    await host.act(() => deviceSelect(host).props.onChange({ target: { value: "dev-foreign" } }));
    await pump(host);

    const bundle = control(host, "Bundle verify");
    expect(bundle.props.disabled, "a device outside the offered list was allowed").toBe(true);
    await host.act(() => bundle.props.onClick());
    await pump(host);
    expect(asked.filter((p) => p.startsWith("/reports/evidence/bundle.zip"))).toHaveLength(0);
    expect(alertText(host)).toMatch(/not in the list you can see/i);
  });

  it("lets SuperAdmin take the platform scope, and says that is what it is", async () => {
    const host = await mountAs("SuperAdmin");
    const bundle = control(host, "Bundle verify");
    expect(bundle.props.disabled, "SuperAdmin could not take the platform scope").toBeFalsy();
    await host.act(() => bundle.props.onClick());
    await pump(host);
    const reqs = asked.filter((p) => p.startsWith("/reports/evidence/bundle.zip"));
    expect(reqs).toHaveLength(1);
    // No deviceId at all: this is the unscoped bundle, which is the thing the
    // route permits for exactly this role.
    expect(reqs[0]).not.toContain("deviceId=");
    // Named all-time AND all-tenants, so the file says its own scope.
    expect(downloads[0].download).toBe("vmr-evidence-all-all.zip");
    expect(treeHasText(host.tree(), /blank = all tenants, SuperAdmin only/i)).toBe(true);
  });
});

/* ================================================================== *
 * 3. A device list that could not be read is not a tenant with no hosts
 * ================================================================== */

describe("the bundle's device scope — a failed host read is a failure, not an empty fleet", () => {
  it.each([
    ["a 500", () => json({ error: "device read failed", code: "INTERNAL" }, 500)],
    ["an HTML proxy 200", () => new Response(HTML_BODY, { status: 200, headers: { "content-type": "text/html" } })],
    ["a body with no devices list", () => json({ total: 0 })],
  ])("says the host list is unavailable when it is %s", async (_label, body) => {
    wire.devices = body as () => Response;
    const host = await mountAs("Analyst");

    // POSITIVE CONTROL: the page's own reports still loaded, so this is a
    // statement about the DEVICE read and not a page that failed wholesale.
    expect(kpiSubtitle(host)).toContain("Period 30d");
    // The false empty: "Select a device…" with a disabled button and no reason
    // read as "you have no hosts", which points the operator at their fleet
    // instead of at the API.
    expect(treeHasText(host.tree(), /host list could not be read/i)).toBe(true);
    expect(treeHasText(host.tree(), /failed read, not a tenant with no hosts/i)).toBe(true);
    // The picker is genuinely unusable, and says so.
    expect(deviceSelect(host).props.disabled).toBe(true);
    expect(offeredDeviceIds(host), "a device was offered from a list that could not be read").toEqual([]);
  });

  it("keeps an explicitly empty device list reading as a tenant with no hosts", async () => {
    // The control that keeps the fix honest: `{ devices: [] }` is a real answer
    // and must NOT be dressed up as an outage.
    wire.devices = { devices: [], total: 0, online: 0, offline: 0, source: "db" };
    const host = await mountAs("Analyst");
    expect(kpiSubtitle(host)).toContain("Period 30d");
    expect(deviceSelect(host).props.disabled).toBe(false);
    expect(treeHasText(host.tree(), /host list could not be read/i)).toBe(false);
    expect(offeredDeviceIds(host)).toEqual([]);
  });
});

/* ================================================================== *
 * 4. A download is a file or it is nothing
 * ================================================================== */

describe("a download whose body is not the promised file is refused", () => {
  const htmlOk = () => new Response(HTML_BODY, { status: 200, headers: { "content-type": "text/html; charset=utf-8" } });

  it("will not save a 200 HTML proxy page as the findings CSV", async () => {
    wire.csv = htmlOk;
    const host = await mountAs("Analyst");
    const btn = control(host, "Export CSV");

    // POSITIVE CONTROL: with a well-formed CSV the same control DOES save a
    // file. Without it, "no file was saved" would also be true of a control
    // that was never wired to anything.
    expect(btn.props.disabled).toBeFalsy();
    await host.act(() => btn.props.onClick());
    await pump(host);

    // Pre-fix: a non-empty HTML 200 sailed through the old
    // `!csvContentType && blob.size === 0` guard (the body was NOT empty) and
    // was written to the operator's disk as `vmr-findings-all.csv`.
    expect(downloads.map((d) => d.download), "an HTML error page was saved as a findings export").toEqual([]);
    expect(alertText(host)).toMatch(/instead of a CSV/i);
  });

  it("will not hash a 200 HTML proxy page and call it sha256(bundle.zip)", async () => {
    wire.bundle = htmlOk;
    const host = await mountAs("Analyst");
    await host.act(() => deviceSelect(host).props.onChange({ target: { value: "dev-own-1" } }));
    await pump(host);
    await host.act(() => control(host, "Bundle verify").props.onClick());
    await pump(host);

    // Pre-fix this wrote the page to disk as a .zip AND printed its digest
    // inline under the label `sha256(bundle.zip)`. An integrity attestation for
    // bytes that are not a bundle is worse than none: it looks verified.
    expect(downloads, "an HTML error page was saved as an evidence bundle").toEqual([]);
    expect(treeHasText(host.tree(), /sha256\(bundle\.zip\)/i)).toBe(false);
    expect(alertText(host)).toMatch(/instead of a zip/i);
  });

  it.each([
    ["a real csv", () => new Response("id,cve\nf1,CVE-1\n", { status: 200, headers: { "content-type": "text/csv; charset=utf-8" } })],
    ["a real zip with a header hash", () => new Response(new Uint8Array([0x50, 0x4b, 0x03, 0x04]), { status: 200, headers: { "content-type": "application/zip", "X-Bundle-SHA256": "b".repeat(64) } })],
  ])("still saves %s", async (_label, body) => {
    if ((_label as string).includes("csv")) wire.csv = body as () => Response; else wire.bundle = body as () => Response;
    const host = await mountAs("Analyst");
    if (!( _label as string).includes("csv")) {
      await host.act(() => deviceSelect(host).props.onChange({ target: { value: "dev-own-1" } }));
      await pump(host);
      await host.act(() => control(host, "Bundle verify").props.onClick());
    } else {
      await host.act(() => control(host, "Export CSV").props.onClick());
    }
    await pump(host);
    expect(downloads.length, "a genuine file was refused").toBe(1);
    expect(alertText(host)).not.toMatch(/instead of a (CSV|zip)/i);
  });

  it("states a truncated bundle instead of presenting a partial archive's hash as the whole evidence", async () => {
    wire.bundle = () => new Response(new Uint8Array([0x50, 0x4b, 0x03, 0x04]), {
      status: 200,
      headers: {
        "content-type": "application/zip",
        "X-Bundle-SHA256": "c".repeat(64),
        "X-Evidence-Files": "500",
        "X-Evidence-Matched-Files": "1204",
        "X-Evidence-Truncated": "true",
        "X-Evidence-Truncation-Reason": "file cap reached",
      },
    });
    const host = await mountAs("Analyst");
    await host.act(() => deviceSelect(host).props.onChange({ target: { value: "dev-own-1" } }));
    await pump(host);
    await host.act(() => control(host, "Bundle verify").props.onClick());
    await pump(host);

    // POSITIVE CONTROL: the hash IS still shown — the file is saved — so this
    // is a claim about an added caveat, not about suppressing the control.
    expect(downloads).toHaveLength(1);
    expect(treeHasText(host.tree(), /sha256\(bundle\.zip\)/i)).toBe(true);
    expect(treeHasText(host.tree(), /TRUNCATED/i)).toBe(true);
    // ...with the two counts, so "truncated" is a number and not a mood.
    expect(treeHasText(host.tree(), /500 of 1204 matching files/i)).toBe(true);
    expect(treeHasText(host.tree(), /covers only these bytes/i)).toBe(true);
  });

  it("says nothing about truncation for a complete bundle", async () => {
    const host = await mountAs("Analyst");
    await host.act(() => deviceSelect(host).props.onChange({ target: { value: "dev-own-1" } }));
    await pump(host);
    await host.act(() => control(host, "Bundle verify").props.onClick());
    await pump(host);
    expect(downloads).toHaveLength(1);
    expect(treeHasText(host.tree(), /TRUNCATED/i)).toBe(false);
  });
});

/* ================================================================== *
 * 5. The CSV is whole-population, and is named so
 * ================================================================== */

describe("the findings CSV — all-time, and labelled", () => {
  it("names the file for the scope it actually holds, whatever period is on screen", async () => {
    const host = await mountAs("Analyst");
    // Drive the period control to 7d first: the filename must NOT follow it,
    // because `GET /reports/export/csv` takes no `?period=` at all.
    const period7d: any = findNode(host.tree(), (e) => typeof e.props.onPress === "function" && nodeText(e).trim() === "7d");
    if (!period7d) throw new Error("reports page: the 7d period control was not rendered");
    await host.act(() => period7d.props.onPress());
    await pump(host);
    await host.act(() => control(host, "Export CSV").props.onClick());
    await pump(host);

    expect(downloads).toHaveLength(1);
    expect(downloads[0].download).toContain("all");
    expect(downloads[0].download, "an all-time export was captioned with a period it does not honour").not.toMatch(/\b(7d|30d|90d)\b/);
    // The request carries no period either — the whole population, once.
    expect(asked.filter((p) => p.startsWith("/reports/export/csv"))).toEqual(["/reports/export/csv"]);
  });
});
