/**
 * Posture page — the request state it reports and the controls it hands out.
 *
 * FE-C008: the page had no loading state at all, so the "No posture audits
 *   yet" / "No posture findings yet" copy painted during ordinary request
 *   latency, and every action result — success or failure — was written to one
 *   `statusMsg` string rendered with a HARDCODED `status="accent"`, so a 500
 *   and a completed audit were visually identical.
 * FE-C009: each host card was a `<Link>` wrapping a `<div>` that contained a
 *   `<Button>`; `preventDefault`/`stopPropagation` in the handler was a
 *   symptom of that, not a fix — the DOM still nested interactive content.
 *
 * Asserted against the REAL page component through the hook host (lib/
 * hook-host.ts), driving the page's own real controls through their real
 * props. There is no DOM in this vitest environment, so the tree is the
 * element tree the component actually produced.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import Link from "next/link";
import { Alert } from "@heroui/react";
import { createHookHost, findNode, installDomStub, nodeText, treeHasText, walk } from "../../lib/hook-host";
import { Button } from "../../components/ui";

const USER = vi.hoisted(() => ({ current: { email: "operator@vmr.local", role: "Operator" } }));
vi.mock("../../components/auth", () => ({
  // STABLE identity: a fresh object per call changes useRole's dep arrays and
  // re-fires the page's load effect.
  useAuth: () => ({ user: USER.current, loaded: true }),
  AuthProvider: ({ children }: any) => children,
  getToken: () => "test-token",
  authHeaders: () => ({}),
  notifyAuthChange: () => {},
}));

vi.mock("../../components/api", async () => {
  const actual = await vi.importActual<any>("../../components/api");
  return { ...actual, fetchApi: vi.fn(), fetchRaw: vi.fn() };
});

import { fetchApi, fetchRaw } from "../../components/api";
import PosturePage from "./page";

const api = vi.mocked(fetchApi);
const raw = vi.mocked(fetchRaw);

const host1 = (over: Record<string, unknown> = {}) => ({
  deviceId: "dev-a",
  hostname: "HOST-A",
  score: 91,
  grade: "A",
  tool: "lynis",
  toolVersion: "2.0.17",
  lastAuditAt: "2026-09-01T00:00:00.000Z",
  failedCount: 0,
  warnedCount: 1,
  ...over,
});

const finding = (over: Record<string, unknown> = {}) => ({
  findingId: "f-1",
  deviceId: "dev-a",
  hostname: "HOST-A",
  checkId: "SSH-7408",
  title: "TCP keepalive",
  status: "warn",
  cisId: "CIS-9.2",
  catalogued: true,
  auditedAt: "2026-09-01T00:00:00.000Z",
  remediation: null,
  ...over,
});

type FindingsEnvelope = Record<string, unknown>;
const pending = <T,>(): Promise<T> => new Promise<T>(() => { /* held open on purpose */ });

/** The default happy-path envelope for the two page requests. */
function ok(findingsEnvelope: FindingsEnvelope = { findings: [finding()], total: 1, devices: [host1()], skippedHosts: [] }, rems: Record<string, unknown> = { remediations: [] }) {
  return async (path: string): Promise<any> => {
    if (String(path).startsWith("/posture/findings")) return findingsEnvelope;
    if (String(path).startsWith("/posture/remediations")) return rems;
    return {};
  };
}

const mount = (): any => createHookHost(PosturePage, {});

/** Render (so effects start their fetches), drain, render again. */
async function pump(host: any, rounds = 12): Promise<void> {
  host.render();
  for (let i = 0; i < rounds; i++) await Promise.resolve();
  host.render();
}

/** Every Alert the page rendered, with the status prop it was GIVEN. */
function alerts(tree: unknown): { status: unknown; text: string }[] {
  const out: { status: unknown; text: string }[] = [];
  walk(tree, (el) => {
    if ((el.type as unknown) === Alert) out.push({ status: el.props.status, text: nodeText(el) });
    return undefined;
  });
  return out;
}

const hasAlert = (tree: unknown, status: unknown, re?: RegExp) =>
  alerts(tree).some((a) => a.status === status && (!re || re.test(a.text)));

/**
 * The `role="status" aria-busy` region the page paints while it is waiting.
 * `aria-busy` is compared as the ARIA STRING ("true"), which is the form that
 * reaches the DOM; a boolean here would read `false` and quietly make this
 * check pass for the wrong reason if the predicate were loosened.
 */
function isPendingRegion(tree: unknown): boolean {
  return !!findNode(tree, (e) => e.props.role === "status" && String(e.props["aria-busy"]) === "true");
}

/** The real control carrying exactly this label (an ancestor also "contains" it). */
function control(tree: unknown, label: string): any {
  const el = findNode(tree, (e) => typeof e.props.onClick === "function" && nodeText(e).trim() === label);
  if (!el) throw new Error(`posture page: no onClick control labelled "${label}"`);
  return el;
}

const hasControl = (tree: unknown, label: string): boolean =>
  !!findNode(tree, (e) => typeof e.props.onClick === "function" && nodeText(e).trim() === label);

/** host -> ancestor chain, so "is this control inside a link" is answerable. */
function ancestorsOf(tree: unknown, target: any): any[] {
  const parents = new Map<any, any>();
  walk(tree, (el, parent) => { parents.set(el, parent); return undefined; });
  const out: any[] = [];
  for (let cur = parents.get(target) ?? null; cur; cur = parents.get(cur) ?? null) out.push(cur);
  return out;
}

beforeEach(() => {
  installDomStub();
  api.mockReset();
  raw.mockReset();
  USER.current = { email: "operator@vmr.local", role: "Operator" };
  api.mockImplementation(ok() as any);
  raw.mockImplementation(async () => ({ ok: true, json: async () => ({}) }) as any);
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("FE-C008 — a pending posture load never paints the empty state", () => {
  it("shows a busy loading region, not \"No posture audits yet\"", async () => {
    api.mockImplementation(async (path: string) => {
      if (String(path).startsWith("/posture/findings")) return pending<any>();
      if (String(path).startsWith("/posture/remediations")) return pending<any>();
      return {} as any;
    });
    const host = mount();
    host.render();

    expect(isPendingRegion(host.tree()), "no aria-busy region while both requests are in flight").toBe(true);
    expect(treeHasText(host.tree(), /No posture audits yet/i)).toBe(false);
    expect(treeHasText(host.tree(), /No posture findings yet/i)).toBe(false);
    expect(treeHasText(host.tree(), /No posture remediations yet/i)).toBe(false);
  });

  it("paints the empty state once the load really does come back empty", async () => {
    api.mockImplementation(ok({ findings: [], total: 0, devices: [], skippedHosts: [] }) as any);
    const host = mount();
    await pump(host);

    expect(isPendingRegion(host.tree())).toBe(false);
    expect(treeHasText(host.tree(), /No posture audits yet/i)).toBe(true);
    expect(treeHasText(host.tree(), /No posture findings yet/i)).toBe(true);
  });

  it("keeps the last-known rows on screen while a refresh is in flight", async () => {
    const host = mount();
    await pump(host);
    expect(treeHasText(host.tree(), /HOST-A/)).toBe(true);

    // Second load, held open: the rows the operator was reading must stay.
    api.mockImplementation(async (path: string) => {
      if (String(path).startsWith("/posture/findings")) return pending<any>();
      if (String(path).startsWith("/posture/remediations")) return pending<any>();
      return {} as any;
    });
    host.act(() => control(host.tree(), "Refresh").props.onClick());

    expect(treeHasText(host.tree(), /HOST-A/), "the host card vanished during a refresh").toBe(true);
    expect(treeHasText(host.tree(), /SSH-7408/)).toBe(true);
  });
});

describe("FE-C008 — an action result carries its own status", () => {
  const clickRunAudit = async (host: any) => {
    host.act(() => control(host.tree(), "Run audit now").props.onClick());
    for (let i = 0; i < 12; i++) await Promise.resolve();
    host.render();
  };

  it("a successful audit request is a success alert", async () => {
    raw.mockImplementation(async () => ({ ok: true, json: async () => ({ queued: true }) }) as any);
    const host = mount();
    await pump(host);
    await clickRunAudit(host);

    expect(hasAlert(host.tree(), "success", /Audit requested on HOST-A/i)).toBe(true);
    expect(hasAlert(host.tree(), "danger")).toBe(false);
    // The root cause, named: a neutral accent alert is never the whole
    // vocabulary for action results, so a failure can no longer hide in it.
    expect(alerts(host.tree()).some((a) => a.status === "accent")).toBe(false);
  });

  it("a refused audit request is a danger alert, not a neutral one", async () => {
    raw.mockImplementation(async () => ({
      ok: false,
      json: async () => ({ conflict: "host is offline" }),
    }) as any);
    const host = mount();
    await pump(host);
    await clickRunAudit(host);

    expect(hasAlert(host.tree(), "danger", /Audit request failed: host is offline/i)).toBe(true);
    expect(alerts(host.tree()).some((a) => a.status === "accent")).toBe(false);
  });

  it("a network error is a danger alert", async () => {
    raw.mockImplementation(async () => { throw new Error("offline"); });
    const host = mount();
    await pump(host);
    await clickRunAudit(host);

    expect(hasAlert(host.tree(), "danger", /Audit request failed: network error/i)).toBe(true);
  });

  it("an already-running audit is a warning, distinct from both outcomes", async () => {
    raw.mockImplementation(async () => ({ ok: true, json: async () => ({ duplicate: true }) }) as any);
    const host = mount();
    await pump(host);
    await clickRunAudit(host);

    expect(hasAlert(host.tree(), "warning", /already in progress on HOST-A/i)).toBe(true);
    expect(hasAlert(host.tree(), "success")).toBe(false);
  });

  it("a failed proposal is a danger alert, and a successful one is a success alert", async () => {
    const envelope = ok({ findings: [finding()], total: 1, devices: [host1()], skippedHosts: [] });
    api.mockImplementation(envelope as any);
    const host = mount();
    await pump(host);

    raw.mockImplementation(async () => ({ ok: false, json: async () => ({ error: "check not in catalog" }) }) as any);
    host.act(() => control(host.tree(), "Remediate").props.onClick());
    for (let i = 0; i < 12; i++) await Promise.resolve();
    host.render();
    expect(hasAlert(host.tree(), "danger", /Remediation proposal failed: check not in catalog/i)).toBe(true);

    raw.mockImplementation(async () => ({ ok: true, json: async () => ({}) }) as any);
    host.act(() => control(host.tree(), "Remediate").props.onClick());
    for (let i = 0; i < 12; i++) await Promise.resolve();
    host.render();
    expect(hasAlert(host.tree(), "success", /Proposed SSH-7408/i)).toBe(true);
  });

  it("a failed approval is a danger alert", async () => {
    const rem = {
      id: "rem-1", checkId: "SSH-7408", title: "TCP keepalive", status: "proposed",
      deviceId: "dev-a", device: { hostname: "HOST-A" }, updatedAt: "2026-09-01T00:00:00.000Z",
    };
    api.mockImplementation(ok(
      { findings: [], total: 0, devices: [host1()], skippedHosts: [] },
      { remediations: [rem] as any },
    ) as any);
    const host = mount();
    await pump(host);

    raw.mockImplementation(async () => ({ ok: false, json: async () => ({ error: "not proposed" }) }) as any);
    host.act(() => control(host.tree(), "Approve").props.onClick());
    for (let i = 0; i < 12; i++) await Promise.resolve();
    host.render();
    expect(hasAlert(host.tree(), "danger", /Approve failed: not proposed/i)).toBe(true);

    raw.mockImplementation(async () => ({ ok: true, json: async () => ({}) }) as any);
    host.act(() => control(host.tree(), "Approve").props.onClick());
    for (let i = 0; i < 12; i++) await Promise.resolve();
    host.render();
    expect(hasAlert(host.tree(), "success", /Approved/i)).toBe(true);
  });
});

describe("FE-C009 — the host card is a container, not a nested control", () => {
  it("the Open device link and the Run audit button are sibling focusable controls", async () => {
    const host = mount();
    await pump(host);

    const link = findNode(host.tree(), (e) => e.type === Link && /open device/i.test(String(e.props["aria-label"] ?? nodeText(e))));
    expect(link, "the host card has no named Open device link").toBeTruthy();
    const btn = control(host.tree(), "Run audit now");

    // Neither contains the other.
    expect(ancestorsOf(host.tree(), btn).some((a) => a.type === Link)).toBe(false);
    expect(!!findNode(link, (e) => e.type === Button)).toBe(false);
  });

  it("no control anywhere on the page sits inside a link", async () => {
    const host = mount();
    await pump(host);
    const offenders: string[] = [];
    let links = 0;
    let controls = 0;
    walk(host.tree(), (el) => {
      if (el.type !== Button && el.type !== Link) return undefined;
      if (el.type === Link) links++;
      else controls++;
      if (ancestorsOf(host.tree(), el).some((a) => a.type === Link && a !== el)) offenders.push(nodeText(el).trim() || "<unlabelled>");
      return undefined;
    });
    // Both counts are asserted so "nothing is nested" cannot be true just
    // because the page stopped rendering links or controls altogether.
    expect(links, "the page rendered no links to check").toBeGreaterThan(0);
    expect(controls, "the page rendered no controls to check").toBeGreaterThan(0);
    expect(offenders).toEqual([]);
  });

  it("a read-only role gets the link and an explanation instead of a live action", async () => {
    USER.current = { email: "viewer@vmr.local", role: "Viewer" };
    const host = mount();
    await pump(host);

    expect(findNode(host.tree(), (e) => e.type === Link && /open device/i.test(String(e.props["aria-label"] ?? "")))).toBeTruthy();
    expect(hasControl(host.tree(), "Run audit now"), "a Viewer was handed a live audit-request control").toBe(false);
    expect(treeHasText(host.tree(), /read-only/i)).toBe(true);
  });

  it("the skipped-host card is reachable by its own named link", async () => {
    api.mockImplementation(ok({
      findings: [], total: 0, devices: [],
      skippedHosts: [{ deviceId: "dev-z", hostname: "HOST-Z", reason: "OS below the auditor floor", at: "2026-09-01T00:00:00.000Z" }],
    }) as any);
    const host = mount();
    await pump(host);

    const link = findNode(host.tree(), (e) => e.type === Link && /open device HOST-Z/i.test(String(e.props["aria-label"] ?? "")));
    expect(link, "the skipped-host card has no named Open device link").toBeTruthy();
    expect(treeHasText(host.tree(), /HOST-Z/)).toBe(true);
  });
});
