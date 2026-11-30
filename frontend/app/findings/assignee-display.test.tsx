/**
 * QA m4 — the findings drawer must not render a raw opaque assignee id.
 *
 * The assignee directory is enabled-only. A disabled user's existing finding
 * assignment is intentionally preserved, so the drawer must show a stable
 * "Disabled user" option/label when a successful, complete directory read does
 * not contain the current id. If the directory could not be read or hit its 500
 * row cap (including the expected Viewer/Auditor 403), it must say
 * "Assignee unavailable" rather than inventing a disability claim.
 *
 * These tests drive the REAL FindingsPage through the repo's hook host, open the
 * real row action, and inspect the real <select>/<option> tree. Every negative
 * claim has a positive control in the same rendered tree.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createHookHost, findNode, installDomStub, nodeText, provesTextAbsent, treeHasText, walk } from "../../lib/hook-host";
import { QueryParamsReader } from "../../lib/filter-query";

const USER = vi.hoisted(() => ({ current: { email: "analyst@vmr.local", role: "Analyst" } }));
const sp = vi.hoisted(() => ({ current: new URLSearchParams() }));

vi.mock("../../components/auth", () => ({
  useAuth: () => ({ user: USER.current, loaded: true, can: (action: string) => canRole(action), isSuperAdmin: USER.current.role === "SuperAdmin", load: () => {}, logout: () => {} }),
  AuthProvider: ({ children }: any) => children,
  getToken: () => "test-token",
  authHeaders: () => ({}),
  notifyAuthChange: () => {},
}));

vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: () => {}, replace: () => {}, back: () => {}, prefetch: () => {} }),
  usePathname: () => "/findings",
  useParams: () => ({ id: "dev-1" }),
  useSearchParams: () => sp.current,
}));

vi.mock("../../components/page-context", () => ({
  useSetPageContext: () => {},
  useRegisterAiActions: () => {},
  useAiActionRegistry: () => ({ actions: [], run: () => {} }),
}));

vi.mock("../../components/api", async () => {
  const actual = await vi.importActual<any>("../../components/api");
  return { ...actual, fetchApi: vi.fn() };
});

import { fetchApi } from "../../components/api";
import { roleCan } from "../../components/rbac";
import FindingsPage from "./page";

const api = vi.mocked(fetchApi);
const canRole = (action: string) => roleCan(USER.current.role, action);

const ACTIVE_ID = "user-active-opaque-id";
const DISABLED_ID = "user-disabled-opaque-id";
const ACTIVE = { id: ACTIVE_ID, email: "active.operator@vmr.local", role: "Operator", tenantId: "t_default" };
const CVE = "CVE-2026-4242";

let activeHost: any = null;
let assigneeId: string | null = ACTIVE_ID;
let directoryFails = false;
let directoryAtCap = false;
let assignmentResponse: any = { finding: { id: "f-assignee", assigneeId: null } };

const finding = () => ({
  id: "f-assignee",
  deviceId: "dev-1",
  tenantId: "t_default",
  status: "open",
  riskScore: 80,
  firstSeen: "2026-01-01T00:00:00.000Z",
  lastSeen: "2026-01-02T00:00:00.000Z",
  assigneeId,
  device: { hostname: "HOST-1", os: "Linux", osBuild: "1" },
  vulnerability: { cveId: CVE, severity: "high", cvss: 8.1 },
  evidenceJson: { software: { name: "openssl", version: "3.0.2", vendor: "debian" } },
});

/** Render FIRST so effects start, drain a fixed count, then paint their state. */
async function settle(host: any, rounds = 24): Promise<void> {
  host.render();
  for (let i = 0; i < rounds; i++) await Promise.resolve();
  host.render();
}

async function mountAndOpenDrawer(): Promise<any> {
  const host = createHookHost(FindingsPage, {}, { seam: QueryParamsReader });
  activeHost = host;
  await settle(host);
  expect(treeHasText(host.tree(), CVE), "positive control: the queue must paint its finding before the drawer claim means anything").toBe(true);

  const opener = findNode(host.tree(), (el) => typeof el.props.onAction === "function");
  expect(opener, "positive control: the real row action must be present").toBeTruthy();
  if (!opener) throw new Error("findings row rendered no onAction opener");
  host.act(() => (opener.props.onAction as () => void)());
  await settle(host);
  return host;
}

function assigneeSelect(host: any): any {
  const select = findNode(host.tree(), (el) => el.type === "select" && el.props["aria-label"] === "Assignee");
  expect(select, "the Analyst drawer must render the real assignee picker").toBeTruthy();
  return select;
}

function optionsOf(select: any): Array<{ value: unknown; text: string; disabled: boolean }> {
  const out: Array<{ value: unknown; text: string; disabled: boolean }> = [];
  walk(select, (el) => {
    if (el.type === "option") out.push({ value: el.props.value, text: nodeText(el), disabled: el.props.disabled === true });
    return undefined;
  });
  return out;
}

function tableViewTabs(host: any): any {
  const tabs = findNode(host.tree(), (el) =>
    typeof el.props.onSelectionChange === "function" &&
    (el.props.selectedKey === "grouped" || el.props.selectedKey === "flat") &&
    !!findNode(el, (child) => child.props["aria-label"] === "Table view"));
  expect(tabs, "positive control: the real grouped/flat Tabs control must be rendered").toBeTruthy();
  return tabs;
}

function findingReadCount(): number {
  return api.mock.calls.filter(([path]) => String(path).startsWith("/findings?")).length;
}

/** Drive the real view Tabs, then let its ensurePage effect settle. */
async function switchView(host: any, view: "grouped" | "flat"): Promise<void> {
  const readsBefore = findingReadCount();
  const tabs = tableViewTabs(host);
  host.act(() => { (tabs.props.onSelectionChange as (key: string) => void)(view); });
  await settle(host);
  expect(tableViewTabs(host).props.selectedKey).toBe(view);
  expect(findingReadCount(), "positive control: this one-finding range is already cached, so the view switch must exercise ensurePage's cache republish path").toBe(readsBefore);
}

/** Close the real drawer and reopen the row from the post-ensurePage queue. */
async function reopenFindingFromQueue(host: any): Promise<void> {
  const backdrop = findNode(host.tree(), (el) =>
    el.props.isOpen === true &&
    typeof el.props.onOpenChange === "function" &&
    !!findNode(el, (child) => child.props["aria-label"] === "Finding details"));
  expect(backdrop, "positive control: the real finding drawer must be open before it can be closed").toBeTruthy();
  if (!backdrop) throw new Error("finding drawer rendered no close handler");
  host.act(() => { (backdrop.props.onOpenChange as (open: boolean) => void)(false); });
  await settle(host);

  const row = findNode(host.tree(), (el) => el.props.id === "f-assignee" && typeof el.props.onAction === "function");
  expect(row, "positive control: the queue must still render the finding row after the view switch").toBeTruthy();
  if (!row) throw new Error("findings queue rendered no row after the view switch");
  host.act(() => { (row.props.onAction as () => void)(); });
  await settle(host);
}

beforeEach(() => {
  installDomStub();
  USER.current = { email: "analyst@vmr.local", role: "Analyst" };
  assigneeId = ACTIVE_ID;
  directoryFails = false;
  directoryAtCap = false;
  assignmentResponse = { finding: { id: "f-assignee", assigneeId: null } };
  api.mockReset();
  api.mockImplementation(async (path: string) => {
    const p = String(path);
    if (p === "/findings/assignees") {
      if (directoryFails) throw Object.assign(new Error("Forbidden: Analyst+ required"), { status: 403 });
      const users = directoryAtCap
        ? Array.from({ length: 500 }, (_, i) => i === 0 ? ACTIVE : { ...ACTIVE, id: `capped-user-${i}`, email: `user-${String(i).padStart(3, "0")}@vmr.local` })
        : [ACTIVE];
      return { users, total: users.length };
    }
    if (p.startsWith("/findings?")) return { findings: [finding()], total: 1 };
    if (p === "/findings/f-assignee/assign") return assignmentResponse;
    if (p.startsWith("/findings/")) return { finding: { ...finding(), linkedTasks: [] } };
    if (p === "/devices") return { devices: [] };
    return {};
  });
  localStorage.clear();
});

afterEach(() => {
  activeHost?.unmount();
  activeHost = null;
});

describe("finding assignee display", () => {
  it("shows an enabled assignee's email and keeps Unassigned available", async () => {
    const host = await mountAndOpenDrawer();
    const select = assigneeSelect(host);
    const options = optionsOf(select);

    expect(select.props.value).toBe(ACTIVE_ID);
    expect(options).toContainEqual({ value: ACTIVE_ID, text: ACTIVE.email, disabled: false });
    expect(options).toContainEqual({ value: "", text: "Unassigned", disabled: false });
    expect(options.some((o) => o.text === "Disabled user")).toBe(false);
  }, 30000);

  it("renders a preserved disabled assignment as Disabled user, never the raw id", async () => {
    assigneeId = DISABLED_ID;
    const host = await mountAndOpenDrawer();
    const select = assigneeSelect(host);
    const options = optionsOf(select);

    // Positive controls first: this is a live picker with real choices, so the
    // absence claim below cannot pass on an empty render.
    expect(options).toContainEqual({ value: "", text: "Unassigned", disabled: false });
    expect(options).toContainEqual({ value: ACTIVE_ID, text: ACTIVE.email, disabled: false });
    expect(select.props.value).toBe(DISABLED_ID);
    expect(options).toContainEqual({ value: DISABLED_ID, text: "Disabled user", disabled: true });
    expect(provesTextAbsent(select, DISABLED_ID), "the opaque id must not be painted as the option label").toBe(true);
  }, 30000);

  it("does not call an assignee disabled when a full directory page may be truncated", async () => {
    assigneeId = DISABLED_ID;
    directoryAtCap = true;
    const host = await mountAndOpenDrawer();
    const select = assigneeSelect(host);
    const options = optionsOf(select);

    expect(options).toContainEqual({ value: "", text: "Unassigned", disabled: false });
    expect(options).toContainEqual({ value: ACTIVE_ID, text: ACTIVE.email, disabled: false });
    expect(options).toContainEqual({ value: DISABLED_ID, text: "Assignee unavailable", disabled: true });
    expect(options.some((o) => o.text === "Disabled user")).toBe(false);
    expect(provesTextAbsent(select, DISABLED_ID)).toBe(true);
  }, 30000);

  it("does not call an assignee disabled when the directory read failed", async () => {
    assigneeId = DISABLED_ID;
    directoryFails = true;
    const host = await mountAndOpenDrawer();
    const select = assigneeSelect(host);
    const options = optionsOf(select);

    expect(options).toContainEqual({ value: "", text: "Unassigned", disabled: false });
    expect(select.props.value).toBe(DISABLED_ID);
    expect(options).toContainEqual({ value: DISABLED_ID, text: "Assignee unavailable", disabled: true });
    expect(options.some((o) => o.text === "Disabled user")).toBe(false);
    expect(provesTextAbsent(select, DISABLED_ID)).toBe(true);
  }, 30000);

  it("gives a read-only role the same stable fallback without exposing the id", async () => {
    USER.current = { email: "viewer@vmr.local", role: "Viewer" };
    assigneeId = DISABLED_ID;
    directoryFails = true; // the real enabled-only directory is Analyst+
    const host = await mountAndOpenDrawer();

    expect(findNode(host.tree(), (el) => el.type === "select" && el.props["aria-label"] === "Assignee")).toBeNull();
    expect(treeHasText(host.tree(), "Assignee:"), "positive control: the read-only assignee row must be painted").toBe(true);
    expect(treeHasText(host.tree(), "Assignee unavailable")).toBe(true);
    expect(provesTextAbsent(host.tree(), DISABLED_ID), "a read-only user must not see the opaque id either").toBe(true);
  }, 30000);

  it("applies a valid unassignment response and reports success", async () => {
    const host = await mountAndOpenDrawer();
    const select = assigneeSelect(host);
    expect(typeof select.props.onChange, "positive control: the real picker must carry its assignment handler").toBe("function");

    host.act(() => { void (select.props.onChange as (event: any) => void)({ target: { value: "" } }); });
    await settle(host);

    expect(api).toHaveBeenCalledWith("/findings/f-assignee/assign", expect.objectContaining({
      method: "PATCH",
      json: { assigneeId: null, expectedStatus: "open" },
    }));
    expect(assigneeSelect(host).props.value).toBe("");
    expect(treeHasText(host.tree(), "Unassigned.")).toBe(true);
  }, 30000);

  it("keeps a confirmed assignment in the accumulated queue across a cached view switch", async () => {
    assigneeId = null;
    const host = await mountAndOpenDrawer();
    expect(treeHasText(host.tree(), CVE), "positive control: the assignment claim requires a rendered queue finding").toBe(true);
    expect(assigneeSelect(host).props.value).toBe("");

    // Model the server commit as well as the response the page must validate.
    assigneeId = ACTIVE_ID;
    assignmentResponse = { finding: { ...finding(), assigneeId: ACTIVE_ID } };
    const select = assigneeSelect(host);
    expect(typeof select.props.onChange, "positive control: the real picker must carry its assignment handler").toBe("function");
    host.act(() => { void (select.props.onChange as (event: any) => void)({ target: { value: ACTIVE_ID } }); });
    await settle(host);

    expect(api).toHaveBeenCalledWith("/findings/f-assignee/assign", expect.objectContaining({
      method: "PATCH",
      json: { assigneeId: ACTIVE_ID, expectedStatus: "open" },
    }));
    expect(assigneeSelect(host).props.value).toBe(ACTIVE_ID);
    expect(treeHasText(host.tree(), "Assigned.")).toBe(true);

    await switchView(host, "flat");
    await reopenFindingFromQueue(host);
    expect(assigneeSelect(host).props.value, "ensurePage must not republish the pre-assignment cache over the confirmed server response").toBe(ACTIVE_ID);
  }, 30000);

  it("keeps a confirmed unassignment in the accumulated queue across a cached view switch", async () => {
    const host = await mountAndOpenDrawer();
    expect(treeHasText(host.tree(), CVE), "positive control: the unassignment claim requires a rendered queue finding").toBe(true);
    expect(assigneeSelect(host).props.value).toBe(ACTIVE_ID);

    assignmentResponse = { finding: { ...finding(), assigneeId: null } };
    const select = assigneeSelect(host);
    expect(typeof select.props.onChange, "positive control: the real picker must carry its assignment handler").toBe("function");
    host.act(() => { void (select.props.onChange as (event: any) => void)({ target: { value: "" } }); });
    await settle(host);

    expect(api).toHaveBeenCalledWith("/findings/f-assignee/assign", expect.objectContaining({
      method: "PATCH",
      json: { assigneeId: null, expectedStatus: "open" },
    }));
    expect(assigneeSelect(host).props.value).toBe("");
    expect(treeHasText(host.tree(), "Unassigned.")).toBe(true);
    assigneeId = null; // any later server read now reflects the confirmed commit

    await switchView(host, "flat");
    await reopenFindingFromQueue(host);
    expect(assigneeSelect(host).props.value, "ensurePage must not republish the pre-unassignment cache over the confirmed server response").toBe("");
  }, 30000);

  it.each([
    {},
    { finding: {} },
    { finding: { id: "other-finding", assigneeId: null } },
    { finding: { id: "f-assignee", assigneeId: ACTIVE_ID } },
  ])("does not report local success for an invalid assignment response %j", async (response) => {
    assignmentResponse = response;
    const host = await mountAndOpenDrawer();
    const select = assigneeSelect(host);
    expect(typeof select.props.onChange, "positive control: the real picker must carry its assignment handler").toBe("function");

    host.act(() => { void (select.props.onChange as (event: any) => void)({ target: { value: "" } }); });
    await settle(host);

    expect(api).toHaveBeenCalledWith("/findings/f-assignee/assign", expect.objectContaining({
      method: "PATCH",
      json: { assigneeId: null, expectedStatus: "open" },
    }));
    expect(assigneeSelect(host).props.value, "a malformed response must not mutate the selected finding").toBe(ACTIVE_ID);
    expect(treeHasText(host.tree(), /assignment could not be confirmed/i)).toBe(true);
    expect(provesTextAbsent(host.tree(), "Unassigned.")).toBe(true);
  }, 30000);

  it("renders an unassigned finding as Unassigned", async () => {
    assigneeId = null;
    const host = await mountAndOpenDrawer();
    const select = assigneeSelect(host);

    expect(select.props.value).toBe("");
    expect(optionsOf(select)).toContainEqual({ value: "", text: "Unassigned", disabled: false });
  }, 30000);
});
