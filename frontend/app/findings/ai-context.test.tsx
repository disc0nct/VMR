import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createHookHost, findNode, installDomStub, nodeText, treeHasText } from "../../lib/hook-host";
import { QueryParamsReader } from "../../lib/filter-query";
import { FindingEvidenceModal } from "../../components/finding-evidence-modal";
import { RemediateKbModal } from "../../components/remediate-kb-modal";

const user = vi.hoisted(() => ({ current: { id: "user-1", email: "analyst@vmr.local", role: "Analyst" } }));
const navigation = vi.hoisted(() => ({ push: vi.fn() }));
const aiConfig = vi.hoisted(() => ({
  current: {
    enabled: true,
    operatorDisabled: false,
    features: {
      assistantEnabled: true,
      contextEnabled: true,
      navigationHelpEnabled: true,
      remediationGuidanceEnabled: true,
      actionChipsEnabled: true,
      historyEnabled: false,
    },
    contextPolicy: "metadata_only",
    monthlyTokenCap: null,
    keySource: "ring",
    resolvedProvider: null,
  } as any,
}));
const search = vi.hoisted(() => ({ current: new URLSearchParams() }));
const published = vi.hoisted(() => ({
  pointer: null as null | { type: "finding" | "device"; id: string; label?: string },
  actions: [] as Array<{ id: string; label: string }>,
  handlers: {} as Record<string, () => void>,
  owner: null as string | null,
}));

vi.mock("../../components/auth", () => ({
  useAuth: () => ({ user: user.current, loaded: true }),
  AuthProvider: ({ children }: any) => children,
  getToken: () => "test-token",
  authHeaders: () => ({}),
  notifyAuthChange: () => {},
}));

vi.mock("next/navigation", () => ({
  usePathname: () => "/findings",
  useRouter: () => ({ push: navigation.push, replace: () => {}, back: () => {}, prefetch: () => {} }),
  useSearchParams: () => search.current,
}));

vi.mock("../../components/api", async () => {
  const actual = await vi.importActual<any>("../../components/api");
  return { ...actual, fetchApi: vi.fn() };
});

const remediation = vi.hoisted(() => ({ submit: vi.fn(async () => "Remediation requested") }));
vi.mock("../../components/remediation-actions", () => ({ submitRemediationTask: remediation.submit }));

// hook-host deliberately does not propagate React context. Keep the real hook
// lifecycle here while observing the page's actual pointer/descriptor/handler
// boundary; PageContextRegistry itself is covered by lib/page-context.test.tsx.
vi.mock("../../components/page-context", async () => {
  const { useEffect } = await import("react");
  return {
    useSetPageContext(pointer: any) {
      const type = pointer?.type;
      const id = pointer?.id;
      const label = pointer?.label;
      useEffect(() => {
        published.pointer = type && id ? { type, id, ...(label === undefined ? {} : { label }) } : null;
        return () => {
          if (published.pointer?.type === type && published.pointer?.id === id && published.pointer?.label === label) {
            published.pointer = null;
          }
        };
      }, [type, id, label]);
    },
    useRegisterAiActions(owner: string, actions: Array<{ id: string; label: string }>, handlers: Record<string, () => void>) {
      useEffect(() => {
        published.owner = owner;
        published.actions = actions;
        published.handlers = handlers;
        return () => {
          if (published.owner === owner) {
            published.owner = null;
            published.actions = [];
            published.handlers = {};
          }
        };
      });
    },
    useAiActionRegistry: () => ({
      actions: published.actions,
      run: (id: string) => published.handlers[id]?.(),
    }),
  };
});

import { fetchApi } from "../../components/api";
import FindingsPage from "./page";

const api = vi.mocked(fetchApi);
let host: any;
let currentFinding: any;

const packageFinding = () => ({
  id: "f-1",
  deviceId: "dev-1",
  tenantId: "tenant-1",
  status: "open",
  riskScore: 91,
  firstSeen: "2026-11-01T00:00:00.000Z",
  lastSeen: "2026-11-02T00:00:00.000Z",
  device: { hostname: "web-01", os: "Debian", osBuild: "12" },
  vulnerability: { cveId: "CVE-2026-1234", severity: "critical", cvss: 9.8 },
  evidenceJson: { software: { name: "openssl", version: "3.0.2", fixed: "3.0.14" } },
});

async function settle(rounds = 24): Promise<void> {
  host.render();
  for (let index = 0; index < rounds; index++) await Promise.resolve();
  host.render();
}

async function mountAndOpen(): Promise<void> {
  host = createHookHost(FindingsPage, {}, { seam: QueryParamsReader });
  await settle();
  expect(treeHasText(host.tree(), "CVE-2026-1234"), "positive control: the real queue row must render").toBe(true);
  const row = findNode(host.tree(), (element) => element.props.id === "f-1" && typeof element.props.onAction === "function");
  expect(row, "positive control: the real drawer opener must render").toBeTruthy();
  host.act(() => (row!.props.onAction as () => void)());
  await settle();
}

function drawerBackdrop(): any {
  const backdrop = findNode(host.tree(), (element) =>
    element.props.isOpen === true &&
    typeof element.props.onOpenChange === "function" &&
    !!findNode(element, (child) => child.props["aria-label"] === "Finding details"),
  );
  expect(backdrop, "positive control: the real finding drawer must be open").toBeTruthy();
  return backdrop;
}

beforeEach(() => {
  installDomStub();
  user.current = { id: "user-1", email: "analyst@vmr.local", role: "Analyst" };
  aiConfig.current = {
    enabled: true,
    operatorDisabled: false,
    features: {
      assistantEnabled: true,
      contextEnabled: true,
      navigationHelpEnabled: true,
      remediationGuidanceEnabled: true,
      actionChipsEnabled: true,
      historyEnabled: false,
    },
    contextPolicy: "metadata_only",
    monthlyTokenCap: null,
    keySource: "ring",
    resolvedProvider: null,
  };
  navigation.push.mockReset();
  remediation.submit.mockReset();
  remediation.submit.mockResolvedValue("Remediation requested");
  published.pointer = null;
  published.actions = [];
  published.handlers = {};
  published.owner = null;
  currentFinding = packageFinding();
  api.mockReset();
  api.mockImplementation(async (path: string) => {
    const p = String(path);
    if (p === "/ai/config") return aiConfig.current;
    if (p === "/findings/assignees") return { users: [], total: 0 };
    if (p.startsWith("/findings?")) return { findings: [currentFinding], total: 1 };
    if (p === "/findings/f-1") return { finding: { ...currentFinding, linkedTasks: [] } };
    if (p === "/reports/evidence/dev-1/f-1/diff") return { evidence: null };
    if (p === "/devices") return { devices: [] };
    return {};
  });
  localStorage.clear();
  search.current = new URLSearchParams();
});

afterEach(() => {
  host?.unmount();
  host = null;
  vi.restoreAllMocks();
});

describe("findings page AI context and action chips", () => {
  it("publishes only the selected finding pointer and clears it with the real drawer", async () => {
    await mountAndOpen();
    expect(published.pointer).toEqual({ type: "finding", id: "f-1", label: "CVE-2026-1234" });
    expect(published.actions).toEqual([
      { id: "finding-triage", label: "Triage" },
      { id: "finding-remediate", label: "Remediate" },
      { id: "finding-evidence", label: "View evidence" },
      { id: "finding-device", label: "Open device" },
    ]);
    const serialized = JSON.stringify({ pointer: published.pointer, actions: published.actions });
    expect(serialized).not.toContain("web-01");
    expect(serialized).not.toContain("openssl");
    expect(serialized).not.toContain("evidenceJson");

    host.act(() => drawerBackdrop().props.onOpenChange(false));
    await settle();
    expect(published.pointer).toBeNull();
    expect(published.actions).toEqual([]);
  });

  it("pins the finding when Ask AI closes the drawer and keeps its chips usable", async () => {
    const dispatched = vi.fn();
    (window as any).dispatchEvent = dispatched;
    await mountAndOpen();

    const ask = findNode(host.tree(), (element) =>
      typeof element.props.onPress === "function" && nodeText(element).trim() === "Ask AI");
    expect(ask, "the drawer must expose an Ask AI handoff").toBeTruthy();
    host.act(() => (ask!.props.onPress as () => void)());
    await settle();

    expect(findNode(host.tree(), (element) =>
      element.props.isOpen === true &&
      typeof element.props.onOpenChange === "function" &&
      !!findNode(element, (child) => child.props["aria-label"] === "Finding details"))).toBeNull();
    expect(published.pointer).toEqual({ type: "finding", id: "f-1", label: "CVE-2026-1234" });
    expect(published.actions).toHaveLength(4);
    expect(dispatched).toHaveBeenCalledTimes(1);
    expect((dispatched.mock.calls[0][0] as Event).type).toBe("vmr-ai-open");

    host.act(() => published.handlers["finding-evidence"]());
    await settle();
    expect(api).toHaveBeenCalledWith("/reports/evidence/dev-1/f-1/diff");

    const row = findNode(host.tree(), (element) => element.props.id === "f-1" && typeof element.props.onAction === "function");
    host.act(() => (row!.props.onAction as () => void)());
    await settle();
    host.act(() => drawerBackdrop().props.onOpenChange(false));
    await settle();
    expect(published.pointer, "selecting another finding must clear the pin").toBeNull();
  });

  it("hides Remediate when a pinned finding already has an open task", async () => {
    const original = api.getMockImplementation()!;
    api.mockImplementation(((path: string, init: any) => {
      if (String(path) === "/findings/f-1") {
        return Promise.resolve({
          finding: {
            ...currentFinding,
            linkedTasks: [{ id: "task-open-1", status: "pending_approval", action: "pkg_update" }],
          },
        });
      }
      return original(path, init);
    }) as typeof fetchApi);

    await mountAndOpen();
    const ask = findNode(host.tree(), (element) =>
      typeof element.props.onPress === "function" && nodeText(element).trim() === "Ask AI");
    expect(ask, "positive control: the handoff action must exist").toBeTruthy();
    host.act(() => (ask!.props.onPress as () => void)());
    await settle();

    expect(published.pointer).toEqual({ type: "finding", id: "f-1", label: "CVE-2026-1234" });
    expect(published.actions.some((action) => action.id === "finding-triage"), "the read flows remain").toBe(true);
    expect(published.actions.some((action) => action.id === "finding-remediate"), "an open task must suppress Remediate after pinning").toBe(false);
  });

  it("does not offer Ask AI when the assistant is tenant-disabled", async () => {
    aiConfig.current = { ...aiConfig.current, enabled: false, features: { ...aiConfig.current.features, assistantEnabled: false } };
    await mountAndOpen();
    expect(drawerBackdrop(), "positive control: the drawer still opens").toBeTruthy();
    expect(findNode(host.tree(), (element) =>
      typeof element.props.onPress === "function" && nodeText(element).trim() === "Ask AI")).toBeNull();
  });

  it("keeps the same registry-owned chips usable inside the modal finding drawer", async () => {
    await mountAndOpen();
    const group = findNode(host.tree(), (element) => element.props.role === "group" && element.props["aria-label"] === "Ask AI actions");
    expect(group, "the modal drawer must expose the registry chips without reimplementing the server flag").toBeTruthy();
    expect(nodeText(group)).toContain("Triage");
    expect(nodeText(group)).toContain("Remediate");
    expect(nodeText(group)).toContain("View evidence");
    expect(nodeText(group)).toContain("Open device");
    const evidence = findNode(group, (element) => typeof element.props.onPress === "function" && nodeText(element).trim() === "View evidence");
    expect(evidence).toBeTruthy();
    host.act(() => (evidence!.props.onPress as () => void)());
    await settle();
    expect(api).toHaveBeenCalledWith("/reports/evidence/dev-1/f-1/diff");
  });

  it("opens the existing triage and evidence flows from the registered handlers", async () => {
    await mountAndOpen();
    expect(published.handlers["finding-triage"]).toBeTypeOf("function");
    host.act(() => published.handlers["finding-triage"]());
    await settle();
    const triage = findNode(host.tree(), (element) => element.props["aria-label"] === "Triage finding");
    expect(triage, "the chip must open the page's existing gated triage modal").toBeTruthy();
    expect(nodeText(triage)).toContain("CVE-2026-1234");
    expect(api.mock.calls.some(([path, init]) => String(path) === "/findings/f-1/triage" && (init as any)?.method === "POST")).toBe(false);

    expect(published.handlers["finding-evidence"]).toBeTypeOf("function");
    host.act(() => published.handlers["finding-evidence"]());
    await settle();
    expect(api).toHaveBeenCalledWith("/reports/evidence/dev-1/f-1/diff");
    const evidence = findNode(host.tree(), (element) => element.type === FindingEvidenceModal);
    expect((evidence?.props.target as any)?.id).toBe("f-1");
  });

  it("reuses the existing package remediation handler and device route", async () => {
    await mountAndOpen();
    host.act(() => published.handlers["finding-remediate"]());
    await settle();
    expect(remediation.submit).toHaveBeenCalledTimes(1);
    expect(remediation.submit).toHaveBeenCalledWith(currentFinding, undefined);

    host.act(() => published.handlers["finding-device"]());
    expect(navigation.push).toHaveBeenCalledWith("/devices/dev-1");
  });

  it("opens the existing KB modal for an eligible OS finding", async () => {
    currentFinding = {
      ...packageFinding(),
      evidenceJson: { os: { product: "windows-server", release: "2022", fullBuild: "20348", fixedBuild: "20348.1" } },
    };
    await mountAndOpen();
    expect(published.actions).toContainEqual({ id: "finding-remediate", label: "Remediate KB" });
    host.act(() => published.handlers["finding-remediate"]());
    await settle();
    const modal = findNode(host.tree(), (element) => element.type === RemediateKbModal);
    expect((modal?.props.finding as any)?.id).toBe("f-1");
    expect(remediation.submit).not.toHaveBeenCalled();
  });

  it("does not offer remediation for a settled finding but keeps the read flows", async () => {
    currentFinding = { ...packageFinding(), status: "verified_fixed" };
    await mountAndOpen();
    expect(published.actions).toEqual([
      { id: "finding-triage", label: "Triage" },
      { id: "finding-evidence", label: "View evidence" },
      { id: "finding-device", label: "Open device" },
    ]);
    expect(published.handlers["finding-remediate"]).toBeUndefined();
    expect(published.handlers["finding-evidence"]).toBeTypeOf("function");
  });

  it.each(["Viewer", "Auditor"])("registers no chips for %s", async (role) => {
    user.current = { id: `user-${role}`, email: `${role.toLowerCase()}@vmr.local`, role };
    await mountAndOpen();
    expect(published.pointer).toEqual({ type: "finding", id: "f-1", label: "CVE-2026-1234" });
    expect(published.actions).toEqual([]);
    expect(Object.keys(published.handlers)).toEqual([]);
  });

  it("clears the pointer and handlers on unmount", async () => {
    await mountAndOpen();
    expect(published.pointer?.id).toBe("f-1");
    host.unmount();
    host = null;
    expect(published.pointer).toBeNull();
    expect(published.actions).toEqual([]);
    expect(published.handlers).toEqual({});
  });
});
