import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createHookHost, findNode, installDomStub } from "../../../lib/hook-host";
import { RemediateKbModal } from "../../../components/remediate-kb-modal";

const nav = vi.hoisted(() => ({ id: "dev-1", push: vi.fn() }));
const user = vi.hoisted(() => ({ current: { id: "user-1", email: "operator@vmr.local", role: "Operator" } }));
const gate = vi.hoisted(() => ({ calls: [] as string[], approveAllowed: true }));
const published = vi.hoisted(() => ({
  pointer: null as null | { type: "finding" | "device"; id: string; label?: string },
  actions: [] as Array<{ id: string; label: string }>,
  handlers: {} as Record<string, () => void>,
  owner: null as string | null,
}));

vi.mock("next/navigation", () => ({
  useParams: () => ({ id: nav.id }),
  usePathname: () => `/devices/${nav.id}`,
  useRouter: () => ({ push: nav.push, replace: () => {}, back: () => {}, prefetch: () => {} }),
  useSearchParams: () => new URLSearchParams(),
}));

vi.mock("../../../components/auth", () => ({
  useAuth: () => ({ user: user.current, loaded: true }),
  AuthProvider: ({ children }: any) => children,
  getToken: () => "test-token",
  authHeaders: () => ({}),
  notifyAuthChange: () => {},
}));

vi.mock("../../../components/rbac", async () => {
  const actual = await vi.importActual<any>("../../../components/rbac");
  return {
    ...actual,
    capabilityFor: (role: unknown, action: string, does?: string) => {
      gate.calls.push(action);
      const result = actual.capabilityFor(role, action, does);
      return action === "approve" && !gate.approveAllowed ? { ...result, allowed: false } : result;
    },
  };
});

vi.mock("../../../components/api", async () => {
  const actual = await vi.importActual<any>("../../../components/api");
  return { ...actual, fetchApi: vi.fn() };
});

const remediation = vi.hoisted(() => ({ submit: vi.fn(async () => "Remediation requested") }));
vi.mock("../../../components/remediation-actions", () => ({ submitRemediationTask: remediation.submit }));

vi.mock("../../../components/page-context", async () => {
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
  };
});

import { fetchApi } from "../../../components/api";
import DevicePage from "./page";

const api = vi.mocked(fetchApi);
let host: any;
let currentFindings: any[];
let deviceResponse: (path: string) => Promise<any>;

const packageFinding = () => ({
  id: "f-1",
  deviceId: "dev-1",
  status: "open",
  riskScore: 91,
  hostname: "web-01",
  vulnerability: { cveId: "CVE-2026-1234", severity: "critical", cvss: 9.8 },
  evidenceJson: { software: { name: "openssl", version: "3.0.2", fixed: "3.0.14" } },
});

const kbFinding = () => ({
  ...packageFinding(),
  id: "f-kb",
  evidenceJson: { os: { product: "windows-server", release: "2022", fullBuild: "20348", fixedBuild: "20348.1" } },
});

async function settle(rounds = 24): Promise<void> {
  host.render();
  for (let index = 0; index < rounds; index++) await Promise.resolve();
  host.render();
}

beforeEach(() => {
  installDomStub();
  nav.id = "dev-1";
  nav.push.mockReset();
  user.current = { id: "user-1", email: "operator@vmr.local", role: "Operator" };
  remediation.submit.mockReset();
  remediation.submit.mockResolvedValue("Remediation requested");
  gate.calls = [];
  gate.approveAllowed = true;
  published.pointer = null;
  published.actions = [];
  published.handlers = {};
  published.owner = null;
  currentFindings = [packageFinding()];
  deviceResponse = async (path) => {
    const p = String(path);
    if (p === "/devices/dev-1") return { id: "dev-1", hostname: "web-01", os: "Debian", osBuild: "12" };
    if (p.startsWith("/findings?")) return { findings: currentFindings, total: currentFindings.length };
    if (p.startsWith("/remediations?")) return { tasks: [], total: 0 };
    if (p.startsWith("/devices/dev-1/posture")) return null;
    if (p.startsWith("/posture/devices/")) return { audits: [] };
    return {};
  };
  api.mockReset();
  api.mockImplementation((path: string) => deviceResponse(path));
  localStorage.clear();
});

afterEach(() => {
  host?.unmount();
  host = null;
  vi.restoreAllMocks();
});

describe("device page AI context and action chips", () => {
  it("publishes only the loaded device pointer and reuses its findings route", async () => {
    host = createHookHost(DevicePage, {});
    await settle();
    expect(published.pointer).toEqual({ type: "device", id: "dev-1", label: "web-01" });
    expect(published.actions).toEqual([
      { id: "device-remediate", label: "Remediate" },
      { id: "device-findings", label: "View findings" },
    ]);
    const serialized = JSON.stringify({ pointer: published.pointer, actions: published.actions });
    expect(serialized).not.toContain("Debian");
    expect(serialized).not.toContain("openssl");
    expect(serialized).not.toContain("evidenceJson");

    host.act(() => published.handlers["device-findings"]());
    expect(nav.push).toHaveBeenCalledWith("/findings?deviceId=dev-1");
  });

  it("reuses the existing package remediation handler", async () => {
    host = createHookHost(DevicePage, {});
    await settle();
    host.act(() => published.handlers["device-remediate"]());
    await settle();
    expect(remediation.submit).toHaveBeenCalledTimes(1);
    expect(remediation.submit).toHaveBeenCalledWith(currentFindings[0]);
  });

  it("prechecks device remediation with dispatch even when approve would refuse", async () => {
    host = createHookHost(DevicePage, {});
    await settle();
    gate.calls = [];
    gate.approveAllowed = false;

    host.act(() => published.handlers["device-remediate"]());
    await settle();

    expect(gate.calls[0]).toBe("dispatch");
    expect(remediation.submit).toHaveBeenCalledTimes(1);
    expect(remediation.submit).toHaveBeenCalledWith(currentFindings[0]);
  });

  it("offers and opens the existing KB flow when the device has only an eligible OS finding", async () => {
    currentFindings = [kbFinding()];
    host = createHookHost(DevicePage, {});
    await settle();
    expect(published.actions).toContainEqual({ id: "device-remediate", label: "Remediate KB" });
    host.act(() => published.handlers["device-remediate"]());
    await settle();
    const modal = findNode(host.tree(), (element) => element.type === RemediateKbModal);
    expect((modal?.props.finding as any)?.id).toBe("f-kb");
    expect(remediation.submit).not.toHaveBeenCalled();
  });

  it.each(["Viewer", "Auditor"])("registers no chips for %s", async (role) => {
    user.current = { id: `user-${role}`, email: `${role.toLowerCase()}@vmr.local`, role };
    host = createHookHost(DevicePage, {});
    await settle();
    expect(published.pointer).toEqual({ type: "device", id: "dev-1", label: "web-01" });
    expect(published.actions).toEqual([]);
    expect(Object.keys(published.handlers)).toEqual([]);
  });

  it("clears context and chips on a not-found response", async () => {
    deviceResponse = async (path) => {
      if (String(path) === "/devices/dev-1") throw Object.assign(new Error("not found"), { status: 404 });
      return {};
    };
    host = createHookHost(DevicePage, {});
    await settle();
    expect(findNode(host.tree(), (element) => typeof element.props.message === "string" && element.props.message.includes("404")), "positive control: the real not-found branch must render").toBeTruthy();
    expect(published.pointer).toBeNull();
    expect(published.actions).toEqual([]);
  });

  it("never republishes the previous device while a new route is loading", async () => {
    host = createHookHost(DevicePage, {});
    await settle();
    expect(published.pointer?.id).toBe("dev-1");

    let release!: (value: any) => void;
    const pending = new Promise<any>((resolve) => { release = resolve; });
    deviceResponse = async (path) => {
      const p = String(path);
      if (p === "/devices/dev-2") return pending;
      if (p.startsWith("/findings?")) return { findings: [], total: 0 };
      if (p.startsWith("/remediations?")) return { tasks: [], total: 0 };
      if (p.startsWith("/devices/dev-2/posture")) return null;
      if (p.startsWith("/posture/devices/")) return { audits: [] };
      return {};
    };
    nav.id = "dev-2";
    host.render();
    expect(published.pointer).toBeNull();
    expect(published.actions).toEqual([]);

    release({ id: "dev-2", hostname: "web-02", os: "Debian", osBuild: "12" });
    await settle();
    expect(published.pointer).toEqual({ type: "device", id: "dev-2", label: "web-02" });
  });

  it("clears the pointer and handlers on unmount", async () => {
    host = createHookHost(DevicePage, {});
    await settle();
    expect(published.pointer?.id).toBe("dev-1");
    host.unmount();
    host = null;
    expect(published.pointer).toBeNull();
    expect(published.actions).toEqual([]);
    expect(published.handlers).toEqual({});
  });
});
