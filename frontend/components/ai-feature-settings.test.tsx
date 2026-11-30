import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { Input, Select, Switch } from "@heroui/react";
import { createHookHost, findNode, installDomStub, nodeText, treeHasText, type HookHost } from "../lib/hook-host";
import { unexplainedControls } from "../lib/a11y-model";
import { capabilityFor } from "./rbac";
import { Button as UiButton } from "./ui";

const fixture = vi.hoisted(() => ({
  role: "TenantAdmin",
  usageFailure: false,
  usage: {
    from: "2026-11-01",
    to: "2026-11-30",
    scope: "tenant",
    totals: {
      promptTokens: 1234,
      completionTokens: 5678,
      requests: 2,
      costMicroUsd: 0,
      pricedRequests: 0,
      unpricedRequests: 2,
      estimatedRequests: 0,
    },
    byDay: [],
    byModel: [],
    byUser: [],
    prices: [],
  } as any,
  config: {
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
    monthlyTokenCap: 10000,
    keySource: "ring",
    resolvedProvider: { provider: "openai", model: "gpt-test", source: "tenant" },
  } as any,
}));

vi.mock("./auth", () => ({
  useAuth: () => ({ user: { id: "user-1", email: "admin@vmr.local", role: fixture.role }, loaded: true, load: () => {} }),
  AuthProvider: ({ children }: any) => children,
}));
vi.mock("next/navigation", () => ({
  usePathname: () => "/settings",
  useRouter: () => ({ push() {}, replace() {}, prefetch() {} }),
  useSearchParams: () => new URLSearchParams(),
}));
vi.mock("./api", async () => {
  const actual = await vi.importActual<any>("./api");
  return { ...actual, fetchApi: vi.fn(), fetchRaw: vi.fn(), getApiBase: () => "http://localhost:3001/api/v1" };
});

import { fetchApi } from "./api";
import { AiFeatureSettings } from "./ai-feature-settings";
import { AiUsageDashboard } from "./ai-usage-dashboard";
import { AiSettingsModal } from "./ai-settings-modal";
import SettingsPage, { SECTIONS } from "../app/settings/page";
import type { AiUsageView } from "../lib/ai-types";

const api = vi.mocked(fetchApi);
let hosts: HookHost<any>[] = [];

async function pump(host: HookHost<any>, rounds = 32): Promise<void> {
  host.render();
  for (let index = 0; index < rounds; index++) await Promise.resolve();
  host.render();
}

function mount(component: any = AiFeatureSettings): HookHost<any> {
  const host = createHookHost(component, {});
  hosts.push(host);
  return host;
}

function toggle(host: HookHost<any>, label: string): any {
  const found = findNode(host.tree(), (element) => element.type === Switch && element.props["aria-label"] === label);
  if (!found) throw new Error(`No AI feature switch named ${label}`);
  return found;
}

function change(host: HookHost<any>, element: any, value: unknown): void {
  host.act(() => {
    if (typeof element.props.onChange === "function") element.props.onChange(value);
    else if (typeof element.props.onSelectionChange === "function") element.props.onSelectionChange(value);
  });
}

function press(host: HookHost<any>, label: string): void {
  const found = findNode(host.tree(), (element) =>
    (element.props["aria-label"] === label || nodeText(element).trim() === label) &&
    (typeof element.props.onPress === "function" || typeof element.props.onClick === "function"),
  );
  if (!found) throw new Error(`No button named ${label}`);
  host.act(() => {
    if (typeof found.props.onPress === "function") found.props.onPress();
    else (found.props.onClick as () => void)();
  });
}

function configWrites(): Array<{ path: string; body: any }> {
  return api.mock.calls
    .filter(([path, init]) => path === "/ai/config" && (init as any)?.method === "PUT")
    .map(([path, init]) => ({ path: String(path), body: (init as any).json }));
}

beforeEach(() => {
  installDomStub();
  (window.location as any).hash = "";
  fixture.role = "TenantAdmin";
  fixture.usageFailure = false;
  fixture.usage = {
    from: "2026-11-01",
    to: "2026-11-30",
    scope: "tenant",
    totals: {
      promptTokens: 1234,
      completionTokens: 5678,
      requests: 2,
      costMicroUsd: 0,
      pricedRequests: 0,
      unpricedRequests: 2,
      estimatedRequests: 0,
    },
    byDay: [],
    byModel: [],
    byUser: [],
    prices: [],
  } satisfies AiUsageView;
  fixture.config = {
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
    monthlyTokenCap: 10000,
    keySource: "ring",
    resolvedProvider: { provider: "openai", model: "gpt-test", source: "tenant" },
  };
  hosts = [];
  api.mockReset();
  api.mockImplementation(async (path: string, init: any) => {
    if (path === "/ai/config") {
      if (init?.method === "PUT") {
        const flags = { ...fixture.config.features, ...init.json };
        fixture.config = { ...fixture.config, ...flags, features: flags };
        return {
          assistantEnabled: flags.assistantEnabled,
          contextEnabled: flags.contextEnabled,
          navigationHelpEnabled: flags.navigationHelpEnabled,
          remediationGuidanceEnabled: flags.remediationGuidanceEnabled,
          actionChipsEnabled: flags.actionChipsEnabled,
          historyEnabled: flags.historyEnabled,
          contextPolicy: fixture.config.contextPolicy,
          monthlyTokenCap: fixture.config.monthlyTokenCap,
        };
      }
      return fixture.config;
    }
    if (path.startsWith("/ai/usage")) {
      if (fixture.usageFailure) throw new Error("usage read failed");
      return fixture.usage;
    }
    if (path === "/settings") return { settings: {} };
    if (path.includes("/trivy/install/status")) return { state: "idle", version: null, progress: null };
    if (path === "/settings/trivy") return { autoUpdateEngine: true, autoUpdateDb: true, stagedVersion: "0.75.0", binaries: {}, dbSeed: null };
    if (path === "/settings/posture") return { tools: {} };
    if (path.includes("/posture/install/status")) return { state: "idle" };
    return {};
  });
});

afterEach(() => {
  for (const host of hosts.splice(0)) host.unmount();
  vi.restoreAllMocks();
});

describe("AI feature settings", () => {
  it("loads server state and persists each of the six feature toggles", async () => {
    fixture.config.features.historyEnabled = true;
    const host = mount();
    await pump(host);
    const rows = [
      ["AI assistant", "assistantEnabled"],
      ["Page context", "contextEnabled"],
      ["Navigation help", "navigationHelpEnabled"],
      ["Remediation guidance", "remediationGuidanceEnabled"],
      ["Action chips", "actionChipsEnabled"],
      ["Conversation history", "historyEnabled"],
    ] as const;

    for (const [label, key] of rows) {
      const control = toggle(host, label);
      expect(control.props.isSelected, `${label} must draw the server value`).toBe(true);
      change(host, control, false);
      await pump(host);
      expect(configWrites().at(-1)?.body).toEqual({ [key]: false });
      const failure = findNode(host.tree(), (element) => element.props.status === "danger");
      expect(nodeText(failure), `${label} unexpectedly rolled back`).toBe("");
      expect(toggle(host, label).props.isSelected, `${label} should reconcile to the server's false`).toBe(false);
    }
    expect(configWrites()).toHaveLength(6);
  });

  it("greys every dependent toggle while the assistant is off and keeps the master switch live", async () => {
    fixture.config.features.assistantEnabled = false;
    const host = mount();
    await pump(host);
    expect(toggle(host, "AI assistant").props.isDisabled, "The master switch must stay usable").toBeFalsy();
    for (const label of ["Page context", "Navigation help", "Remediation guidance", "Action chips", "Conversation history"]) {
      expect(toggle(host, label).props.isDisabled, `${label} must be held disabled`).toBe(true);
    }
    expect(treeHasText(host.tree(), "Turn on the AI assistant to change this setting.")).toBe(true);

    change(host, toggle(host, "AI assistant"), true);
    await pump(host);
    expect(configWrites().at(-1)?.body).toEqual({ assistantEnabled: true });
    for (const label of ["Page context", "Navigation help", "Remediation guidance", "Action chips", "Conversation history"]) {
      expect(toggle(host, label).props.isDisabled, `${label} must re-enable with the assistant`).toBe(false);
    }
  });

  it("defaults Conversation history off and explains opt-in, owner-only access, and 30-day retention", async () => {
    const host = mount();
    await pump(host);
    const control = toggle(host, "Conversation history");
    expect(control.props.isSelected).toBe(false);
    expect(treeHasText(host.tree(), "Conversation history")).toBe(true);
    expect(treeHasText(host.tree(), /opt in per conversation/i)).toBe(true);
    expect(treeHasText(host.tree(), /only you can open your threads/i)).toBe(true);
    expect(treeHasText(host.tree(), /30 days/i)).toBe(true);
    expect(treeHasText(host.tree(), /encrypted/i)).toBe(true);
  });

  it("announces a saved change so the persistent assistant can refresh its server gate", async () => {
    const dispatch = vi.fn();
    (window as any).dispatchEvent = dispatch;
    const host = mount();
    await pump(host);
    change(host, toggle(host, "AI assistant"), false);
    await pump(host);
    expect(dispatch).toHaveBeenCalledTimes(1);
    expect((dispatch.mock.calls[0][0] as Event).type).toBe("vmr-ai-config-change");
  });

  it("persists context policy and a nullable monthly token cap", async () => {
    const host = mount();
    await pump(host);
    const policy = findNode(host.tree(), (element) => element.type === Select && element.props["aria-label"] === "AI context policy");
    expect(policy?.props.value).toBe("metadata_only");
    change(host, policy, "full");
    await pump(host);
    expect(configWrites().at(-1)?.body).toEqual({ contextPolicy: "full" });

    const cap = findNode(host.tree(), (element) => element.type === Input && element.props["aria-label"] === "Monthly AI token cap");
    expect(cap?.props.value).toBe("10000");
    change(host, cap, "2048");
    press(host, "Save token cap");
    await pump(host);
    expect(configWrites().at(-1)?.body).toEqual({ monthlyTokenCap: 2048 });

    change(host, findNode(host.tree(), (element) => element.type === Input && element.props["aria-label"] === "Monthly AI token cap"), "");
    press(host, "Save token cap");
    await pump(host);
    expect(configWrites().at(-1)?.body).toEqual({ monthlyTokenCap: null });
  });

  it("makes every control read-only for Analyst and live for TenantAdmin", async () => {
    fixture.role = "Analyst";
    const analyst = mount();
    await pump(analyst);
    const denied = toggle(analyst, "AI assistant");
    const deniedHistory = toggle(analyst, "Conversation history");
    expect(denied.props.isDisabled).toBe(true);
    expect(deniedHistory.props.isDisabled).toBe(true);
    expect(nodeText(analyst.tree())).toContain("Requires the TenantAdmin role");
    change(analyst, denied, false);
    await pump(analyst);
    expect(configWrites()).toHaveLength(0);

    fixture.role = "TenantAdmin";
    const admin = mount();
    await pump(admin);
    expect(toggle(admin, "AI assistant").props.isDisabled).toBeFalsy();
    change(admin, toggle(admin, "AI assistant"), false);
    await pump(admin);
    expect(configWrites().at(-1)?.body).toEqual({ assistantEnabled: false });
  });

  it("gives every disabled AI control a reachable explanation", async () => {
    fixture.role = "Analyst";
    const host = mount();
    await pump(host);
    const controls = new Set<unknown>([Switch, Select, Input, UiButton]);
    expect(unexplainedControls(host.tree(), controls)).toEqual([]);
  });

  it("shows the operator override as read-only and never writes it", async () => {
    fixture.config.operatorDisabled = true;
    fixture.config.enabled = false;
    const host = mount();
    await pump(host);
    expect(treeHasText(host.tree(), "Disabled by operator")).toBe(true);
    expect(treeHasText(host.tree(), "VMR_AI_DISABLED")).toBe(true);
    expect(findNode(host.tree(), (element) => element.props["aria-label"] === "Disabled by operator" && typeof element.props.onChange === "function")).toBeNull();
    expect(configWrites()).toHaveLength(0);
  });

  it("rolls a refused toggle back to the last server value", async () => {
    const host = mount();
    await pump(host);
    api.mockRejectedValueOnce(Object.assign(new Error("refused"), { status: 503, code: "DB_UNAVAILABLE" }));
    change(host, toggle(host, "Page context"), false);
    await pump(host);
    expect(toggle(host, "Page context").props.isSelected).toBe(true);
    expect(treeHasText(host.tree(), /not saved|failed|unavailable/i)).toBe(true);
  });

  it("keeps a real AI Assistant section in Settings even when the bubble is disabled", async () => {
    fixture.config.features.assistantEnabled = false;
    fixture.config.enabled = false;
    const host = mount(SettingsPage);
    await pump(host);
    expect(SECTIONS.some((section) => section.id === "ai-assistant" && section.label === "AI Assistant")).toBe(true);
    const section = findNode(host.tree(), (element) => element.props.id === "ai-assistant");
    expect(section).toBeTruthy();
    expect(findNode(section, (element) => element.type === AiFeatureSettings)).toBeTruthy();
    expect(treeHasText(host.tree(), "AI Assistant")).toBe(true);
  });
});

describe("AI usage summary", () => {
  it("shows the API-reported current-month totals, scope, and monthly cap", async () => {
    fixture.usage = {
      ...fixture.usage,
      scope: "user",
      totals: { ...fixture.usage.totals, promptTokens: 1234, completionTokens: 5678 },
    };
    const host = mount();
    await pump(host);

    expect(treeHasText(host.tree(), "Current month usage")).toBe(true);
    expect(treeHasText(host.tree(), "Your usage")).toBe(true);
    expect(treeHasText(host.tree(), "1,234")).toBe(true);
    expect(treeHasText(host.tree(), "5,678")).toBe(true);
    expect(treeHasText(host.tree(), "Monthly cap")).toBe(true);
    expect(treeHasText(host.tree(), "10,000")).toBe(true);
  });

  it("shows the tenant aggregate scope reported by the server", async () => {
    fixture.usage = {
      ...fixture.usage,
      scope: "tenant",
      totals: { ...fixture.usage.totals, promptTokens: 42, completionTokens: 7 },
    };
    const host = mount();
    await pump(host);
    expect(treeHasText(host.tree(), "Tenant aggregate")).toBe(true);
    expect(treeHasText(host.tree(), "Your usage")).toBe(false);
  });

  it("shows a loading state and then the reported totals", async () => {
    let resolveUsage: ((value: unknown) => void) | null = null;
    const original = api.getMockImplementation()!;
    api.mockImplementation(((path: string, init: any) => {
      if (path === "/ai/usage") return new Promise<unknown>((resolve) => { resolveUsage = (value: unknown) => resolve(value); });
      return original(path, init);
    }) as typeof fetchApi);

    const host = mount();
    await pump(host);
    expect(treeHasText(host.tree(), "Loading current-month usage")).toBe(true);

    resolveUsage!(fixture.usage);
    await pump(host);
    expect(treeHasText(host.tree(), "1,234")).toBe(true);
  });

  it("shows a retryable failure without disabling the settings controls", async () => {
    fixture.usageFailure = true;
    const host = mount();
    await pump(host);

    expect(treeHasText(host.tree(), "Current-month usage could not be read.")).toBe(true);
    expect(findNode(host.tree(), (element) => element.props.role === "alert")).toBeTruthy();
    expect(toggle(host, "AI assistant").props.isDisabled).toBeFalsy();

    fixture.usageFailure = false;
    press(host, "Retry usage");
    await pump(host);
    expect(treeHasText(host.tree(), "1,234")).toBe(true);
    expect(treeHasText(host.tree(), "Current-month usage could not be read.")).toBe(false);
  });

  it("rejects a malformed usage body as a failed read rather than drawing it", async () => {
    fixture.usage = {
      ...fixture.usage,
      totals: { ...fixture.usage.totals, promptTokens: -1, completionTokens: 0 },
    };
    const host = mount();
    await pump(host);
    expect(treeHasText(host.tree(), "Current-month usage could not be read.")).toBe(true);
    expect(treeHasText(host.tree(), "-1")).toBe(false);
  });

  it.each(["Auditor", "Viewer"])("does not request or offer usage to %s", async (role) => {
    fixture.role = role;
    const reason = capabilityFor(role, "use_ai_assistant").reason;
    expect(reason, `${role} must have a denied capability reason`).toBeTruthy();
    const host = mount();
    await pump(host);
    expect(api.mock.calls.filter(([path]) => String(path).startsWith("/ai/usage"))).toHaveLength(0);
    expect(findNode(host.tree(), (element) =>
      nodeText(element).trim() === "View usage" && typeof element.props.onPress === "function",
    )).toBeNull();
    expect(treeHasText(host.tree(), "Current month usage")).toBe(false);
    expect(treeHasText(host.tree(), "AI usage is unavailable for your role.")).toBe(true);
    expect(treeHasText(host.tree(), reason)).toBe(true);
    expect(findNode(host.tree(), (element) =>
      nodeText(element).trim() === "Configure AI credential" && typeof element.props.onPress === "function",
    )).toBeNull();
    expect(findNode(host.tree(), (element) => element.type === AiSettingsModal)).toBeNull();
    expect(api.mock.calls.filter(([path]) => String(path).startsWith("/ai/credentials"))).toHaveLength(0);
  });

  it.each(["Analyst", "Operator", "TenantAdmin"])("offers the aggregate usage dashboard to %s", async (role) => {
    fixture.role = role;
    const host = mount();
    await pump(host);
    expect(treeHasText(host.tree(), "Current month usage")).toBe(true);
    expect(api.mock.calls.some(([path]) => String(path).startsWith("/ai/usage"))).toBe(true);
    expect(findNode(host.tree(), (element) =>
      nodeText(element).trim() === "Configure AI credential" && typeof element.props.onPress === "function",
    )).toBeTruthy();
    expect(findNode(host.tree(), (element) => element.type === AiSettingsModal)?.props.open).toBe(false);
    const dashboard = () => findNode(host.tree(), (element) => element.type === AiUsageDashboard);
    expect(dashboard()?.props.open, "the dashboard starts closed").toBe(false);
    press(host, "View usage");
    await pump(host);
    expect(dashboard()?.props.open, "View usage opens the dashboard").toBe(true);
    expect(treeHasText(host.tree(), "Current month usage")).toBe(true);
  });

  it("shows Unknown instead of No cap when the config read failed but usage succeeded", async () => {
    const original = api.getMockImplementation()!;
    api.mockImplementation(((path: string, init: any) => {
      if (path === "/ai/config") return Promise.reject(new Error("offline"));
      if (path === "/ai/usage") return Promise.resolve(fixture.usage);
      return original(path, init);
    }) as typeof fetchApi);

    const host = mount();
    await pump(host);
    expect(treeHasText(host.tree(), "Current month usage")).toBe(true);
    expect(treeHasText(host.tree(), "1,234")).toBe(true);
    expect(findNode(host.tree(), (element) => nodeText(element).trim() === "Monthly capUnknown")).toBeTruthy();
    expect(findNode(host.tree(), (element) => nodeText(element).trim() === "Monthly capNo cap")).toBeNull();
  });

  it("scrolls and focuses a matching Settings hash target after loading", async () => {
    const target = {
      id: "ai-assistant",
      scrollIntoView: vi.fn(),
      focus: vi.fn(),
      hasAttribute: vi.fn(() => false),
      setAttribute: vi.fn(),
    };
    const base = document.getElementById.bind(document);
    Object.defineProperty(document, "getElementById", {
      configurable: true,
      value: (id: string) => id === "ai-assistant" ? target : base(id),
    });
    (window.location as any).hash = "#ai-assistant";

    const host = mount(SettingsPage);
    await pump(host);

    expect(target.scrollIntoView).toHaveBeenCalledWith({ behavior: "auto", block: "start" });
    expect(target.setAttribute).toHaveBeenCalledWith("tabindex", "-1");
    expect(target.focus).toHaveBeenCalledWith({ preventScroll: true });
    expect(findNode(host.tree(), (element) => element.props.id === "ai-assistant")).toBeTruthy();
  });

  it("retries a late-mounted hash target and re-anchors the closest scroll container", async () => {
    let lookups = 0;
    const scroller = {
      getBoundingClientRect: () => ({ top: 0 }),
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
    };
    const target = {
      id: "ai-assistant",
      scrollIntoView: vi.fn(),
      focus: vi.fn(),
      hasAttribute: vi.fn(() => false),
      setAttribute: vi.fn(),
      closest: () => scroller,
      getBoundingClientRect: () => ({ top: -40 }),
    };
    const base = document.getElementById.bind(document);
    Object.defineProperty(document, "getElementById", {
      configurable: true,
      value: (id: string) => {
        if (id !== "ai-assistant") return base(id);
        lookups += 1;
        return lookups >= 2 ? target : null;
      },
    });
    (window.location as any).hash = "#ai-assistant";

    const host = mount(SettingsPage);
    await pump(host);
    expect(lookups, "the first reveal attempt must run before the card mounts").toBe(1);
    await new Promise((resolve) => setTimeout(resolve, 80));
    await pump(host);
    expect(target.scrollIntoView).toHaveBeenCalled();
    const afterReveal = target.scrollIntoView.mock.calls.length;

    await new Promise((resolve) => setTimeout(resolve, 190));
    await pump(host);
    expect(target.scrollIntoView.mock.calls.length, "the 150 ms settlement check must re-anchor an out-of-place target").toBeGreaterThan(afterReveal);
  });
});
