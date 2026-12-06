import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { Accordion, Input, ListBox, Modal, Select, Switch, TextField, ToggleButton, ToggleButtonGroup } from "@heroui/react";
import { createHookHost, findNode, installDomStub, nodeText, provesTextAbsent, treeHasText, walk, type HookHost } from "../lib/hook-host";

const fixture = vi.hoisted(() => ({
  role: "Analyst",
  mine: {
    id: "credential-1",
    keyRef: "key-ref-1",
    scope: "me",
    provider: "openai",
    model: "gpt-personal",
    networkMode: "cloud",
    last4: "1234",
    source: "user",
    enabled: true,
  } as any,
  team: null as any,
  configEnabled: true,
  operatorDisabled: false,
  resolved: { provider: "openai", model: "gpt-personal", source: "user" } as any,
}));

vi.mock("./auth", () => ({
  useAuth: () => ({ user: { id: "user-1", email: "analyst@vmr.local", role: fixture.role }, loaded: true }),
  AuthProvider: ({ children }: any) => children,
}));
vi.mock("./api", async () => {
  const actual = await vi.importActual<any>("./api");
  return { ...actual, fetchApi: vi.fn(), fetchNoContent: vi.fn(), fetchRaw: vi.fn() };
});

import { fetchApi, fetchNoContent, fetchRaw } from "./api";
import { AiSettingsModal } from "./ai-settings-modal";
import { ErrorState } from "./ui";
import { AI_CONFIG_CHANGED_EVENT } from "../lib/ai-types";

const api = vi.mocked(fetchApi);
const noContent = vi.mocked(fetchNoContent);
const raw = vi.mocked(fetchRaw);
let hosts: HookHost<any>[] = [];
let close: () => void;

async function pump(host: HookHost<any>, rounds = 32): Promise<void> {
  // Loading credentials and loading models are two effect generations. Drain
  // and render between them so assertions observe the second response too.
  for (let pass = 0; pass < 3; pass++) {
    host.render();
    for (let index = 0; index < rounds; index++) await Promise.resolve();
  }
  host.render();
}

function mount(role = fixture.role, onSaved?: () => void): HookHost<any> {
  fixture.role = role;
  close = vi.fn();
  const host = createHookHost(AiSettingsModal, { open: true, onClose: close, onSaved });
  hosts.push(host);
  return host;
}

function field(host: HookHost<any>, name: string): any {
  const found = findNode(host.tree(), (element) => element.type === TextField && element.props.name === name);
  if (!found) throw new Error(`No TextField named ${name}`);
  return found;
}

function input(host: HookHost<any>, label: string): any {
  const found = findNode(host.tree(), (element) => element.type === Input && element.props["aria-label"] === label);
  if (!found) throw new Error(`No Input named ${label}`);
  return found;
}

function modelSelect(host: HookHost<any>): any {
  const found = findNode(host.tree(), (element) => element.type === Select && element.props["aria-label"] === "AI model");
  if (!found) throw new Error("No AI model Select");
  return found;
}

function modelValue(host: HookHost<any>): string {
  const manual = findNode(host.tree(), (element) => element.type === TextField && element.props.name === "ai-model");
  return manual ? String(manual.props.value) : String(modelSelect(host).props.value);
}

function scopeControl(host: HookHost<any>): any {
  const found = findNode(host.tree(), (element) => element.type === ToggleButtonGroup && element.props["aria-label"] === "Credential scope");
  if (!found) throw new Error("No segmented Credential scope control");
  return found;
}

function switchScope(host: HookHost<any>, next: "me" | "tenant-default"): void {
  host.act(() => (scopeControl(host).props.onSelectionChange as (keys: Set<string>) => void)(new Set([next])));
}

function keysOf(value: unknown): string[] {
  return value == null ? [] : Array.from(value as Iterable<unknown>).map(String);
}

function endpointDisclosure(host: HookHost<any>): any {
  const found = findNode(host.tree(), (element) => element.type === Accordion);
  if (!found) throw new Error("No endpoint disclosure");
  return found;
}

function refreshButton(host: HookHost<any>): any {
  const found = findNode(host.tree(), (element) => nodeText(element).trim() === "Refresh models");
  if (!found) throw new Error("No Refresh models button");
  return found;
}

function modalFooter(host: HookHost<any>): any {
  const found = findNode(host.tree(), (element) => element.type === Modal.Footer);
  if (!found) throw new Error("No Modal.Footer");
  return found;
}

function modalBody(host: HookHost<any>): any {
  const found = findNode(host.tree(), (element) => element.type === Modal.Body);
  if (!found) throw new Error("No Modal.Body");
  return found;
}

function liveRegion(host: HookHost<any>, role: "alert" | "status"): any {
  return findNode(modalFooter(host), (element) => element.props.role === role);
}

function type(host: HookHost<any>, name: string, value: string): void {
  host.act(() => (field(host, name).props.onChange as (next: string) => void)(value));
}

function press(host: HookHost<any>, label: string): void {
  const hits: any[] = [];
  walk(host.tree(), (element) => {
    const text = element.props["aria-label"] ?? nodeText(element).trim();
    if (text === label && (typeof element.props.onPress === "function" || typeof element.props.onClick === "function")) hits.push(element);
    return undefined;
  });
  const found = hits.at(-1);
  if (found) {
    host.act(() => {
      if (typeof found.props.onPress === "function") found.props.onPress();
      else (found.props.onClick as () => void)();
    });
    return;
  }
  // A native submit button has no React click handler; its form owns the act.
  const labelled = findNode(host.tree(), (element) => nodeText(element).trim() === label);
  const form = findNode(host.tree(), (element) => element.type === "form" && typeof element.props.onSubmit === "function");
  if (!labelled || !form) throw new Error(`No pressable named ${label}`);
  host.act(() => (form.props.onSubmit as (event: { preventDefault: () => void }) => void)({ preventDefault() {} }));
}

function writes(scope = "me"): any[] {
  return api.mock.calls
    .filter(([path, init]) => path === `/ai/credentials/${scope}` && (init as any)?.method === "PUT")
    .map(([, init]) => (init as any).json);
}

beforeEach(() => {
  installDomStub();
  if (typeof window.dispatchEvent !== "function") window.dispatchEvent = () => true;
  fixture.role = "Analyst";
  fixture.mine = {
    id: "credential-1",
    keyRef: "key-ref-1",
    scope: "me",
    provider: "openai",
    model: "gpt-personal",
    networkMode: "cloud",
    last4: "1234",
    source: "user",
    enabled: true,
  };
  fixture.team = null;
  fixture.configEnabled = true;
  fixture.operatorDisabled = false;
  fixture.resolved = { provider: "openai", model: "gpt-personal", source: "user" };
  hosts = [];
  api.mockReset();
  noContent.mockReset();
  noContent.mockResolvedValue({ ok: true });
  raw.mockReset();
  api.mockImplementation(async (path: string, init: any) => {
    if (path === "/ai/credentials") return { mine: fixture.mine, tenantDefault: fixture.team };
    if (path.startsWith("/ai/models")) return { models: [
      { id: "gpt-personal", label: "GPT Personal" },
      { id: "gpt-new", label: "GPT New" },
    ] };
    if (path === "/ai/config") return {
      enabled: fixture.configEnabled,
      operatorDisabled: fixture.operatorDisabled,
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
      resolvedProvider: fixture.resolved,
    };
    if (path.startsWith("/ai/credentials/") && init?.method === "PUT") {
      const scope = path.endsWith("tenant-default") ? "tenant-default" : "me";
      const metadata = {
        ...(scope === "me" ? fixture.mine : fixture.team),
        ...init.json,
        scope,
        source: scope === "me" ? "user" : "tenant",
      };
      if (!metadata.id) metadata.id = `credential-${scope}`;
      if (!metadata.keyRef) metadata.keyRef = `key-ref-${scope}`;
      if (scope === "me") {
        fixture.mine = metadata;
        fixture.resolved = metadata.enabled ? { provider: metadata.provider, model: metadata.model, source: "user" } : fixture.team?.enabled ? { provider: fixture.team.provider, model: fixture.team.model, source: "tenant" } : null;
      } else {
        fixture.team = metadata;
        if (!fixture.mine?.enabled) fixture.resolved = metadata.enabled ? { provider: metadata.provider, model: metadata.model, source: "tenant" } : null;
      }
      return metadata;
    }
    return {};
  });
});

afterEach(() => {
  for (const host of hosts.splice(0)) host.unmount();
  vi.restoreAllMocks();
});

describe("write-only AI credential Modal", () => {
  it("starts the key empty even when metadata exists, and can reveal it", async () => {
    const host = mount();
    await pump(host);
    expect(field(host, "ai-api-key").props.value).toBe("");
    expect(input(host, "API key").props.type).toBe("password");
    expect(treeHasText(host.tree(), "1234")).toBe(true);
    expect(provesTextAbsent(host.tree(), "sk-existing-secret")).toBe(true);

    press(host, "Show API key");
    expect(input(host, "API key").props.type).toBe("text");
    press(host, "Hide API key");
    expect(input(host, "API key").props.type).toBe("password");
  });

  it("summarizes the active source, provider, model, and enabled state", async () => {
    const host = mount();
    await pump(host);
    const strip = findNode(host.tree(), (element) => element.props["aria-label"] === "Active AI source");
    expect(strip).toBeTruthy();
    const text = nodeText(strip);
    expect(text).toContain("Personal credential");
    expect(text).toContain("openai");
    expect(text).toContain("gpt-personal");
    expect(text).toContain("Enabled");
  });

  it("surfaces an operator-disabled state and keeps the provider test blocked", async () => {
    fixture.configEnabled = false;
    fixture.operatorDisabled = true;
    const host = mount();
    await pump(host);
    const strip = findNode(host.tree(), (element) => element.props["aria-label"] === "Active AI source");
    expect(nodeText(strip)).toContain("Operator disabled");
    const test = findNode(host.tree(), (element) => nodeText(element).trim() === "Save & test");
    expect(test?.props.disabled).toBe(true);
    expect(treeHasText(host.tree(), /AI is disabled by the deployment operator/i)).toBe(true);
  });

  it("keeps feedback and the action row in a non-scrolling footer with live roles", async () => {
    const host = mount();
    await pump(host);
    const body = modalBody(host);
    expect(findNode(body, (element) => nodeText(element).trim() === "Save")).toBeNull();

    host.act(() => (modelSelect(host).props.onChange as (value: string) => void)("__custom_model__"));
    await pump(host);
    type(host, "ai-model", "");
    press(host, "Save");

    const footer = modalFooter(host);
    const error = findNode(footer, (element) => element.props.role === "alert");
    expect(error).toBeTruthy();
    expect(error?.props.tabIndex).toBe(-1);
    expect(nodeText(error)).toContain("Enter a model ID before saving.");
    expect(findNode(body, (element) => element.props.role === "alert")).toBeNull();
    expect(findNode(footer, (element) => nodeText(element).trim() === "Save")).toBeTruthy();
    expect(findNode(footer, (element) => nodeText(element).trim() === "Save & test")).toBeTruthy();
    expect(findNode(footer, (element) => nodeText(element).trim() === "Delete credential")).toBeTruthy();
  });

  it("keeps the footer Save as the form submit control for Enter-to-save", async () => {
    const host = mount();
    await pump(host);
    const form = findNode(host.tree(), (element) => element.type === "form");
    expect(form?.props.id).toBe("ai-credential-form");
    const save = findNode(modalFooter(host), (element) => nodeText(element).trim() === "Save" && element.props.type === "submit");
    expect(save).toBeTruthy();
    expect(save?.props.form).toBe("ai-credential-form");
    expect(save?.props.onPress).toBeUndefined();
  });

  it("focuses Confirm on delete-confirm open and restores focus to Delete on cancel", async () => {
    const host = mount();
    await pump(host);
    press(host, "Delete credential");

    const footer = modalFooter(host);
    const dialog = findNode(footer, (element) => element.props.role === "alertdialog");
    expect(dialog).toBeTruthy();
    expect(dialog?.props["aria-labelledby"]).toBe("ai-delete-confirm-title");
    expect(dialog?.props["aria-describedby"]).toBe("ai-delete-confirm-description");
    expect(findNode(host.tree(), (element) => nodeText(element).trim() === "Delete credential")).toBeNull();
    const confirm = findNode(host.tree(), (element) => nodeText(element).trim() === "Confirm delete" && element.props.autoFocus === true);
    expect(confirm).toBeTruthy();
    expect(nodeText(findNode(host.tree(), (element) => element.props.id === "ai-delete-confirm-title"))).toContain("Delete this credential?");

    press(host, "Cancel");
    expect(findNode(host.tree(), (element) => element.props.role === "alertdialog")).toBeNull();
    const deleteAgain = findNode(host.tree(), (element) => nodeText(element).trim() === "Delete credential" && element.props.autoFocus === true);
    expect(deleteAgain).toBeTruthy();
  });

  it("announces the structured loading state as a busy live status", async () => {
    api.mockImplementation(() => new Promise(() => {}));
    const host = mount();
    await pump(host);
    const loading = findNode(host.tree(), (element) => element.props["aria-label"] === "Loading AI credential settings");
    expect(loading).toBeTruthy();
    expect(loading?.props.role).toBe("status");
    expect(loading?.props["aria-busy"]).toBe("true");
    expect(treeHasText(loading, "Loading AI credential settings")).toBe(true);
    expect(findNode(host.tree(), (element) => element.type === TextField && element.props.name === "ai-api-key")).toBeNull();
  });

  it("renders a clear not-configured status without blocking form entry", async () => {
    fixture.mine = null;
    fixture.resolved = null;
    const host = mount();
    await pump(host);
    const strip = findNode(host.tree(), (element) => element.props["aria-label"] === "Active AI source");
    expect(nodeText(strip)).toContain("Not configured");
    expect(nodeText(strip)).toContain("No active credential");
    expect(field(host, "ai-api-key")).toBeTruthy();
    expect(findNode(host.tree(), (element) => element.type === TextField && element.props.name === "ai-model")).toBeTruthy();
  });

  it("shows a read failure with Retry and recovers on retry", async () => {
    let credentialReads = 0;
    api.mockImplementation(async (path: string) => {
      if (path === "/ai/credentials") {
        credentialReads += 1;
        if (credentialReads === 1) throw new Error("credential metadata offline");
        return { mine: fixture.mine, tenantDefault: fixture.team };
      }
      if (path === "/ai/config") return { enabled: true, operatorDisabled: false, features: { assistantEnabled: true, contextEnabled: true, navigationHelpEnabled: true, remediationGuidanceEnabled: true, actionChipsEnabled: true, historyEnabled: false }, contextPolicy: "metadata_only", monthlyTokenCap: null, keySource: "ring", resolvedProvider: fixture.resolved };
      return {};
    });
    const host = mount();
    await pump(host);
    expect(credentialReads).toBe(1);
    const errorState = findNode(host.tree(), (element) => element.type === ErrorState);
    expect(errorState).toBeTruthy();
    expect(String(errorState?.props.message)).toMatch(/AI credentials could not be read/i);
    const alertRegion = findNode(host.tree(), (element) => element.props.role === "alert");
    expect(alertRegion).toBeTruthy();
    expect(alertRegion?.props.tabIndex).toBe(-1);
    expect(findNode(alertRegion, (element) => element.type === ErrorState)).toBeTruthy();
    expect(findNode(host.tree(), (element) => element.type === TextField && element.props.name === "ai-api-key")).toBeNull();

    host.act(() => (errorState!.props.onRetry as () => void)());
    await pump(host);
    expect(credentialReads).toBe(2);
    expect(field(host, "ai-api-key")).toBeTruthy();
    expect(findNode(host.tree(), (element) => element.props["aria-label"] === "Active AI source")).toBeTruthy();
  });

  it("offers NVIDIA NIM and loads a provider-backed model dropdown", async () => {
    const host = mount();
    await pump(host);
    const nvidia = findNode(host.tree(), (element) => element.type === ListBox.Item && element.props.id === "nvidia");
    expect(nvidia).toBeTruthy();
    expect(nodeText(nvidia)).toContain("NVIDIA NIM");
    expect(modelSelect(host).props.value).toBe("gpt-personal");
    expect(api).toHaveBeenCalledWith("/ai/models?scope=me", expect.objectContaining({ signal: expect.any(AbortSignal) }));
    host.act(() => (modelSelect(host).props.onChange as (value: string) => void)("gpt-new"));
    await pump(host);
    press(host, "Save");
    await pump(host);
    expect(writes()[0].model).toBe("gpt-new");
  });

  it("shows selected-model metadata tags only when the provider reports them", async () => {
    api.mockImplementation(async (path: string, init: any) => {
      if (path === "/ai/credentials") return { mine: fixture.mine, tenantDefault: fixture.team };
      if (path.startsWith("/ai/models")) return { models: [
        { id: "gpt-personal", label: "GPT Personal", contextWindow: 128000, maxOutput: 16384, deprecated: true },
        { id: "gpt-new", label: "GPT New" },
      ] };
      if (path === "/ai/config") return { enabled: true, operatorDisabled: false, features: { assistantEnabled: true, contextEnabled: true, navigationHelpEnabled: true, remediationGuidanceEnabled: true, actionChipsEnabled: true, historyEnabled: false }, contextPolicy: "metadata_only", monthlyTokenCap: null, keySource: "ring", resolvedProvider: fixture.resolved };
      if (path === "/ai/credentials/me" && init?.method === "PUT") return { ...fixture.mine, ...init.json };
      return {};
    });
    const host = mount();
    await pump(host);
    const metadata = () => findNode(host.tree(), (element) => element.props["aria-label"] === "Model metadata");
    expect(metadata()).toBeTruthy();
    expect(nodeText(metadata())).toContain("128K context");
    expect(nodeText(metadata())).toContain("16K output");
    expect(nodeText(metadata())).toContain("Deprecated");

    host.act(() => (modelSelect(host).props.onChange as (value: string) => void)("gpt-new"));
    await pump(host);
    expect(modelSelect(host).props.value).toBe("gpt-new");
    expect(metadata()).toBeNull();
  });

  it("preserves a saved model omitted from discovery instead of silently switching", async () => {
    api.mockImplementation(async (path: string, init: any) => {
      if (path === "/ai/credentials") return { mine: fixture.mine, tenantDefault: fixture.team };
      if (path.startsWith("/ai/models")) return { models: [{ id: "gpt-new", label: "GPT New" }] };
      if (path === "/ai/config") return { enabled: true, operatorDisabled: false, features: { assistantEnabled: true, contextEnabled: true, navigationHelpEnabled: true, remediationGuidanceEnabled: true, actionChipsEnabled: true, historyEnabled: false }, contextPolicy: "metadata_only", monthlyTokenCap: null, keySource: "ring", resolvedProvider: fixture.resolved };
      if (path === "/ai/credentials/me" && init?.method === "PUT") return { ...fixture.mine, ...init.json };
      return {};
    });
    const host = mount();
    await pump(host);
    expect(modelSelect(host).props.value).toBe("gpt-personal");
    expect(treeHasText(host.tree(), "gpt-personal (saved)")).toBe(true);
    press(host, "Save");
    await pump(host);
    expect(writes()[0].model).toBe("gpt-personal");
  });

  it("keeps a Custom model ID fallback and preserves the current value while editing it", async () => {
    const host = mount();
    await pump(host);
    host.act(() => (modelSelect(host).props.onChange as (value: string) => void)("__custom_model__"));
    await pump(host);
    expect(field(host, "ai-model").props.value).toBe("gpt-personal");
    type(host, "ai-model", "provider/new-manual-model");
    press(host, "Save");
    await pump(host);
    expect(writes()[0].model).toBe("provider/new-manual-model");
  });

  it("force-refreshes provider models through the rate-limited refresh path", async () => {
    let modelReads = 0;
    api.mockImplementation(async (path: string, init: any) => {
      if (path === "/ai/credentials") return { mine: fixture.mine, tenantDefault: fixture.team };
      if (path.startsWith("/ai/models")) {
        modelReads += 1;
        return { models: modelReads === 1
          ? [{ id: "gpt-personal", label: "GPT Personal" }]
          : [{ id: "gpt-refreshed", label: "GPT Refreshed" }] };
      }
      if (path === "/ai/config") return { enabled: true, operatorDisabled: false, features: { assistantEnabled: true, contextEnabled: true, navigationHelpEnabled: true, remediationGuidanceEnabled: true, actionChipsEnabled: true, historyEnabled: false }, contextPolicy: "metadata_only", monthlyTokenCap: null, keySource: "ring", resolvedProvider: fixture.resolved };
      if (path === "/ai/credentials/me" && init?.method === "PUT") return { ...fixture.mine, ...init.json };
      return {};
    });
    const host = mount();
    await pump(host);
    expect(modelReads).toBe(1);
    press(host, "Refresh models");
    await pump(host);
    expect(modelReads).toBe(2);
    expect(api).toHaveBeenCalledWith("/ai/models?scope=me&refresh=1", expect.objectContaining({ signal: expect.any(AbortSignal) }));
    expect(treeHasText(host.tree(), "GPT Refreshed")).toBe(true);
  });

  it("recovers from a discovery fetch aborted by a Save in flight instead of sticking on loading", async () => {
    // The first discovery fetch never settles on its own; it only rejects
    // when its signal aborts - the shape of a backend restart or a busy-state
    // flap mid-flight. The old catch returned silently on abort, leaving
    // modelReadState="loading" (Refresh disabled) with no fetch running.
    // The PUT is held pending so NO successor fetch can mask the stuck
    // state: the assertion between abort and PUT-resolution is the repro.
    let modelReads = 0;
    let finishPut: ((value: any) => void) | null = null;
    api.mockImplementation(async (path: string, init: any) => {
      if (path === "/ai/credentials") return { mine: fixture.mine, tenantDefault: fixture.team };
      if (path.startsWith("/ai/models")) {
        modelReads += 1;
        if (modelReads === 1) {
          return new Promise((_resolve, reject) => {
            init.signal.addEventListener("abort", () => reject(Object.assign(new Error("aborted"), { name: "AbortError" })));
          });
        }
        return { models: [{ id: "gpt-new", label: "GPT New" }] };
      }
      if (path === "/ai/config") return { enabled: true, operatorDisabled: false, features: { assistantEnabled: true, contextEnabled: true, navigationHelpEnabled: true, remediationGuidanceEnabled: true, actionChipsEnabled: true, historyEnabled: false }, contextPolicy: "metadata_only", monthlyTokenCap: null, keySource: "ring", resolvedProvider: fixture.resolved };
      if (path.startsWith("/ai/credentials/") && init?.method === "PUT") {
        return new Promise((resolve) => { finishPut = () => resolve({ ...fixture.mine, ...init.json }); });
      }
      return {};
    });
    const host = mount();
    await pump(host);
    expect(modelReads).toBe(1);
    expect(refreshButton(host).props.disabled).toBe(true); // loading, by design
    expect(treeHasText(host.tree(), /loading provider models/i)).toBe(true);

    press(host, "Save");
    // Drain microtasks only: the PUT stays pending (busy="save"), so the
    // discovery effect has early-returned and aborted fetch #1 with no
    // successor run yet. Loading must clear instead of sticking.
    for (let i = 0; i < 16; i++) await Promise.resolve();
    host.render();
    expect(treeHasText(host.tree(), /loading provider models/i)).toBe(false);

    finishPut!({} as any);
    await pump(host);
    expect(modelReads).toBeGreaterThanOrEqual(2);
    expect(treeHasText(host.tree(), "GPT New")).toBe(true);
    expect(refreshButton(host).props.disabled).toBe(false);
  });

  it("uses only the selected scope's saved key and disables refresh when none exists", async () => {
    fixture.mine = null;
    fixture.team = null;
    fixture.resolved = null;
    const host = mount("TenantAdmin");
    await pump(host);
    expect(refreshButton(host).props.disabled).toBe(true);
    expect(api.mock.calls.some(([path]) => String(path).startsWith("/ai/models"))).toBe(false);
    expect(treeHasText(host.tree(), "Save this personal provider once to discover its models")).toBe(true);

    switchScope(host, "tenant-default");
    await pump(host);
    expect(refreshButton(host).props.disabled).toBe(true);
    expect(api.mock.calls.some(([path]) => String(path).startsWith("/ai/models"))).toBe(false);
    expect(treeHasText(host.tree(), "Save this team provider once to discover its models")).toBe(true);
  });

  it("saves a key-only first credential so discovery can run, then accepts the picked model", async () => {
    fixture.mine = null;
    fixture.team = null;
    fixture.resolved = null;
    api.mockImplementation(async (path: string, init: any) => {
      if (path === "/ai/credentials") return { mine: fixture.mine, tenantDefault: fixture.team };
      if (path.startsWith("/ai/models")) return { models: [
        { id: "gpt-personal", label: "GPT Personal" },
        { id: "gpt-new", label: "GPT New" },
      ] };
      if (path === "/ai/config") return { enabled: true, operatorDisabled: false, features: { assistantEnabled: true, contextEnabled: true, navigationHelpEnabled: true, remediationGuidanceEnabled: true, actionChipsEnabled: true, historyEnabled: false }, contextPolicy: "metadata_only", monthlyTokenCap: null, keySource: "ring", resolvedProvider: fixture.resolved };
      if (path.startsWith("/ai/credentials/") && init?.method === "PUT") {
        const metadata = {
          id: "credential-me", keyRef: "key-ref-me", scope: "me", source: "user",
          networkMode: "cloud", enabled: true, last4: "7890",
          ...init.json,
        };
        fixture.mine = metadata;
        return metadata;
      }
      return {};
    });
    const host = mount();
    await pump(host);
    // POSITIVE CONTROL: nothing saved yet, refresh is disabled (asserted
    // with its hint copy by the scope-local test above).
    expect(refreshButton(host).props.disabled).toBe(true);

    const provider = findNode(host.tree(), (element) => element.type === Select && element.props["aria-label"] === "AI provider");
    host.act(() => (provider!.props.onChange as (value: string) => void)("nvidia"));
    await pump(host);
    type(host, "ai-api-key", "nvapi-first-secret");
    await pump(host);

    // The dead-end this guards: Save enabled with a typed key and no model,
    // so the credential can persist and scope-local discovery can run.
    const save = findNode(host.tree(), (element) => nodeText(element).trim() === "Save");
    expect(save?.props.disabled).toBeFalsy();
    press(host, "Save");
    await pump(host);
    expect(writes()[0]).toMatchObject({ provider: "nvidia", model: "", apiKey: "nvapi-first-secret" });
    // Discovery ran against the just-saved credential and refresh unlocked.
    expect(api.mock.calls.some(([path]) => String(path).startsWith("/ai/models?scope=me"))).toBe(true);
    expect(refreshButton(host).props.disabled).toBe(false);
    expect(treeHasText(host.tree(), "GPT New")).toBe(true);

    host.act(() => (modelSelect(host).props.onChange as (value: string) => void)("gpt-new"));
    await pump(host);
    press(host, "Save");
    await pump(host);
    expect(writes()[1]).toMatchObject({ provider: "nvidia", model: "gpt-new" });
  });

  it("refreshes team models with the team key instead of borrowing the personal key", async () => {
    fixture.team = {
      id: "team-1", keyRef: "team-ref", scope: "tenant-default", provider: "anthropic",
      model: "claude-team", networkMode: "cloud", last4: "2222", source: "tenant", enabled: true,
    };
    const host = mount("TenantAdmin");
    await pump(host);
    expect(api).toHaveBeenCalledWith("/ai/models?scope=me", expect.objectContaining({ signal: expect.any(AbortSignal) }));

    switchScope(host, "tenant-default");
    await pump(host);
    expect(api).toHaveBeenCalledWith("/ai/models?scope=tenant-default", expect.objectContaining({ signal: expect.any(AbortSignal) }));
    expect(api.mock.calls.some(([path]) => String(path).includes("scope=auto"))).toBe(false);
    expect(refreshButton(host).props.disabled).toBe(false);

    press(host, "Refresh models");
    await pump(host);
    expect(api).toHaveBeenCalledWith("/ai/models?scope=tenant-default&refresh=1", expect.objectContaining({ signal: expect.any(AbortSignal) }));
  });

  it("does not let a late discovery response interrupt explicit manual entry", async () => {
    let finish!: (value: any) => void;
    let markStarted!: () => void;
    const started = new Promise<void>((resolve) => { markStarted = resolve; });
    api.mockImplementation(async (path: string) => {
      if (path === "/ai/credentials") return { mine: fixture.mine, tenantDefault: fixture.team };
      if (path.startsWith("/ai/models")) {
        markStarted();
        return new Promise((resolve) => { finish = resolve; });
      }
      if (path === "/ai/config") return { enabled: true, operatorDisabled: false, features: { assistantEnabled: true, contextEnabled: true, navigationHelpEnabled: true, remediationGuidanceEnabled: true, actionChipsEnabled: true, historyEnabled: false }, contextPolicy: "metadata_only", monthlyTokenCap: null, keySource: "ring", resolvedProvider: fixture.resolved };
      return {};
    });
    const host = mount();
    await pump(host);
    await started;
    host.act(() => (modelSelect(host).props.onChange as (value: string) => void)("__custom_model__"));
    await pump(host);
    type(host, "ai-model", "manual/intent-wins");
    finish({ models: [{ id: "gpt-new", label: "GPT New" }] });
    await pump(host);
    expect(field(host, "ai-model").props.value).toBe("manual/intent-wins");
    expect(findNode(host.tree(), (element) => element.type === Select && element.props["aria-label"] === "AI model")).toBeNull();
  });

  it("falls back to manual entry without losing the saved model when discovery fails", async () => {
    api.mockImplementation(async (path: string, init: any) => {
      if (path === "/ai/credentials") return { mine: fixture.mine, tenantDefault: fixture.team };
      if (path.startsWith("/ai/models")) throw new Error("model list offline");
      if (path === "/ai/config") return { enabled: true, operatorDisabled: false, features: { assistantEnabled: true, contextEnabled: true, navigationHelpEnabled: true, remediationGuidanceEnabled: true, actionChipsEnabled: true, historyEnabled: false }, contextPolicy: "metadata_only", monthlyTokenCap: null, keySource: "ring", resolvedProvider: fixture.resolved };
      if (path === "/ai/credentials/me" && init?.method === "PUT") return { ...fixture.mine, ...init.json };
      return {};
    });
    const host = mount();
    await pump(host);
    expect(api.mock.calls.some(([path]) => path.startsWith("/ai/models"))).toBe(true);
    expect(field(host, "ai-model").props.value).toBe("gpt-personal");
    expect(treeHasText(host.tree(), /model list unavailable.*enter a model id manually/i)).toBe(true);
  });

  it("uses manual model entry for a newly selected provider until its credential is saved", async () => {
    const host = mount();
    await pump(host);
    const provider = findNode(host.tree(), (element) => element.type === Select && element.props["aria-label"] === "AI provider");
    host.act(() => (provider!.props.onChange as (value: string) => void)("nvidia"));
    await pump(host);
    expect(field(host, "ai-model").props.value).toBe("");
    type(host, "ai-model", "nvidia/llama-3.1-8b-instruct");
    press(host, "Save");
    await pump(host);
    expect(writes()[0]).toMatchObject({ provider: "nvidia", model: "nvidia/llama-3.1-8b-instruct" });
  });

  it("saves a personal key, clears it after the write, and omits a blank key on update", async () => {
    const host = mount();
    await pump(host);
    type(host, "ai-api-key", "sk-new-personal-secret");
    press(host, "Save");
    await pump(host);
    expect(writes()).toEqual([{
      provider: "openai",
      model: "gpt-personal",
      apiKey: "sk-new-personal-secret",
      enabled: true,
    }]);
    expect(field(host, "ai-api-key").props.value).toBe("");
    expect(provesTextAbsent(host.tree(), "sk-new-personal-secret")).toBe(true);

    press(host, "Save");
    await pump(host);
    expect(writes()[1]).toEqual({ provider: "openai", model: "gpt-personal", enabled: true });
    expect(writes()[1]).not.toHaveProperty("apiKey");
  });

  it("collapses two same-tick Save submissions into one credential write", async () => {
    const host = mount();
    await pump(host);
    let finish!: (value: any) => void;
    api.mockImplementation(async (path: string, init: any) => {
      if (path === "/ai/credentials/me" && init?.method === "PUT") {
        return new Promise((resolve) => { finish = resolve; });
      }
      if (path === "/ai/credentials") return { mine: fixture.mine, tenantDefault: fixture.team };
      if (path === "/ai/config") return { enabled: true, operatorDisabled: false, features: fixture.mine && { assistantEnabled: true, contextEnabled: true, navigationHelpEnabled: true, remediationGuidanceEnabled: true, actionChipsEnabled: true, historyEnabled: false }, contextPolicy: "metadata_only", monthlyTokenCap: null, keySource: "ring", resolvedProvider: fixture.resolved };
      return {};
    });
    const form = findNode(host.tree(), (element) => element.type === "form" && typeof element.props.onSubmit === "function");
    expect(form).toBeTruthy();
    try {
      host.act(() => {
        const submit = form!.props.onSubmit as (event: { preventDefault: () => void }) => void;
        submit({ preventDefault() {} });
        submit({ preventDefault() {} });
      });
      expect(writes()).toHaveLength(1);
    } finally {
      finish?.(fixture.mine);
      await pump(host);
    }
  });

  it("persists the stored enabled state and shows the fallback when disabled", async () => {
    fixture.team = {
      id: "team-1", keyRef: "team-ref", scope: "tenant-default", provider: "anthropic",
      model: "claude-team", networkMode: "cloud", source: "tenant", enabled: true,
    };
    const host = mount();
    await pump(host);
    const enabled = findNode(host.tree(), (element) => element.type === Switch && element.props["aria-label"] === "Use this AI credential");
    expect(enabled?.props.isSelected).toBe(true);
    host.act(() => (enabled!.props.onChange as (value: boolean) => void)(false));
    press(host, "Save");
    await pump(host);
    expect(writes()[0].enabled).toBe(false);
    expect(treeHasText(host.tree(), /fallback|team default|environment/i)).toBe(true);
  });

  it("requires confirmation before delete and targets only the selected scope", async () => {
    const host = mount();
    await pump(host);
    press(host, "Delete credential");
    expect(noContent).not.toHaveBeenCalled();
    expect(treeHasText(host.tree(), "Delete this credential?")).toBe(true);
    press(host, "Confirm delete");
    await pump(host);
    expect(noContent).toHaveBeenCalledWith("/ai/credentials/me", expect.objectContaining({ method: "DELETE" }));
    expect(field(host, "ai-api-key").props.value).toBe("");
  });

  it("hides team scope and endpoint controls from non-admins while keeping the personal form", async () => {
    const host = mount("Operator");
    await pump(host);
    expect(field(host, "ai-api-key")).toBeTruthy();
    expect(findNode(host.tree(), (element) => element.props["aria-label"] === "Credential scope")).toBeNull();
    expect(findNode(host.tree(), (element) => element.type === TextField && element.props.name === "ai-team-base-url")).toBeNull();
    expect(treeHasText(host.tree(), "Personal credential")).toBe(true);
  });

  it("offers a segmented credential scope and switches the hydrated form", async () => {
    fixture.role = "TenantAdmin";
    fixture.team = {
      id: "team-1", keyRef: "team-ref", scope: "tenant-default", provider: "anthropic",
      model: "claude-team", networkMode: "cloud", source: "tenant", enabled: true,
    };
    const host = mount("TenantAdmin");
    await pump(host);
    const group = scopeControl(host);
    expect(group.props.selectionMode).toBe("single");
    expect(keysOf(group.props.selectedKeys)).toEqual(["me"]);
    const personal = findNode(host.tree(), (element) => element.type === ToggleButton && element.props.id === "me");
    const team = findNode(host.tree(), (element) => element.type === ToggleButton && element.props.id === "tenant-default");
    expect(nodeText(personal).trim()).toBe("Personal");
    expect(nodeText(team).trim()).toBe("Team default");

    switchScope(host, "tenant-default");
    await pump(host);
    expect(keysOf(scopeControl(host).props.selectedKeys)).toEqual(["tenant-default"]);
    expect(modelValue(host)).toBe("claude-team");
  });

  it("lets an admin switch to the team default and save its endpoint", async () => {
    fixture.role = "TenantAdmin";
    fixture.team = {
      id: "team-1", keyRef: "team-ref", scope: "tenant-default", provider: "custom",
      model: "team-model", networkMode: "local", baseUrlHost: "models.example", source: "tenant", enabled: true,
    };
    const host = mount("TenantAdmin");
    await pump(host);
    const scope = scopeControl(host);
    expect(keysOf(scope.props.selectedKeys)).toEqual(["me"]);
    switchScope(host, "tenant-default");
    await pump(host);
    expect(field(host, "ai-team-base-url")).toBeTruthy();
    expect(modelValue(host)).toBe("team-model");
    type(host, "ai-team-base-url", "http://models.example:8000/v1");
    type(host, "ai-api-key", "sk-team-secret");
    press(host, "Save");
    await pump(host);
    expect(writes("tenant-default")[0]).toMatchObject({
      provider: "custom",
      model: "team-model",
      baseUrl: "http://models.example:8000/v1",
      apiKey: "sk-team-secret",
      enabled: true,
    });
  });

  it("keeps endpoint settings collapsed for a preset and opens them for a custom provider", async () => {
    fixture.role = "TenantAdmin";
    fixture.team = {
      id: "team-1", keyRef: "team-ref", scope: "tenant-default", provider: "openai",
      model: "gpt-team", networkMode: "cloud", source: "tenant", enabled: true,
    };
    const host = mount("TenantAdmin");
    await pump(host);
    switchScope(host, "tenant-default");
    await pump(host);
    expect(keysOf(endpointDisclosure(host).props.expandedKeys)).toEqual([]);
    expect(treeHasText(host.tree(), "Preset endpoint")).toBe(true);
    expect(findNode(host.tree(), (element) => element.type === TextField && element.props.name === "ai-team-base-url")).toBeNull();

    const provider = findNode(host.tree(), (element) => element.type === Select && element.props["aria-label"] === "AI provider");
    host.act(() => (provider!.props.onChange as (value: string) => void)("custom"));
    await pump(host);
    expect(keysOf(endpointDisclosure(host).props.expandedKeys)).toEqual(["endpoint"]);
    expect(treeHasText(host.tree(), "Endpoint required")).toBe(true);
    expect(field(host, "ai-team-base-url")).toBeTruthy();
  });

  it("opens stored custom endpoint settings and summarizes the stored host", async () => {
    fixture.role = "TenantAdmin";
    fixture.team = {
      id: "team-1", keyRef: "team-ref", scope: "tenant-default", provider: "custom",
      model: "team-model", networkMode: "local", baseUrl: "https://models.example/v1", baseUrlHost: "models.example", source: "tenant", enabled: true,
    };
    const host = mount("TenantAdmin");
    await pump(host);
    switchScope(host, "tenant-default");
    await pump(host);
    expect(keysOf(endpointDisclosure(host).props.expandedKeys)).toEqual(["endpoint"]);
    expect(treeHasText(host.tree(), "models.example")).toBe(true);
    expect(field(host, "ai-team-base-url").props.value).toBe("https://models.example/v1");
  });

  it("explicitly clears a custom team endpoint when switching to a preset", async () => {
    fixture.role = "TenantAdmin";
    fixture.team = {
      id: "team-1", keyRef: "team-ref", scope: "tenant-default", provider: "custom",
      model: "team-model", networkMode: "cloud", baseUrl: "https://models.example/v1", baseUrlHost: "models.example", source: "tenant", enabled: true,
    };
    const host = mount("TenantAdmin");
    await pump(host);
    switchScope(host, "tenant-default");
    await pump(host);
    const provider = findNode(host.tree(), (element) => element.type === Select && element.props["aria-label"] === "AI provider");
    host.act(() => (provider!.props.onChange as (value: string) => void)("openai"));
    await pump(host);
    expect(findNode(host.tree(), (element) => element.type === TextField && element.props.name === "ai-team-base-url")).toBeNull();
    type(host, "ai-model", "gpt-preset");
    press(host, "Save");
    await pump(host);
    expect(writes("tenant-default")[0]).toMatchObject({ provider: "openai", model: "gpt-preset", clearBaseUrl: true });
    expect(writes("tenant-default")[0]).not.toHaveProperty("baseUrl");
  });

  it("explicitly clears an overridden team endpoint when switching between presets", async () => {
    fixture.role = "TenantAdmin";
    fixture.team = {
      id: "team-1", keyRef: "team-ref", scope: "tenant-default", provider: "openai",
      model: "gpt-team", networkMode: "cloud", baseUrl: "https://override.example/v1", baseUrlHost: "override.example", source: "tenant", enabled: true,
    };
    const host = mount("TenantAdmin");
    await pump(host);
    switchScope(host, "tenant-default");
    await pump(host);
    const provider = findNode(host.tree(), (element) => element.type === Select && element.props["aria-label"] === "AI provider");
    host.act(() => (provider!.props.onChange as (value: string) => void)("anthropic"));
    await pump(host);
    type(host, "ai-model", "claude-preset");
    press(host, "Save");
    await pump(host);
    expect(writes("tenant-default")[0]).toMatchObject({ provider: "anthropic", model: "claude-preset", clearBaseUrl: true });
    expect(writes("tenant-default")[0]).not.toHaveProperty("baseUrl");
  });

  it("does not clear an endpoint when switching presets without a stored override", async () => {
    fixture.role = "TenantAdmin";
    fixture.team = {
      id: "team-1", keyRef: "team-ref", scope: "tenant-default", provider: "openai",
      model: "gpt-team", networkMode: "cloud", source: "tenant", enabled: true,
    };
    const host = mount("TenantAdmin");
    await pump(host);
    switchScope(host, "tenant-default");
    await pump(host);
    const provider = findNode(host.tree(), (element) => element.type === Select && element.props["aria-label"] === "AI provider");
    host.act(() => (provider!.props.onChange as (value: string) => void)("anthropic"));
    await pump(host);
    type(host, "ai-model", "claude-preset");
    press(host, "Save");
    await pump(host);
    expect(writes("tenant-default")[0]).not.toHaveProperty("clearBaseUrl");
  });

  it("saves and tests through the normalized test stream, then clears the secret", async () => {
    const host = mount();
    await pump(host);
    type(host, "ai-api-key", "sk-test-secret");
    raw.mockResolvedValue(new Response([
      'event: meta\ndata: {"provider":"openai","model":"gpt-personal","source":"user","contextPolicy":"off","context":null,"contextPreview":null,"requestId":"test-1"}\n\n',
      'event: delta\ndata: {"text":"Connection works"}\n\n',
      'event: done\ndata: {"usage":{"promptTokens":1,"completionTokens":2,"estimated":false},"finishReason":"stop"}\n\n',
    ].join(""), { status: 200, headers: { "content-type": "text/event-stream" } }));
    press(host, "Save & test");
    await pump(host, 48);
    expect(writes()[0].apiKey).toBe("sk-test-secret");
    expect(raw).toHaveBeenCalledWith("/ai/test", expect.objectContaining({ method: "POST" }));
    expect(JSON.parse(String(raw.mock.calls[0][1]?.body))).toEqual({ credentialScope: "me" });
    expect(treeHasText(host.tree(), "Connection works")).toBe(true);
    expect(field(host, "ai-api-key").props.value).toBe("");
    expect(provesTextAbsent(host.tree(), "sk-test-secret")).toBe(true);
  });

  it("clears verified feedback on form edits and on a later test failure", async () => {
    const host = mount();
    await pump(host);
    raw.mockResolvedValueOnce(new Response([
      'event: delta\ndata: {"text":"Connection works"}\n\n',
      'event: done\ndata: {"usage":{"promptTokens":1,"completionTokens":2,"estimated":false},"finishReason":"stop"}\n\n',
    ].join(""), { status: 200, headers: { "content-type": "text/event-stream" } }));
    press(host, "Save & test");
    await pump(host, 48);
    const verified = findNode(host.tree(), (element) => element.props.role === "status" && nodeText(element).includes("Provider connection succeeded."));
    expect(verified).toBeTruthy();
    expect(treeHasText(host.tree(), "Connection works")).toBe(true);

    type(host, "ai-api-key", "sk-next-secret");
    expect(provesTextAbsent(host.tree(), "Provider connection succeeded.")).toBe(true);
    expect(provesTextAbsent(host.tree(), "Connection works")).toBe(true);

    raw.mockResolvedValueOnce(new Response([
      'event: delta\ndata: {"text":"partial provider answer"}\n\n',
      'event: error\ndata: {"code":"AUTH_FAILED","message":"provider denied the key"}\n\n',
    ].join(""), { status: 200, headers: { "content-type": "text/event-stream" } }));
    press(host, "Save & test");
    await pump(host, 48);
    expect(treeHasText(host.tree(), "AUTH_FAILED: provider denied the key")).toBe(true);
    expect(liveRegion(host, "alert")).toBeTruthy();
    expect(provesTextAbsent(host.tree(), "Provider connection succeeded.")).toBe(true);
    expect(provesTextAbsent(host.tree(), "partial provider answer")).toBe(true);
  });

  it("clears a saved notice for every form-affecting control", async () => {
    const baseMine = { ...fixture.mine };
    const savedNotice = "Credential saved. The key field was cleared.";
    const assertEditClears = async (mutate: (host: HookHost<any>) => void) => {
      fixture.mine = { ...baseMine };
      fixture.resolved = { provider: "openai", model: "gpt-personal", source: "user" };
      const host = mount();
      await pump(host);
      press(host, "Save");
      await pump(host);
      expect(treeHasText(host.tree(), savedNotice)).toBe(true);
      mutate(host);
      expect(provesTextAbsent(host.tree(), savedNotice)).toBe(true);
    };

    await assertEditClears((host) => {
      const provider = findNode(host.tree(), (element) => element.type === Select && element.props["aria-label"] === "AI provider");
      host.act(() => (provider!.props.onChange as (value: string) => void)("nvidia"));
    });
    await assertEditClears((host) => {
      host.act(() => (modelSelect(host).props.onChange as (value: string) => void)("gpt-new"));
    });
    await assertEditClears((host) => type(host, "ai-api-key", "sk-edited"));
    await assertEditClears((host) => {
      const enabled = findNode(host.tree(), (element) => element.type === Switch && element.props["aria-label"] === "Use this AI credential");
      host.act(() => (enabled!.props.onChange as (value: boolean) => void)(false));
    });
  });

  it("clears a saved notice for endpoint and network edits", async () => {
    fixture.role = "TenantAdmin";
    fixture.team = {
      id: "team-1", keyRef: "team-ref", scope: "tenant-default", provider: "openai",
      model: "gpt-team", networkMode: "cloud", baseUrl: "https://models.example/v1", baseUrlHost: "models.example", source: "tenant", enabled: true,
    };
    const host = mount("TenantAdmin");
    await pump(host);
    switchScope(host, "tenant-default");
    await pump(host);
    const savedNotice = "Credential saved. The key field was cleared.";

    press(host, "Save");
    await pump(host);
    expect(treeHasText(host.tree(), savedNotice)).toBe(true);
    // A preset provider no longer offers a free-form base URL; an inherited
    // override is cleared explicitly instead of being edited in place.
    expect(findNode(host.tree(), (element) => element.type === TextField && element.props.name === "ai-team-base-url")).toBeNull();
    press(host, "Clear team endpoint");
    expect(provesTextAbsent(host.tree(), savedNotice)).toBe(true);

    press(host, "Save");
    await pump(host);
    expect(treeHasText(host.tree(), savedNotice)).toBe(true);
    const network = findNode(host.tree(), (element) => element.type === Select && element.props["aria-label"] === "Team network mode");
    host.act(() => (network!.props.onChange as (value: string) => void)("local"));
    expect(provesTextAbsent(host.tree(), savedNotice)).toBe(true);

    press(host, "Save");
    await pump(host);
    expect(treeHasText(host.tree(), savedNotice)).toBe(true);
    press(host, "Clear team endpoint");
    expect(provesTextAbsent(host.tree(), savedNotice)).toBe(true);
  });

  it("renders a provider-status refresh failure as a warning, not a success", async () => {
    const host = mount();
    await pump(host);
    api.mockImplementation(async (path: string, init: any) => {
      if (path === "/ai/config") throw new Error("status refresh offline");
      if (path === "/ai/credentials") return { mine: fixture.mine, tenantDefault: fixture.team };
      if (path === "/ai/credentials/me" && init?.method === "PUT") return { ...fixture.mine, ...init.json };
      return {};
    });
    press(host, "Save");
    await pump(host, 48);
    const warning = findNode(modalFooter(host), (element) =>
      element.props.role === "status" && nodeText(element).includes("Active provider status could not be refreshed"));
    expect(warning).toBeTruthy();
    expect(warning?.props["data-tone"]).toBe("warning");
    expect(provesTextAbsent(warning, "Provider connection succeeded.")).toBe(true);
  });

  it("targets the selected team scope even when disabled and shadowed by a personal credential", async () => {
    fixture.role = "TenantAdmin";
    fixture.team = {
      id: "team-1", keyRef: "team-ref", scope: "tenant-default", provider: "anthropic",
      model: "claude-team", networkMode: "cloud", source: "tenant", enabled: false,
    };
    const host = mount("TenantAdmin");
    await pump(host);
    switchScope(host, "tenant-default");
    await pump(host);
    raw.mockResolvedValue(new Response('event: done\ndata: {"usage":{"promptTokens":1,"completionTokens":1,"estimated":false},"finishReason":"stop"}\n\n', { status: 200, headers: { "content-type": "text/event-stream" } }));
    press(host, "Save & test");
    await pump(host, 48);
    expect(JSON.parse(String(raw.mock.calls[0][1]?.body))).toEqual({ credentialScope: "tenant-default" });
    expect(writes("tenant-default")[0].enabled).toBe(false);
  });

  it("disables Save & test with an explanation when the server disables AI, while keeping Save available", async () => {
    fixture.configEnabled = false;
    const host = mount();
    await pump(host);
    const test = findNode(host.tree(), (element) => nodeText(element).trim() === "Save & test");
    const save = findNode(host.tree(), (element) => nodeText(element).trim() === "Save");
    expect(test?.props.disabled).toBe(true);
    expect(save?.props.disabled).toBeFalsy();
    expect(treeHasText(host.tree(), /AI is disabled.*saved.*not tested/i)).toBe(true);
  });

  it("locks the whole form during a delayed save and never hydrates another scope's response", async () => {
    const onSaved = vi.fn();
    const dispatch = vi.spyOn(window, "dispatchEvent");
    fixture.role = "TenantAdmin";
    fixture.team = {
      id: "team-1", keyRef: "team-ref", scope: "tenant-default", provider: "anthropic",
      model: "claude-team", networkMode: "cloud", source: "tenant", enabled: true,
    };
    const host = mount("TenantAdmin", onSaved);
    await pump(host);
    switchScope(host, "tenant-default");
    await pump(host);
    let finish!: (value: any) => void;
    let configReads = 0;
    api.mockImplementation(async (path: string, init: any) => {
      if (path === "/ai/credentials/tenant-default" && init?.method === "PUT") {
        return new Promise((resolve) => { finish = resolve; });
      }
      if (path === "/ai/credentials") return { mine: fixture.mine, tenantDefault: fixture.team };
      if (path === "/ai/config") {
        configReads += 1;
        return { enabled: true, operatorDisabled: false, features: { assistantEnabled: true, contextEnabled: true, navigationHelpEnabled: true, remediationGuidanceEnabled: true, actionChipsEnabled: true, historyEnabled: false }, contextPolicy: "metadata_only", monthlyTokenCap: null, keySource: "ring", resolvedProvider: fixture.resolved };
      }
      return {};
    });
    press(host, "Save");
    const busyScope = scopeControl(host);
    expect(busyScope.props.isDisabled).toBe(true);
    expect(findNode(host.tree(), (element) => element.type === "fieldset")?.props.disabled).toBe(true);
    const modelControl = findNode(host.tree(), (element) =>
      (element.type === Select && element.props["aria-label"] === "AI model") ||
      (element.type === TextField && element.props.name === "ai-model"));
    expect(modelControl?.props.isDisabled).toBe(true);

    // Drive the handler directly to model an already-queued scope change. The
    // disabled UI cannot do this, but post-save hydration must still be scoped.
    host.act(() => (busyScope.props.onSelectionChange as (keys: Set<string>) => void)(new Set(["me"])));
    await pump(host);
    expect(modelValue(host)).toBe("gpt-personal");
    finish({ ...fixture.team, model: "claude-team-saved" });
    await pump(host, 48);
    expect(modelValue(host)).toBe("gpt-personal");
    expect(modelValue(host)).not.toBe("claude-team-saved");
    expect(onSaved).toHaveBeenCalledTimes(1);
    expect(dispatch.mock.calls.some(([event]) => event.type === AI_CONFIG_CHANGED_EVENT)).toBe(true);
    expect(configReads).toBe(1);
  });

  it("omits a blank team URL to preserve the endpoint and sends explicit clear only on request", async () => {
    fixture.role = "TenantAdmin";
    fixture.team = {
      id: "team-1", keyRef: "team-ref", scope: "tenant-default", provider: "openai",
      model: "gpt-team", networkMode: "cloud", baseUrlHost: "models.example", source: "tenant", enabled: true,
    };
    const host = mount("TenantAdmin");
    await pump(host);
    switchScope(host, "tenant-default");
    await pump(host);
    press(host, "Save");
    await pump(host);
    expect(writes("tenant-default")[0]).not.toHaveProperty("baseUrl");
    expect(writes("tenant-default")[0]).not.toHaveProperty("clearBaseUrl");

    press(host, "Clear team endpoint");
    press(host, "Save");
    await pump(host);
    expect(writes("tenant-default")[1].clearBaseUrl).toBe(true);
    expect(writes("tenant-default")[1]).not.toHaveProperty("baseUrl");
  });

  it("preserves an omitted custom endpoint and refuses to clear it", async () => {
    fixture.role = "TenantAdmin";
    fixture.team = {
      id: "team-1", keyRef: "team-ref", scope: "tenant-default", provider: "custom",
      model: "team-model", networkMode: "cloud", baseUrl: "https://models.example/v1", baseUrlHost: "models.example", source: "tenant", enabled: true,
    };
    const host = mount("TenantAdmin");
    await pump(host);
    switchScope(host, "tenant-default");
    await pump(host);
    expect(field(host, "ai-team-base-url").props.value).toBe("https://models.example/v1");
    press(host, "Save");
    await pump(host);
    expect(writes("tenant-default")[0]).not.toHaveProperty("baseUrl");
    expect(writes("tenant-default")[0]).not.toHaveProperty("clearBaseUrl");
    const clear = findNode(host.tree(), (element) => nodeText(element).trim() === "Clear team endpoint");
    expect(clear?.props.disabled).toBe(true);
  });

  it("still runs save-and-test when the follow-up config refresh fails", async () => {
    const host = mount();
    await pump(host);
    let configReads = 0;
    api.mockImplementation(async (path: string, init: any) => {
      if (path === "/ai/config") {
        configReads += 1;
        if (configReads >= 1) throw new Error("status refresh offline");
        return { enabled: true, operatorDisabled: false, features: { assistantEnabled: true, contextEnabled: true, navigationHelpEnabled: true, remediationGuidanceEnabled: true, actionChipsEnabled: true, historyEnabled: false }, contextPolicy: "metadata_only", monthlyTokenCap: null, keySource: "ring", resolvedProvider: fixture.resolved };
      }
      if (path === "/ai/credentials") return { mine: fixture.mine, tenantDefault: fixture.team };
      if (path === "/ai/credentials/me" && init?.method === "PUT") return { ...fixture.mine, ...init.json };
      return {};
    });
    type(host, "ai-api-key", "sk-refresh-secret");
    raw.mockResolvedValue(new Response('event: delta\ndata: {"text":"Provider reachable"}\n\nevent: done\ndata: {"usage":{"promptTokens":1,"completionTokens":1,"estimated":false},"finishReason":"stop"}\n\n', { status: 200, headers: { "content-type": "text/event-stream" } }));
    press(host, "Save & test");
    await pump(host, 48);
    expect(raw).toHaveBeenCalledWith("/ai/test", expect.objectContaining({ method: "POST" }));
    expect(treeHasText(host.tree(), "Provider reachable")).toBe(true);
    expect(treeHasText(host.tree(), "Provider connection succeeded")).toBe(true);
  });

  it("does not start a provider test after close during the follow-up refresh", async () => {
    const host = mount();
    await pump(host);
    let finishRefresh!: (value: any) => void;
    let refreshStarted!: () => void;
    const started = new Promise<void>((resolve) => { refreshStarted = resolve; });
    api.mockImplementation(async (path: string, init: any) => {
      if (path === "/ai/config") {
        refreshStarted();
        return new Promise((resolve) => { finishRefresh = resolve; });
      }
      if (path === "/ai/credentials") return { mine: fixture.mine, tenantDefault: fixture.team };
      if (path === "/ai/credentials/me" && init?.method === "PUT") return { ...fixture.mine, ...init.json };
      return {};
    });
    type(host, "ai-api-key", "sk-close-refresh-secret");
    press(host, "Save & test");
    await started;
    const tree: any = host.tree();
    const backdrop = tree.type === Modal.Backdrop ? tree : findNode(host.tree(), (element) => element.type === Modal.Backdrop);
    host.act(() => (backdrop.props.onOpenChange as (value: boolean) => void)(false));
    finishRefresh({ enabled: true, operatorDisabled: false, features: { assistantEnabled: true, contextEnabled: true, navigationHelpEnabled: true, remediationGuidanceEnabled: true, actionChipsEnabled: true, historyEnabled: false }, contextPolicy: "metadata_only", monthlyTokenCap: null, keySource: "ring", resolvedProvider: fixture.resolved });
    await pump(host, 48);
    expect(raw).not.toHaveBeenCalled();
  });

  it("clears the key when the Modal closes", async () => {
    const host = mount();
    await pump(host);
    type(host, "ai-api-key", "sk-close-secret");
    const tree: any = host.tree();
    const backdrop = tree.type === Modal.Backdrop ? tree : findNode(host.tree(), (element) => element.type === Modal.Backdrop);
    host.act(() => (backdrop!.props.onOpenChange as (value: boolean) => void)(false));
    expect(close).toHaveBeenCalledTimes(1);
    expect(field(host, "ai-api-key").props.value).toBe("");
    expect(provesTextAbsent(host.tree(), "sk-close-secret")).toBe(true);
  });
});
