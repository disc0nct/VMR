import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { Input, Switch, TextArea, TextField } from "@heroui/react";
import { accessibleName, tabOrder } from "../lib/a11y-model";
import { createHookHost, findNode, installDomStub, nodeText, treeHasText, walk, type HookHost } from "../lib/hook-host";
import { capabilityFor, roleCan } from "./rbac";

const fixture = vi.hoisted(() => ({
  user: { id: "user-1", email: "analyst@vmr.local", role: "Analyst" } as { id?: string; tenantId?: string; email: string; role: string } | null,
  path: "/findings",
  pointer: null as null | { owner: string; type: "finding" | "device"; id: string; label?: string },
  actions: [] as Array<{ id: string; label: string }>,
  runAction: vi.fn(),
  setChipsEnabled: vi.fn(),
  routerPush: vi.fn(),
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
    monthlyTokenCap: null,
    keySource: "ring",
    resolvedProvider: { provider: "openai", model: "gpt-test", source: "user" },
  } as any,
  mediaMatches: false,
}));

vi.mock("./auth", () => ({
  useAuth: () => ({ user: fixture.user, loaded: true }),
  AuthProvider: ({ children }: any) => children,
}));
vi.mock("next/navigation", () => ({
  usePathname: () => fixture.path,
  useRouter: () => ({ push: fixture.routerPush, replace: vi.fn(), prefetch: vi.fn() }),
}));
vi.mock("./page-context", () => ({
  usePageContext: () => fixture.pointer,
  useAiActionRegistry: () => ({ actions: fixture.actions, run: fixture.runAction }),
  useSetAiActionChipsEnabled: (enabled: boolean) => fixture.setChipsEnabled(enabled),
}));
vi.mock("./api", async () => {
  const actual = await vi.importActual<any>("./api");
  return { ...actual, fetchApi: vi.fn(), fetchNoContent: vi.fn() };
});
vi.mock("../lib/ai-stream", () => ({ streamAiChat: vi.fn(), streamAiTest: vi.fn() }));

import { fetchApi, fetchNoContent } from "./api";
import { streamAiChat } from "../lib/ai-stream";
import type { AiChatRequest, AiContextPreview, AiMeta, AiStreamEvent } from "../lib/ai-types";
import { AiAssistant, AiAssistantSession, savedThreadErrorMessage } from "./ai-assistant";
import { AiMarkdown } from "./ai-markdown";
import { AiSettingsModal } from "./ai-settings-modal";
import { Button as UiButton } from "./ui";

const api = vi.mocked(fetchApi);
const noContent = vi.mocked(fetchNoContent);
const stream = vi.mocked(streamAiChat);
type Pending = {
  body: AiChatRequest;
  signal: AbortSignal;
  onEvent: (event: AiStreamEvent) => void;
  resolve: () => void;
  reject: (error: unknown) => void;
};
type TestUser = { id?: string; tenantId?: string; email: string; role: string };
type TestHost = HookHost<{ user: TestUser | null }>;
let calls: Pending[] = [];
let hosts: TestHost[] = [];
let focused: string[];

const meta: AiMeta = {
  provider: "fixture-provider",
  model: "fixture-model",
  source: "user",
  contextPolicy: "metadata_only",
  context: { type: "finding", id: "finding-1", label: "CVE-2026-1234" },
  contextPreview: null,
  requestId: "request-1",
};

const findingPreview: AiContextPreview = {
  pointer: { type: "finding", id: "finding-1" },
  label: "CVE-2026-1234 · openssl",
  policy: "metadata_only",
  truncated: false,
  fields: ["cveId", "packageName", "severity", "evidence.kind", "remediationTasks.id"],
  grounding: [
    { kind: "finding", id: "finding-1", label: "CVE-2026-1234", href: "/findings?deviceId=device-1&q=CVE-2026-1234" },
    { kind: "evidence", id: "device-1", label: "trivy evidence", href: "/devices/device-1#evidence" },
    { kind: "task", id: "task-1", label: "pkg_update · openssl", href: "/remediations?task=task-1" },
  ],
};

const devicePreview: AiContextPreview = {
  pointer: { type: "device", id: "device-1" },
  label: "web-01",
  policy: "metadata_only",
  truncated: false,
  fields: ["type", "findings", "findings.cveId", "findings.status"],
  grounding: [
    { kind: "device", id: "device-1", label: "web-01", href: "/devices/device-1" },
  ],
};
const done: AiStreamEvent = {
  type: "done",
  data: { usage: { promptTokens: 5, completionTokens: 3, estimated: false }, finishReason: "stop" },
};

async function pump(host: TestHost, rounds = 24): Promise<void> {
  host.render();
  for (let index = 0; index < rounds; index++) await Promise.resolve();
  host.render();
}

function mount(): TestHost {
  const host = createHookHost<{ user: TestUser | null }>(AiAssistantSession, { user: fixture.user });
  hosts.push(host);
  return host;
}

function mountManual(): TestHost {
  const host = createHookHost<{ user: TestUser | null }>(AiAssistant, { user: fixture.user }, {
    seams: [AiAssistantSession],
    manualPassiveEffects: true,
  });
  hosts.push(host);
  return host;
}

/**
 * The session component alone, with passive effects held until explicitly
 * flushed. A pointer prop change is not a hook dependency, so the first
 * `render()` after it paints the frame React would paint before the reset
 * effect runs - the only place a one-frame regression is observable.
 */
function mountSessionManual(): TestHost {
  const host = createHookHost<{ user: TestUser | null }>(AiAssistantSession, { user: fixture.user }, {
    manualPassiveEffects: true,
  });
  hosts.push(host);
  return host;
}

function assistantTree(host: TestHost): unknown {
  return host.seamTree(AiAssistantSession) ?? host.tree();
}

async function pumpManual(host: TestHost, rounds = 24): Promise<void> {
  host.render();
  for (let index = 0; index < rounds; index++) await Promise.resolve();
  host.flushPassiveEffects();
  for (let index = 0; index < rounds; index++) await Promise.resolve();
  host.render();
  host.flushPassiveEffects();
  host.render();
}

function named(host: TestHost, label: string): any {
  const hits: any[] = [];
  walk(assistantTree(host), (element) => {
    const name = typeof element.props["aria-label"] === "string" ? element.props["aria-label"] : nodeText(element).trim();
    if (name === label && (typeof element.props.onPress === "function" || typeof element.props.onClick === "function" || typeof element.props.onSubmit === "function")) {
      hits.push(element);
    }
    return undefined;
  });
  const hit = hits.at(-1);
  if (!hit) throw new Error(`No control named ${label} in the assistant tree`);
  return hit;
}

function press(host: TestHost, label: string): void {
  const control = named(host, label);
  host.act(() => {
    if (typeof control.props.onPress === "function") control.props.onPress();
    else if (typeof control.props.onClick === "function") control.props.onClick();
    else control.props.onSubmit({ preventDefault() {} });
  });
}

function panel(host: TestHost): any {
  const found = findNode(assistantTree(host), (element) => element.type === "aside" && element.props.role === "dialog");
  if (!found) throw new Error("The non-modal assistant panel is not open");
  return found;
}

function composer(host: TestHost): any {
  const found = findNode(assistantTree(host), (element) =>
    (element.type === TextArea || element.type === Input || element.type === TextField) &&
    (element.props["aria-label"] === "Message AI assistant" || element.props.name === "ai-message"),
  );
  if (!found) throw new Error("No assistant composer in the tree");
  return found;
}

function typePrompt(host: TestHost, value: string): void {
  const field = composer(host);
  host.act(() => (field.props.onChange as (next: string) => void)(value));
}

function submit(host: TestHost): void {
  const form = findNode(assistantTree(host), (element) => element.type === "form" && typeof element.props.onSubmit === "function");
  if (!form) throw new Error("No assistant composer form");
  host.act(() => (form.props.onSubmit as (event: { preventDefault: () => void }) => void)({ preventDefault() {} }));
}

function emit(host: TestHost, event: AiStreamEvent): void {
  host.act(() => calls.at(-1)!.onEvent(event));
}

function anchorsIn(root: unknown): any[] {
  const found: any[] = [];
  walk(root, (element) => {
    if (element.type === "a") found.push(element);
    return undefined;
  });
  return found;
}

function policyText(host: TestHost, surface: "capsule" | "row" | "composer"): string {
  const found = findNode(assistantTree(host), (element) => element.props["data-ai-policy"] === surface);
  if (!found) throw new Error(`No ${surface} policy surface in the assistant tree`);
  return nodeText(found).trim();
}

beforeEach(() => {
  installDomStub();
  fixture.user = { id: "user-1", email: "analyst@vmr.local", role: "Analyst" };
  fixture.path = "/findings";
  fixture.pointer = null;
  fixture.actions = [];
  fixture.mediaMatches = false;
  Object.assign(window, {
    matchMedia: (query: string) => ({
      matches: query.includes("max-width: 1023px") ? fixture.mediaMatches : false,
      addEventListener: () => {},
      removeEventListener: () => {},
    }),
  });
  fixture.runAction.mockReset();
  fixture.setChipsEnabled.mockReset();
  fixture.routerPush.mockReset();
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
    monthlyTokenCap: null,
    keySource: "ring",
    resolvedProvider: { provider: "openai", model: "gpt-test", source: "user" },
  };
  calls = [];
  hosts = [];
  focused = [];
  (document as any).getElementById = (id: string) => ({
    focus: () => focused.push(id),
    scrollTop: 0,
    scrollHeight: 20,
    clientHeight: 20,
  });
  api.mockReset();
  noContent.mockReset();
  noContent.mockResolvedValue({ ok: true });
  api.mockImplementation(async (path: string) => path === "/ai/config" ? fixture.config : {});
  stream.mockReset();
  stream.mockImplementation((body, signal, onEvent) => new Promise<void>((resolve, reject) => {
    calls.push({ body, signal, onEvent, resolve, reject });
  }));
});

afterEach(() => {
  for (const host of hosts.splice(0)) host.unmount();
  vi.restoreAllMocks();
});

describe("AI assistant capabilities and server gate", () => {
  it("grants use_ai_assistant to exactly the four AI roles and fails closed for unknown actions", () => {
    for (const role of ["Analyst", "Operator", "TenantAdmin", "SuperAdmin"]) {
      expect(roleCan(role, "use_ai_assistant"), role).toBe(true);
      expect(capabilityFor(role, "use_ai_assistant").reason).toBe("");
    }
    for (const role of ["Viewer", "Auditor", "Unknown", null]) {
      expect(roleCan(role, "use_ai_assistant"), String(role)).toBe(false);
      expect(capabilityFor(role, "use_ai_assistant").reason).toContain("Requires the Analyst role");
    }
    expect(roleCan("SuperAdmin", "not_an_ai_action")).toBe(false);
  });

  it.each(["Viewer", "Auditor"])("renders no bubble and makes no config request for %s", async (role) => {
    fixture.user = { id: `user-${role}`, email: `${role}@vmr.local`, role };
    const host = mount();
    await pump(host);
    expect(treeHasText(assistantTree(host), "Open AI assistant")).toBe(false);
    expect(api.mock.calls.filter(([path]) => path === "/ai/config")).toHaveLength(0);
  });

  it("renders no bubble without auth or on the login page", async () => {
    fixture.user = null;
    const signedOut = mount();
    await pump(signedOut);
    expect(treeHasText(signedOut.tree(), "Open AI assistant")).toBe(false);

    fixture.user = { id: "user-1", email: "analyst@vmr.local", role: "Analyst" };
    fixture.path = "/login";
    const login = mount();
    await pump(login);
    expect(treeHasText(login.tree(), "Open AI assistant")).toBe(false);
    expect(api.mock.calls.filter(([path]) => path === "/ai/config")).toHaveLength(0);
  });

  it.each([
    ["tenant disabled", { enabled: false }],
    ["operator disabled", { operatorDisabled: true }],
    ["assistant feature disabled", { features: { ...fixture.config.features, assistantEnabled: false } }],
  ])("keeps the bubble hidden when the server says %s", async (_label, patch) => {
    fixture.config = { ...fixture.config, ...patch };
    const host = mount();
    await pump(host);
    expect(treeHasText(assistantTree(host), "Open AI assistant")).toBe(false);
  });

  it("refreshes the server gate when Settings announces a config change", async () => {
    const listeners = new Map<string, () => void>();
    vi.spyOn(window, "addEventListener").mockImplementation(((type: string, listener: () => void) => {
      listeners.set(type, listener);
    }) as typeof window.addEventListener);
    const host = mount();
    await pump(host);
    expect(api.mock.calls.filter(([path]) => path === "/ai/config")).toHaveLength(1);
    fixture.config.enabled = false;
    expect(listeners.get("vmr-ai-config-change")).toBeTypeOf("function");
    listeners.get("vmr-ai-config-change")!();
    await pump(host);
    expect(api.mock.calls.filter(([path]) => path === "/ai/config")).toHaveLength(2);
    expect(treeHasText(assistantTree(host), "Open AI assistant")).toBe(false);
  });

  it("fails closed when the config read fails", async () => {
    api.mockRejectedValue(new Error("offline"));
    const host = mount();
    await pump(host);
    expect(treeHasText(assistantTree(host), "Open AI assistant")).toBe(false);
  });
});

describe("non-modal assistant panel", () => {
  it("opens from the FAB, focuses the composer, and exposes non-modal mobile-safe semantics", async () => {
    const host = mount();
    await pump(host);
    const fab = named(host, "Open AI assistant");
    expect(fab.props["aria-expanded"]).toBe(false);
    expect(fab.props["aria-controls"]).toBe("ai-assistant-panel");

    press(host, "Open AI assistant");
    await pump(host);
    const dialog = panel(host);
    expect(dialog.props["aria-modal"]).toBe("false");
    expect(dialog.props["aria-labelledby"]).toBe("ai-assistant-heading");
    expect(String(dialog.props.className)).toContain("z-40");
    expect(String(dialog.props.className)).toContain("100dvh");
    expect(String(dialog.props.className)).toContain("--visual-viewport-height");
    expect(String(dialog.props.className)).toContain("safe-area-inset-bottom");
    expect(focused).toContain("ai-composer");
    expect(treeHasText(assistantTree(host), "AI can make mistakes — verify before acting")).toBe(true);
    expect(treeHasText(assistantTree(host), "What can you help with?")).toBe(true);
    expect(treeHasText(assistantTree(host), "No page context")).toBe(true);
  });

  it("returns focus to the FAB on close and scopes Escape to the panel", async () => {
    let fabVisible = true;
    (document as any).getElementById = (id: string) => ({
      focus: () => {
        // A visibility:hidden button cannot take focus. The FAB is hidden while
        // the panel is open, so close must wait for the committed render.
        if (id === "ai-assistant-fab" && !fabVisible) return;
        focused.push(id);
      },
    });
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    fabVisible = false;
    press(host, "Close AI assistant");
    fabVisible = true;
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(focused.at(-1)).toBe("ai-assistant-fab");
    expect(findNode(assistantTree(host), (element) => element.type === "aside")).toBeNull();

    press(host, "Open AI assistant");
    await pump(host);
    fabVisible = false;
    let stopped = false;
    let prevented = false;
    host.act(() => panel(host).props.onKeyDown({
      key: "Escape",
      stopPropagation: () => { stopped = true; },
      preventDefault: () => { prevented = true; },
    }));
    fabVisible = true;
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(stopped).toBe(true);
    expect(prevented).toBe(true);
    expect(focused.at(-1)).toBe("ai-assistant-fab");
    expect(findNode(assistantTree(host), (element) => element.type === "aside")).toBeNull();
  });

  it("keeps the collapsed FAB above the bottom-right toast strip", async () => {
    const host = mount();
    await pump(host);
    const classes = String(named(host, "Open AI assistant").props.className);
    expect(classes).toContain("z-40");
    expect(classes).toContain("bottom-24");
  });

  it("opens the credential Modal without closing the conversation", async () => {
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    typePrompt(host, "Keep this draft");
    press(host, "AI settings");
    const modal = findNode(assistantTree(host), (element) => element.type === AiSettingsModal);
    expect(modal?.props.open).toBe(true);
    expect(panel(host)).toBeTruthy();
    expect(composer(host).props.value).toBe("Keep this draft");
  });
});

describe("account-owner session boundary", () => {
  async function seedOwnerTranscript(host: TestHost, secret: string): Promise<void> {
    await pumpManual(host);
    press(host, "Open AI assistant");
    typePrompt(host, "Private owner prompt");
    submit(host);
    emit(host, { type: "delta", data: { text: secret } });
    emit(host, done);
    calls[0].resolve();
    await pumpManual(host);
    expect(treeHasText(assistantTree(host), secret)).toBe(true);
  }

  it("discards an Analyst transcript on the first render of another Analyst", async () => {
    const host = mountManual();
    await seedOwnerTranscript(host, "owner-one-secret");

    fixture.user = { id: "user-2", tenantId: "tenant-a", email: "second@vmr.local", role: "Analyst" };
    host.render();
    expect(treeHasText(assistantTree(host), "owner-one-secret"), "the first render under the new owner must not paint the prior transcript").toBe(false);
  });

  it("discards legacy missing-id users' transcripts when the email owner changes", async () => {
    fixture.user = { email: "legacy-one@vmr.local", role: "Analyst" };
    const host = mountManual();
    await seedOwnerTranscript(host, "missing-id-secret");

    fixture.user = { email: "legacy-two@vmr.local", role: "Analyst" };
    host.render();
    expect(treeHasText(assistantTree(host), "missing-id-secret")).toBe(false);
  });

  it("discards the transcript across a signed-out transition and a later sign-in", async () => {
    const host = mountManual();
    await seedOwnerTranscript(host, "signed-out-secret");

    fixture.user = null;
    host.render();
    expect(treeHasText(assistantTree(host), "signed-out-secret")).toBe(false);

    fixture.user = { id: "user-1", email: "analyst@vmr.local", role: "Analyst" };
    host.render();
    expect(treeHasText(assistantTree(host), "signed-out-secret"), "signed-out must not retain a resumable transcript").toBe(false);
  });
});

describe("mobile focus containment", () => {
  it("uses modal semantics, traps Tab/Shift+Tab, and pulls focus back from the background", async () => {
    fixture.mediaMatches = true;
    const focusListeners = new Map<string, EventListener>();
    vi.spyOn(document, "addEventListener").mockImplementation(((
      type: string,
      listener: EventListenerOrEventListenerObject,
    ) => {
      focusListeners.set(type, listener as EventListener);
    }) as typeof document.addEventListener);
    const guardFirst = { focus: vi.fn() };
    const panelRoot = {
      contains: () => false,
      querySelector: () => guardFirst,
      focus: vi.fn(),
    };
    const baseGetById = document.getElementById.bind(document);
    Object.defineProperty(document, "getElementById", {
      configurable: true,
      value: (id: string) => id === "ai-assistant-panel" ? panelRoot : baseGetById(id),
    });
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    const dialog = panel(host);
    expect(dialog.props["aria-modal"]).toBe("true");

    const focusIn = focusListeners.get("focusin");
    expect(focusIn, "the mobile sheet must install a focusin guard").toBeTypeOf("function");
    focusIn!({ type: "focusin", target: { id: "logout-row" } } as unknown as Event);
    expect(guardFirst.focus).toHaveBeenCalledTimes(1);

    const setActiveElement = (element: unknown) => {
      Object.defineProperty(document, "activeElement", { configurable: true, value: element });
    };
    const makeControl = (name: string) => ({
      name,
      focus: vi.fn(),
      getAttribute: () => null,
      hasAttribute: () => false,
    });
    const first = makeControl("first");
    const middle = makeControl("middle");
    const last = makeControl("last");
    const background = makeControl("background");
    const focusables = [first, middle, last];
    const root = {
      querySelectorAll: () => focusables,
      contains: (element: unknown) => (focusables as unknown[]).includes(element),
    };
    const event = (key: string, shiftKey = false) => ({
      key,
      shiftKey,
      currentTarget: root,
      preventDefault: vi.fn(),
      stopPropagation: vi.fn(),
    });

    setActiveElement(last);
    host.act(() => dialog.props.onKeyDown(event("Tab")));
    expect(first.focus).toHaveBeenCalledTimes(1);

    setActiveElement(first);
    host.act(() => dialog.props.onKeyDown(event("Tab", true)));
    expect(last.focus).toHaveBeenCalledTimes(1);

    setActiveElement(background);
    host.act(() => dialog.props.onKeyDown(event("Tab")));
    expect(first.focus).toHaveBeenCalledTimes(2);
    expect(background.focus).not.toHaveBeenCalled();

    const escape = event("Escape");
    host.act(() => dialog.props.onKeyDown(escape));
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(escape.preventDefault).toHaveBeenCalled();
    expect(findNode(assistantTree(host), (element) => element.type === "aside")).toBeNull();
    expect(focused.at(-1)).toBe("ai-assistant-fab");
  });

  it("allows focus into the portaled AI Settings dialog and back to its trigger", async () => {
    fixture.mediaMatches = true;
    const guard = captureMobileFocusGuard();
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    press(host, "AI settings");
    await pump(host);
    const modal = findNode(assistantTree(host), (element) => element.type === AiSettingsModal);
    expect(modal?.props.open).toBe(true);

    const trigger = { id: "ai-settings-trigger" };
    guard.panelRoot.contains = (node: unknown) => node === trigger;
    const dialog = { role: "dialog", getAttribute: () => null };
    const field = { id: "api-key", closest: () => dialog };
    const secondField = { id: "custom-model", closest: () => dialog };
    Object.defineProperty(document, "querySelectorAll", {
      configurable: true,
      value: () => [dialog],
    });

    guard.focusIn({ type: "focusin", target: field } as unknown as Event);
    expect(guard.guardFirst.focus, "the API-key field must be allowed to take focus").not.toHaveBeenCalled();
    guard.focusIn({ type: "focusin", target: secondField } as unknown as Event);
    expect(guard.guardFirst.focus, "Tab inside the settings dialog must not be redirected").not.toHaveBeenCalled();

    host.act(() => (modal!.props.onClose as () => void)());
    guard.focusIn({ type: "focusin", target: trigger } as unknown as Event);
    expect(guard.guardFirst.focus, "the trigger must retain focus after the dialog closes").not.toHaveBeenCalled();
  });

  it("does not recurse when focus keeps returning to the background while redirected", async () => {
    fixture.mediaMatches = true;
    const guard = captureMobileFocusGuard();
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);

    let redirects = 0;
    guard.guardFirst.focus.mockImplementation(() => {
      redirects += 1;
      if (redirects < 4) {
        guard.focusIn({ type: "focusin", target: { id: "return-target" } } as unknown as Event);
      }
    });

    expect(() => guard.focusIn({ type: "focusin", target: { id: "logout-row" } } as unknown as Event)).not.toThrow();
    expect(redirects, "one background focus event may redirect once, not recursively").toBe(1);
  });

  it("still traps focus belonging to a lower external dialog", async () => {
    fixture.mediaMatches = true;
    const guard = captureMobileFocusGuard();
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    const lower = { role: "dialog", getAttribute: () => null };
    const top = { role: "dialog", getAttribute: () => null };
    const lowerField = { id: "lower-field", closest: () => lower };
    Object.defineProperty(document, "querySelectorAll", {
      configurable: true,
      value: () => [lower, top],
    });

    guard.focusIn({ type: "focusin", target: lowerField } as unknown as Event);
    expect(guard.guardFirst.focus, "only the topmost external dialog may own focus").toHaveBeenCalledTimes(1);
  });

  it("allows focus into a portaled action-chip dialog and back to the chip", async () => {
    fixture.mediaMatches = true;
    fixture.actions = [{ id: "finding-evidence", label: "View evidence" }];
    const guard = captureMobileFocusGuard();
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);

    const chip = { id: "ai-action-finding-evidence" };
    guard.panelRoot.contains = (node: unknown) => node === chip;
    const dialog = { role: "dialog", getAttribute: () => null };
    const modalField = { id: "evidence-tab", closest: () => dialog };
    Object.defineProperty(document, "querySelectorAll", {
      configurable: true,
      value: () => [dialog],
    });

    press(host, "View evidence");
    expect(fixture.runAction).toHaveBeenCalledWith("finding-evidence");
    guard.focusIn({ type: "focusin", target: modalField } as unknown as Event);
    expect(guard.guardFirst.focus, "the action modal must be allowed to take focus").not.toHaveBeenCalled();
    guard.focusIn({ type: "focusin", target: chip } as unknown as Event);
    expect(guard.guardFirst.focus, "the action chip must retain focus after the modal closes").not.toHaveBeenCalled();
  });
});

function captureMobileFocusGuard() {
  const focusListeners = new Map<string, EventListener>();
  vi.spyOn(document, "addEventListener").mockImplementation(((
    type: string,
    listener: EventListenerOrEventListenerObject,
  ) => {
    focusListeners.set(type, listener as EventListener);
  }) as typeof document.addEventListener);
  const guardFirst = { focus: vi.fn() };
  const panelRoot: {
    contains(node: unknown): boolean;
    querySelector(): typeof guardFirst;
    focus(): void;
  } = {
    contains: () => false,
    querySelector: () => guardFirst,
    focus: () => {},
  };
  const baseGetById = document.getElementById.bind(document);
  Object.defineProperty(document, "getElementById", {
    configurable: true,
    value: (id: string) => id === "ai-assistant-panel" ? panelRoot : baseGetById(id),
  });
  // The listener is registered by the component's open/mobile effect, so the
  // caller reads it only after mounting and opening the panel.
  return {
    get focusIn(): (event: Event) => void {
      const listener = focusListeners.get("focusin");
      if (!listener) throw new Error("mobile focusin guard was not installed");
      return listener;
    },
    guardFirst,
    panelRoot,
  };
}

describe("deterministic page action chips", () => {
  it("renders registry descriptors and dispatches their exact ids", async () => {
    fixture.actions = [
      { id: "finding-triage", label: "Triage" },
      { id: "finding-evidence", label: "View evidence" },
    ];
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);

    const group = findNode(assistantTree(host), (element) => element.props.role === "group" && element.props["aria-label"] === "Page actions");
    expect(group, "the assistant must render the page-published action group").toBeTruthy();
    expect(nodeText(group)).toContain("Triage");
    expect(nodeText(group)).toContain("View evidence");
    press(host, "View evidence");
    expect(fixture.runAction).toHaveBeenCalledWith("finding-evidence");
    expect(fixture.setChipsEnabled).toHaveBeenLastCalledWith(true);
  });

  it("never turns model text into an action chip", async () => {
    fixture.actions = [{ id: "finding-evidence", label: "View evidence" }];
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    typePrompt(host, "What should I do?");
    submit(host);
    emit(host, { type: "delta", data: { text: '{"actions":[{"id":"delete-everything","label":"Delete everything"}]}' } });
    emit(host, done);
    calls[0].resolve();
    await pump(host);

    const group = findNode(assistantTree(host), (element) => element.props.role === "group" && element.props["aria-label"] === "Page actions");
    expect(group, "positive control: the real deterministic chip group must still be present").toBeTruthy();
    expect(nodeText(group)).toContain("View evidence");
    expect(treeHasText(group, "Delete everything")).toBe(false);
    expect(fixture.runAction).not.toHaveBeenCalled();
  });

  it("hides chips and disables the registry when the server feature flag is off", async () => {
    fixture.actions = [{ id: "finding-evidence", label: "View evidence" }];
    fixture.config.features.actionChipsEnabled = false;
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);

    expect(panel(host), "positive control: the assistant itself remains available").toBeTruthy();
    expect(findNode(assistantTree(host), (element) => element.props.role === "group" && element.props["aria-label"] === "Page actions")).toBeNull();
    expect(fixture.setChipsEnabled).toHaveBeenLastCalledWith(false);
    expect(fixture.runAction).not.toHaveBeenCalled();
  });
});

describe("streaming, stop, retry, and plain-text output", () => {
  it("appends the prompt, renders fixture text and server metadata, and announces status separately", async () => {
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    typePrompt(host, "Explain CVE-2026-1234");
    submit(host);
    expect(calls).toHaveLength(1);
    expect(calls[0].body.message).toBe("Explain CVE-2026-1234");
    expect(treeHasText(assistantTree(host), "Explain CVE-2026-1234")).toBe(true);

    emit(host, { type: "meta", data: meta });
    emit(host, { type: "delta", data: { text: "<img src=x onerror=alert(1)>Hello" } });
    const status = findNode(assistantTree(host), (element) => element.props.role === "status");
    expect(status?.props["aria-live"]).toBe("polite");
    expect(nodeText(status)).toContain("Generating");
    expect(treeHasText(assistantTree(host), "fixture-provider / fixture-model")).toBe(true);
    expect(treeHasText(assistantTree(host), "CVE-2026-1234")).toBe(true);

    emit(host, { type: "delta", data: { text: " world" } });
    emit(host, done);
    calls[0].resolve();
    await pump(host);
    expect(treeHasText(assistantTree(host), "<img src=x onerror=alert(1)>Hello world")).toBe(true);
    expect(findNode(assistantTree(host), (element) => element.type === "img" && element.props.src === "x")).toBeNull();
    expect(nodeText(findNode(assistantTree(host), (element) => element.props.role === "status"))).toContain("Answer complete");
    const answer = findNode(assistantTree(host), (element) => element.props["data-message-role"] === "assistant");
    expect(answer?.props["aria-live"]).toBeUndefined();
    expect(answer?.props.dangerouslySetInnerHTML).toBeUndefined();
  });

  it("routes assistant answers through the Markdown renderer", async () => {
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    typePrompt(host, "Format the answer");
    submit(host);
    emit(host, { type: "delta", data: { text: "## Summary\n\n**bold** and `inline`" } });
    emit(host, done);
    calls[0].resolve();
    await pump(host);

    const answer = findNode(assistantTree(host), (element) => element.props["data-message-role"] === "assistant");
    expect(answer, "positive control: the assistant answer must render").toBeTruthy();
    const markdown = findNode(answer, (element) => element.type === AiMarkdown);
    expect(markdown, "assistant text must go through the Markdown renderer").toBeTruthy();
    expect(String(markdown?.props.children)).toContain("## Summary");
    expect(findNode(answer, (element) => element.props.dangerouslySetInnerHTML !== undefined)).toBeNull();
  });

  it("Stop aborts and invalidates the generation so late chunks cannot paint", async () => {
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    typePrompt(host, "Long answer");
    submit(host);
    emit(host, { type: "delta", data: { text: "Before stop" } });
    expect(calls[0].signal.aborted).toBe(false);

    press(host, "Stop");
    expect(calls[0].signal.aborted).toBe(true);
    emit(host, { type: "delta", data: { text: " late" } });
    emit(host, done);
    calls[0].reject(new DOMException("Aborted", "AbortError"));
    await pump(host);
    expect(treeHasText(assistantTree(host), "Before stop")).toBe(true);
    expect(treeHasText(assistantTree(host), "Before stop late")).toBe(false);
    expect(nodeText(findNode(assistantTree(host), (element) => element.props.role === "status"))).not.toContain("Generating");
  });

  it("shows an error with the prompt preserved and retries the same turn without duplicating it", async () => {
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    typePrompt(host, "Keep my prompt");
    submit(host);
    emit(host, { type: "error", data: { code: "AI_PROVIDER_UNAVAILABLE", message: "Provider unavailable" } });
    calls[0].resolve();
    await pump(host);
    expect(treeHasText(assistantTree(host), "Keep my prompt")).toBe(true);
    const alert = findNode(assistantTree(host), (element) => element.props.role === "alert");
    expect(alert, "an inline failure must announce itself in the transcript").toBeTruthy();
    expect(treeHasText(alert, "Provider unavailable")).toBe(true);
    expect(treeHasText(alert, "AI_PROVIDER_UNAVAILABLE")).toBe(true);

    press(host, "Retry");
    expect(calls).toHaveLength(2);
    expect(calls[1].body.message).toBe("Keep my prompt");
    expect(calls[1].body.history).toEqual([]);
    emit(host, { type: "delta", data: { text: "Recovered" } });
    emit(host, done);
    calls[1].resolve();
    await pump(host);
    expect(treeHasText(assistantTree(host), "Recovered")).toBe(true);
    const promptCount = (nodeText(assistantTree(host)).match(/Keep my prompt/g) ?? []).length;
    expect(promptCount).toBe(1);
  });

  it("offers Configure, and no Retry, when no credential resolves", async () => {
    fixture.config.resolvedProvider = null;
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    const empty = findNode(assistantTree(host), (element) => typeof element.props.title === "string" && /provider/i.test(element.props.title));
    expect(empty).toBeTruthy();
    expect(treeHasText(assistantTree(host), "Configure")).toBe(true);
    expect(findNode(assistantTree(host), (element) => typeof element.props.onRetry === "function")).toBeNull();
    press(host, "Configure");
    expect(findNode(assistantTree(host), (element) => element.type === AiSettingsModal)?.props.open).toBe(true);
  });

  it("shows context-off without inventing a context label", async () => {
    fixture.pointer = { owner: "/findings", type: "finding", id: "finding-1", label: "CVE-2026-1234" };
    fixture.config.features.contextEnabled = false;
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    expect(treeHasText(assistantTree(host), "Context off")).toBe(true);
  });

  it("replaces a prior no-context answer's policy when a finding is selected", async () => {
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    typePrompt(host, "Explain the page");
    submit(host);
    emit(host, { type: "meta", data: { ...meta, contextPolicy: "off", context: null } });
    emit(host, { type: "delta", data: { text: "Page answer" } });
    emit(host, done);
    calls[0].resolve();
    await pump(host);
    expect(treeHasText(assistantTree(host), "No page context")).toBe(true);

    fixture.pointer = { owner: "/findings", type: "finding", id: "finding-1", label: "CVE-2026-1234" };
    await pump(host);
    expect(treeHasText(assistantTree(host), "Finding · CVE-2026-1234")).toBe(true);
    expect(treeHasText(assistantTree(host), "Metadata only")).toBe(true);
  });

  it("keeps every open-panel control named and out of duplicate focusable wrappers", async () => {
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    const stops = tabOrder(assistantTree(host), new Set([UiButton, "button", TextArea, Input, TextField]));
    expect(stops.length).toBeGreaterThan(3);
    expect(stops.every((stop) => accessibleName(stop.el).length > 0)).toBe(true);
    expect(panel(host).props["aria-modal"]).toBe("false");
  });
});

describe("chat experience polish", () => {
  async function openComplete(host: TestHost, prompt: string, answer = "Recovered answer"): Promise<void> {
    press(host, "Open AI assistant");
    await pump(host);
    typePrompt(host, prompt);
    submit(host);
    emit(host, { type: "meta", data: meta });
    emit(host, { type: "delta", data: { text: answer } });
    emit(host, done);
    calls.at(-1)!.resolve();
    await pump(host);
  }

  it("shows the context capsule, disclosure, and Change action without inventing context", async () => {
    fixture.pointer = { owner: "/findings", type: "finding", id: "finding-1", label: "CVE-2026-1234" };
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);

    expect(treeHasText(assistantTree(host), "Finding · CVE-2026-1234")).toBe(true);
    expect(treeHasText(assistantTree(host), "Metadata only")).toBe(true);
    expect(treeHasText(assistantTree(host), "openai / gpt-test")).toBe(true);
    expect(treeHasText(assistantTree(host), "personal")).toBe(true);

    press(host, "Context sent");
    await pump(host);
    const disclosure = findNode(assistantTree(host), (element) => element.props["aria-label"] === "Context sent details");
    expect(disclosure, "the capsule must expose an expandable context disclosure").toBeTruthy();
    expect(treeHasText(disclosure, "Credential source")).toBe(true);
    expect(treeHasText(disclosure, "Pointer")).toBe(true);
    expect(treeHasText(disclosure, "Raw evidence, command output")).toBe(true);

    press(host, "Change");
    await pump(host);
    expect(findNode(assistantTree(host), (element) => element.type === AiSettingsModal)?.props.open).toBe(true);
  });

  it("shows a device pointer and no-context state in the capsule", async () => {
    fixture.pointer = { owner: "/devices", type: "device", id: "device-1", label: "web-01" };
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    expect(treeHasText(assistantTree(host), "Device · web-01")).toBe(true);

    fixture.pointer = null;
    await pump(host);
    expect(treeHasText(assistantTree(host), "No page context")).toBe(true);
  });

  it.each([
    ["finding", { owner: "/findings", type: "finding" as const, id: "finding-1", label: "CVE-2026-1234" },
      ["Summarize this finding", "Explain the remediation options", "What should I verify before closing this?"]],
    ["device", { owner: "/devices", type: "device" as const, id: "device-1", label: "web-01" },
      ["Summarize this device", "Explain patch priorities", "What should I check before remediation?"]],
    ["none", null, ["What can you help with?", "How do I triage a finding?", "Explain the remediation workflow"]],
  ])("offers the %s quick starts", async (_label, pointer, prompts) => {
    fixture.pointer = pointer;
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    for (const prompt of prompts) expect(treeHasText(assistantTree(host), prompt), prompt).toBe(true);
    press(host, prompts[0]!);
    expect(calls.at(-1)?.body.message).toBe(prompts[0]);
  });

  it("shows static Suggested next prompts after a completed answer and sends them", async () => {
    fixture.pointer = { owner: "/findings", type: "finding", id: "finding-1", label: "CVE-2026-1234" };
    const host = mount();
    await pump(host);
    await openComplete(host, "Explain the page", "Page answer");

    expect(treeHasText(assistantTree(host), "Suggested next")).toBe(true);
    press(host, "What should I verify before closing this?");
    expect(calls).toHaveLength(2);
    expect(calls[1].body.message).toBe("What should I verify before closing this?");
  });

  it("clears the transcript and draft with New chat", async () => {
    const host = mount();
    await pump(host);
    await openComplete(host, "Keep this history", "History answer");
    typePrompt(host, "Unfinished draft");

    press(host, "New chat");
    await pump(host);
    expect(findNode(assistantTree(host), (element) => element.props["data-message-role"] !== undefined)).toBeNull();
    expect(composer(host).props.value).toBe("");
    expect(treeHasText(assistantTree(host), "What can you help with?")).toBe(true);
  });

  it("copies answers and the transcript, and downloads a timestamped Markdown transcript", async () => {
    const clipboard = vi.fn(async (_text: string) => {});
    Object.defineProperty(navigator, "clipboard", { configurable: true, value: { writeText: clipboard } });
    let anchor: any = null;
    let captured: Blob | null = null;
    vi.spyOn(document, "createElement").mockImplementation(((tag: string) => {
      anchor = {
        tag,
        href: "",
        download: "",
        style: {},
        click: vi.fn(),
        remove: vi.fn(),
      };
      return anchor;
    }) as typeof document.createElement);
    vi.spyOn(document.body, "appendChild").mockImplementation((node: Node) => node);
    vi.spyOn(URL, "createObjectURL").mockImplementation((blob: Blob | MediaSource) => {
      captured = blob as Blob;
      return "blob:vmr-transcript";
    });
    vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => {});

    const host = mount();
    await pump(host);
    await openComplete(host, "Summarize the finding", "The finding is reachable.");

    expect(findNode(assistantTree(host), (element) => element.props["aria-label"] === "Copy transcript"), "toolbar appears with messages").toBeTruthy();
    press(host, "Copy answer 1");
    await pump(host);
    expect(clipboard).toHaveBeenLastCalledWith("The finding is reachable.");
    expect(treeHasText(assistantTree(host), "Copied")).toBe(true);

    press(host, "Copy transcript");
    await pump(host);
    const transcript = clipboard.mock.calls.at(-1)![0] as string;
    expect(transcript).toContain("# Ask AI transcript");
    expect(transcript).toContain("Summarize the finding");
    expect(transcript).toContain("The finding is reachable.");

    press(host, "Download transcript");
    await pump(host);
    expect(anchor, "a download anchor must be created").toBeTruthy();
    expect(anchor.download).toMatch(/^vmr-ai-transcript-\d{8}-\d{6}\.md$/);
    expect(anchor.click).toHaveBeenCalledTimes(1);
    expect(captured, "the transcript must be a browser Blob").not.toBeNull();
    expect(await (captured as unknown as Blob).text()).toContain("Summarize the finding");
  });

  it("regenerates the last completed answer without duplicating the prompt", async () => {
    const host = mount();
    await pump(host);
    await openComplete(host, "Regenerate this", "First answer");

    press(host, "Regenerate");
    expect(calls).toHaveLength(2);
    expect(calls[1].body.message).toBe("Regenerate this");
    expect(calls[1].body.history).toEqual([]);
    emit(host, { type: "delta", data: { text: "Second answer" } });
    emit(host, done);
    calls[1].resolve();
    await pump(host);
    expect(treeHasText(assistantTree(host), "Second answer")).toBe(true);
    expect(treeHasText(assistantTree(host), "First answer"), "regenerate must replace the previous answer").toBe(false);
    expect((nodeText(assistantTree(host)).match(/Regenerate this/g) ?? []).length).toBe(1);
  });

  it("shows a composer context chip and Context off when the policy is off", async () => {
    fixture.pointer = { owner: "/findings", type: "finding", id: "finding-1", label: "CVE-2026-1234" };
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    expect(treeHasText(assistantTree(host), "Context on · CVE-2026-1234")).toBe(true);

    fixture.config.features.contextEnabled = false;
    await pump(host);
    expect(treeHasText(assistantTree(host), "Context off")).toBe(true);
    expect(treeHasText(assistantTree(host), "will not be sent")).toBe(true);
  });

  it("uses the current config for the next-message capsule while keeping per-answer provenance", async () => {
    const listeners = new Map<string, () => void>();
    vi.spyOn(window, "addEventListener").mockImplementation(((type: string, listener: () => void) => {
      listeners.set(type, listener);
    }) as typeof window.addEventListener);
    const clipboard = vi.fn(async (_text: string) => {});
    Object.defineProperty(navigator, "clipboard", { configurable: true, value: { writeText: clipboard } });

    const host = mount();
    await pump(host);
    await openComplete(host, "Which model answered this?", "The first model answered.");

    fixture.config.resolvedProvider = { provider: "anthropic", model: "claude-next", source: "tenant" };
    listeners.get("vmr-ai-config-change")!();
    await pump(host);

    expect(treeHasText(assistantTree(host), "anthropic / claude-next"), "the next-message capsule follows the current config").toBe(true);
    expect(treeHasText(assistantTree(host), "fixture-provider / fixture-model"), "the old answer keeps its own stamp").toBe(true);

    press(host, "Context sent");
    await pump(host);
    const disclosure = findNode(assistantTree(host), (element) => element.props["aria-label"] === "Context sent details");
    expect(treeHasText(disclosure, "anthropic / claude-next")).toBe(true);

    press(host, "Copy transcript");
    await pump(host);
    const transcript = clipboard.mock.calls.at(-1)![0] as string;
    expect(transcript).toContain("- Next message provider: anthropic / claude-next (team key)");
    expect(transcript).toContain("## AI — fixture-provider / fixture-model (personal key)");
  });

  it("names each answer's copy action uniquely and pluralizes the message count", async () => {
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    typePrompt(host, "First prompt");
    submit(host);
    expect(treeHasText(assistantTree(host), "1 message")).toBe(true);
    expect(treeHasText(assistantTree(host), "1 messages")).toBe(false);
    emit(host, { type: "meta", data: meta });
    emit(host, { type: "delta", data: { text: "First answer" } });
    emit(host, done);
    calls[0].resolve();
    await pump(host);

    typePrompt(host, "Second prompt");
    submit(host);
    emit(host, { type: "meta", data: { ...meta, requestId: "request-2" } });
    emit(host, { type: "delta", data: { text: "Second answer" } });
    emit(host, done);
    calls[1].resolve();
    await pump(host);

    expect(treeHasText(assistantTree(host), "4 messages")).toBe(true);
    expect(named(host, "Copy answer 1")).toBeTruthy();
    expect(named(host, "Copy answer 2")).toBeTruthy();
  });

  it("reports copy and download failures through the existing feedback", async () => {
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: { writeText: vi.fn(async () => { throw new Error("denied"); }) },
    });
    Object.defineProperty(document, "execCommand", { configurable: true, value: () => false });
    vi.spyOn(URL, "createObjectURL").mockImplementation(() => { throw new Error("blob failed"); });

    const host = mount();
    await pump(host);
    await openComplete(host, "Failure paths", "An answer that cannot be copied or downloaded.");

    press(host, "Copy answer 1");
    await pump(host);
    expect(treeHasText(assistantTree(host), "Copy failed")).toBe(true);

    press(host, "Download transcript");
    await pump(host);
    expect(treeHasText(assistantTree(host), "Download failed")).toBe(true);
  });

  it("opens the assistant from the frontend open event", async () => {
    const listeners = new Map<string, () => void>();
    vi.spyOn(window, "addEventListener").mockImplementation(((type: string, listener: () => void) => {
      listeners.set(type, listener);
    }) as typeof window.addEventListener);
    const host = mount();
    await pump(host);
    expect(listeners.get("vmr-ai-open")).toBeTypeOf("function");

    host.act(() => listeners.get("vmr-ai-open")!());
    await pump(host);
    expect(panel(host)).toBeTruthy();
    expect(focused).toContain("ai-composer");

    // The drawer handoff can fire while the panel is already open. The event
    // must still move focus to the composer instead of leaving it on the row.
    focused = [];
    host.act(() => listeners.get("vmr-ai-open")!());
    await pump(host);
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(focused).toContain("ai-composer");
  });

  it("navigates to the AI Assistant settings section from Usage and closes the panel", async () => {
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);

    press(host, "Usage");
    await pump(host);
    expect(fixture.routerPush).toHaveBeenCalledWith("/settings#ai-assistant");
    expect(findNode(assistantTree(host), (element) => element.type === "aside")).toBeNull();
  });

  it("re-scrolls a same-page Usage action through the hash instead of remounting Settings", async () => {
    fixture.path = "/settings";
    (window.location as any).hash = "";
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);

    press(host, "Usage");
    await pump(host);
    expect(fixture.routerPush).not.toHaveBeenCalled();
    expect(String((window.location as any).hash)).toContain("ai-assistant");
    expect(findNode(assistantTree(host), (element) => element.type === "aside")).toBeNull();
  });
});

describe("context preview and deterministic citations", () => {
  type PreviewCall = {
    path: string;
    signal?: AbortSignal;
    resolve: (body: unknown) => void;
    reject: (error: unknown) => void;
  };

  function mockPreviewApi(): PreviewCall[] {
    const pending: PreviewCall[] = [];
    api.mockImplementation(((path: string, init?: RequestInit) => {
      if (path === "/ai/config") return Promise.resolve(fixture.config);
      return new Promise<unknown>((resolve, reject) => {
        pending.push({ path, signal: init?.signal ?? undefined, resolve, reject });
      });
    }) as unknown as typeof fetchApi);
    return pending;
  }

  async function openPanel(host: TestHost): Promise<void> {
    press(host, "Open AI assistant");
    await pump(host);
  }

  async function openDisclosure(host: TestHost): Promise<any> {
    const existing = findNode(assistantTree(host), (element) => element.props["aria-label"] === "Context sent details");
    if (!existing) {
      press(host, "Context sent");
      await pump(host);
    }
    const found = findNode(assistantTree(host), (element) => element.props["aria-label"] === "Context sent details");
    if (!found) throw new Error("The Context sent disclosure did not open");
    return found;
  }

  it("debounces preview reads to pointer changes, fetches only while open, and ignores a stale response", async () => {
    vi.useFakeTimers();
    try {
      const pending = mockPreviewApi();
      fixture.pointer = { owner: "/findings", type: "finding", id: "finding-1", label: "CVE-2026-1234" };
      const host = mount();
      await pump(host);
      expect(pending, "a closed assistant must not poll the preview endpoint").toHaveLength(0);

      await openPanel(host);
      let disclosure = await openDisclosure(host);
      expect(treeHasText(disclosure, "Checking context…")).toBe(true);
      await vi.advanceTimersByTimeAsync(249);
      expect(pending, "the read must be debounced, not issued per render").toHaveLength(0);
      await vi.advanceTimersByTimeAsync(1);
      expect(pending).toHaveLength(1);
      expect(pending[0].path).toBe("/ai/context-preview?type=finding&id=finding-1");

      fixture.pointer = { owner: "/devices", type: "device", id: "device-1", label: "web-01" };
      await pump(host);
      expect(pending[0].signal?.aborted, "a new pointer must abort the superseded preview").toBe(true);
      await vi.advanceTimersByTimeAsync(250);
      expect(pending).toHaveLength(2);
      expect(pending[1].path).toBe("/ai/context-preview?type=device&id=device-1");

      pending[1].resolve({ preview: devicePreview });
      await pump(host, 12);
      disclosure = await openDisclosure(host);
      expect(treeHasText(disclosure, "findings.cveId")).toBe(true);

      pending[0].resolve({ preview: findingPreview });
      await pump(host, 12);
      disclosure = await openDisclosure(host);
      expect(treeHasText(disclosure, "findings.cveId"), "the newer device preview must survive").toBe(true);
      expect(treeHasText(disclosure, "packageName"), "a stale finding preview must not overwrite the device preview").toBe(false);
    } finally {
      vi.useRealTimers();
    }
  });

  it("shows a stale preview as loading, not unavailable, while the next pointer read is pending", async () => {
    vi.useFakeTimers();
    try {
      const pending = mockPreviewApi();
      fixture.pointer = { owner: "/findings", type: "finding", id: "finding-1", label: "CVE-2026-1234" };
      const host = mountSessionManual();
      await pumpManual(host);
      press(host, "Open AI assistant");
      await pumpManual(host);
      await vi.advanceTimersByTimeAsync(250);
      expect(pending).toHaveLength(1);
      pending[0].resolve({ preview: findingPreview });
      await pumpManual(host, 12);

      press(host, "Context sent");
      await pumpManual(host);
      let disclosure = findNode(assistantTree(host), (element) => element.props["aria-label"] === "Context sent details");
      expect(treeHasText(disclosure, "cveId"), "positive control: the resolved preview is painted").toBe(true);

      // The pointer changes outside the hook graph; the reset effect has not
      // run yet. This is the pre-effect paint that used to say "unavailable".
      fixture.pointer = { owner: "/devices", type: "device", id: "device-1", label: "web-01" };
      host.render();
      disclosure = findNode(assistantTree(host), (element) => element.props["aria-label"] === "Context sent details");
      expect(treeHasText(disclosure, "Checking context…"), "a superseded preview is loading, not a failure").toBe(true);
      expect(treeHasText(disclosure, "findings.cveId"), "a stale manifest must not paint under the new pointer").toBe(false);

      host.flushPassiveEffects();
      await vi.advanceTimersByTimeAsync(250);
      expect(pending).toHaveLength(2);
      expect(pending[1].path).toBe("/ai/context-preview?type=device&id=device-1");
      pending[1].resolve({ preview: devicePreview });
      await pumpManual(host, 12);
      disclosure = findNode(assistantTree(host), (element) => element.props["aria-label"] === "Context sent details");
      expect(treeHasText(disclosure, "findings.cveId")).toBe(true);
    } finally {
      vi.useRealTimers();
    }
  });

  it("reads only while open and never polls", async () => {
    vi.useFakeTimers();
    try {
      const pending = mockPreviewApi();
      fixture.pointer = { owner: "/findings", type: "finding", id: "finding-1", label: "CVE-2026-1234" };
      const host = mount();
      await pump(host);
      expect(pending, "a closed assistant must not read the preview endpoint").toHaveLength(0);

      await openPanel(host);
      await vi.advanceTimersByTimeAsync(250);
      expect(pending).toHaveLength(1);
      await vi.advanceTimersByTimeAsync(2_000);
      expect(pending, "an open idle assistant must not poll").toHaveLength(1);

      press(host, "Close AI assistant");
      await pump(host);
      await vi.advanceTimersByTimeAsync(500);
      expect(pending).toHaveLength(1);

      fixture.pointer = { owner: "/devices", type: "device", id: "device-1", label: "web-01" };
      await pump(host);
      await vi.advanceTimersByTimeAsync(500);
      expect(pending, "re-pointing while closed must not read a preview").toHaveLength(1);

      await openPanel(host);
      await vi.advanceTimersByTimeAsync(250);
      expect(pending).toHaveLength(2);
      expect(pending[1].path).toBe("/ai/context-preview?type=device&id=device-1");
    } finally {
      vi.useRealTimers();
    }
  });

  it("shows Checking context… then Preview unavailable without fabricating fields", async () => {
    vi.useFakeTimers();
    try {
      const pending = mockPreviewApi();
      fixture.pointer = { owner: "/findings", type: "finding", id: "finding-1", label: "CVE-2026-1234" };
      const host = mount();
      await pump(host);
      await openPanel(host);
      await vi.advanceTimersByTimeAsync(250);
      expect(pending).toHaveLength(1);

      const disclosure = await openDisclosure(host);
      expect(treeHasText(disclosure, "Checking context…")).toBe(true);

      pending[0].reject(new Error("offline"));
      await pump(host, 12);
      const failed = await openDisclosure(host);
      expect(treeHasText(failed, "Preview unavailable")).toBe(true);
      expect(treeHasText(failed, "Included fields"), "a failed read must not render an empty field list as an answer").toBe(false);
      expect(treeHasText(failed, "packageName")).toBe(false);
      expect(policyText(host, "capsule"), "the capsule falls back to config on failure").toBe("Metadata only");
      expect(policyText(host, "row"), "the policy row falls back to config on failure").toContain("Metadata only");
    } finally {
      vi.useRealTimers();
    }
  });

  it.each([
    ["javascript", "javascript:alert(1)"],
    ["protocol-relative", "//evil.example/findings"],
    ["backslash-smuggled", "/\\evil.example/findings"],
  ])("refuses a manifest whose link href is %s", async (_label, href) => {
    vi.useFakeTimers();
    try {
      const pending = mockPreviewApi();
      fixture.pointer = { owner: "/findings", type: "finding", id: "finding-1", label: "CVE-2026-1234" };
      const host = mount();
      await pump(host);
      await openPanel(host);
      await vi.advanceTimersByTimeAsync(250);
      pending[0].resolve({
        preview: {
          ...findingPreview,
          grounding: [{ kind: "finding", id: "finding-1", label: "Injected", href }],
        },
      });
      await pump(host, 12);
      const disclosure = await openDisclosure(host);
      expect(treeHasText(disclosure, "Preview unavailable")).toBe(true);
      expect(anchorsIn(disclosure).some((anchor) => String(anchor.props.href) === href)).toBe(false);
    } finally {
      vi.useRealTimers();
    }
  });

  it("renders named preview field groups, deterministic links, and the truncation warning", async () => {
    vi.useFakeTimers();
    try {
      const pending = mockPreviewApi();
      fixture.pointer = { owner: "/findings", type: "finding", id: "finding-1", label: "CVE-2026-1234" };
      const host = mount();
      await pump(host);
      await openPanel(host);
      await vi.advanceTimersByTimeAsync(250);
      pending[0].resolve({ preview: { ...findingPreview, truncated: true } });
      await pump(host, 12);

      const disclosure = await openDisclosure(host);
      expect(treeHasText(disclosure, "Included fields (approximate)")).toBe(true);
      expect(treeHasText(disclosure, "Finding fields")).toBe(true);
      expect(treeHasText(disclosure, "Evidence fields")).toBe(true);
      expect(treeHasText(disclosure, "Remediation task fields")).toBe(true);
      for (const field of findingPreview.fields) expect(treeHasText(disclosure, field), field).toBe(true);
      expect(treeHasText(disclosure, "Approximate preview")).toBe(true);
      expect(treeHasText(disclosure, "not exact")).toBe(true);

      const grounding = findNode(disclosure, (element) => element.props["data-ai-grounding"] === "preview");
      expect(grounding, "the preview must render a Grounded in row").toBeTruthy();
      const links = anchorsIn(grounding);
      expect(links.map((anchor) => anchor.props.href)).toEqual(findingPreview.grounding.map((link) => link.href));
      for (const anchor of links) {
        expect(anchor.props.target).toBe("_blank");
        expect(anchor.props.rel).toBe("noreferrer");
      }
    } finally {
      vi.useRealTimers();
    }
  });

  it("groups a device preview under Device fields", async () => {
    vi.useFakeTimers();
    try {
      const pending = mockPreviewApi();
      fixture.pointer = { owner: "/devices", type: "device", id: "device-1", label: "web-01" };
      const host = mount();
      await pump(host);
      await openPanel(host);
      await vi.advanceTimersByTimeAsync(250);
      pending[0].resolve({ preview: devicePreview });
      await pump(host, 12);

      const disclosure = await openDisclosure(host);
      expect(treeHasText(disclosure, "Device fields")).toBe(true);
      expect(treeHasText(disclosure, "findings.cveId")).toBe(true);
      const grounding = findNode(disclosure, (element) => element.props["data-ai-grounding"] === "preview");
      expect(anchorsIn(grounding).map((anchor) => anchor.props.href)).toEqual(["/devices/device-1"]);
    } finally {
      vi.useRealTimers();
    }
  });

  it("builds Grounded in per answer from that answer's server meta and never links model text", async () => {
    const host = mount();
    await pump(host);
    await openPanel(host);
    typePrompt(host, "What grounds this answer?");
    submit(host);
    emit(host, { type: "meta", data: { ...meta, contextPreview: findingPreview } });
    emit(host, {
      type: "delta",
      data: { text: "Read [the report](https://evil.example/report) or https://evil.example/raw for more." },
    });
    emit(host, done);
    calls[0].resolve();
    await pump(host);

    const answer = findNode(assistantTree(host), (element) => element.props["data-message-role"] === "assistant");
    expect(treeHasText(answer, "Read [the report](https://evil.example/report) or https://evil.example/raw for more.")).toBe(true);
    const grounding = findNode(answer, (element) => element.props["data-ai-grounding"] === "answer");
    expect(grounding, "a completed answer must carry its own Grounded in row").toBeTruthy();
    expect(anchorsIn(grounding).map((anchor) => anchor.props.href)).toEqual(findingPreview.grounding.map((link) => link.href));

    expect(
      anchorsIn(assistantTree(host)).some((anchor) => String(anchor.props.href).includes("evil.example")),
      "model text is plain text and must never become a link",
    ).toBe(false);
  });

  it("keeps each answer's citations after the pointer and current preview change", async () => {
    vi.useFakeTimers();
    try {
      const pending = mockPreviewApi();
      fixture.pointer = { owner: "/findings", type: "finding", id: "finding-1", label: "CVE-2026-1234" };
      const host = mount();
      await pump(host);
      await openPanel(host);
      await vi.advanceTimersByTimeAsync(250);
      pending[0].resolve({ preview: findingPreview });
      await pump(host, 12);

      typePrompt(host, "First finding question");
      submit(host);
      emit(host, { type: "meta", data: { ...meta, contextPreview: findingPreview } });
      emit(host, { type: "delta", data: { text: "First answer" } });
      emit(host, done);
      calls[0].resolve();
      await pump(host);

      fixture.pointer = { owner: "/devices", type: "device", id: "device-1", label: "web-01" };
      await pump(host);
      await vi.advanceTimersByTimeAsync(250);
      expect(pending).toHaveLength(2);
      pending[1].resolve({ preview: devicePreview });
      await pump(host, 12);

      typePrompt(host, "Second device question");
      submit(host);
      emit(host, {
        type: "meta",
        data: {
          ...meta,
          model: "device-model",
          context: { type: "device", id: "device-1", label: "web-01" },
          contextPreview: devicePreview,
          requestId: "request-2",
        },
      });
      emit(host, { type: "delta", data: { text: "Second answer" } });
      emit(host, done);
      calls[1].resolve();
      await pump(host);

      const answers: unknown[] = [];
      walk(assistantTree(host), (element) => {
        if (element.props["data-message-role"] === "assistant") answers.push(element);
        return undefined;
      });
      expect(answers).toHaveLength(2);
      const firstGrounding = findNode(answers[0], (element) => element.props["data-ai-grounding"] === "answer");
      const secondGrounding = findNode(answers[1], (element) => element.props["data-ai-grounding"] === "answer");
      expect(anchorsIn(firstGrounding).map((anchor) => anchor.props.href)).toContain("/findings?deviceId=device-1&q=CVE-2026-1234");
      expect(anchorsIn(firstGrounding).map((anchor) => anchor.props.href)).not.toContain("/devices/device-1");
      expect(anchorsIn(secondGrounding).map((anchor) => anchor.props.href)).toEqual(["/devices/device-1"]);
    } finally {
      vi.useRealTimers();
    }
  });

  it("shows no preview fields for context-off and says no record context will be sent", async () => {
    vi.useFakeTimers();
    try {
      const listeners = new Map<string, () => void>();
      vi.spyOn(window, "addEventListener").mockImplementation(((type: string, listener: () => void) => {
        listeners.set(type, listener);
      }) as typeof window.addEventListener);
      const pending = mockPreviewApi();
      fixture.pointer = { owner: "/findings", type: "finding", id: "finding-1", label: "CVE-2026-1234" };
      fixture.config.features.contextEnabled = false;
      const host = mount();
      await pump(host);
      await openPanel(host);
      await vi.advanceTimersByTimeAsync(500);
      expect(pending, "context-off must not read the preview endpoint").toHaveLength(0);

      const disclosure = await openDisclosure(host);
      expect(treeHasText(disclosure, "No record context will be sent")).toBe(true);
      expect(treeHasText(disclosure, "Nothing will be sent"), "context-off suppresses record bytes, not the user's message").toBe(false);
      expect(treeHasText(disclosure, "Included fields")).toBe(false);
      expect(treeHasText(disclosure, "packageName")).toBe(false);

      fixture.config.features.contextEnabled = true;
      listeners.get("vmr-ai-config-change")!();
      await pump(host);
      await vi.advanceTimersByTimeAsync(250);
      expect(pending, "re-enabling context must schedule exactly one preview read").toHaveLength(1);
    } finally {
      vi.useRealTimers();
    }
  });

  it("says no record context will be sent when no pointer is selected", async () => {
    const host = mount();
    await pump(host);
    await openPanel(host);
    const disclosure = await openDisclosure(host);
    expect(treeHasText(disclosure, "No record is selected.")).toBe(true);
    expect(treeHasText(disclosure, "No record context will be sent")).toBe(true);
    expect(treeHasText(disclosure, "Nothing will be sent"), "no pointer suppresses record bytes, not the user's message").toBe(false);
    expect(treeHasText(disclosure, "Included fields")).toBe(false);
  });

  it("honours a server manifest that answers policy off", async () => {
    vi.useFakeTimers();
    try {
      const pending = mockPreviewApi();
      fixture.pointer = { owner: "/findings", type: "finding", id: "finding-1", label: "CVE-2026-1234" };
      const host = mount();
      await pump(host);
      await openPanel(host);
      const loadingDisclosure = await openDisclosure(host);
      expect(treeHasText(loadingDisclosure, "Checking context…")).toBe(true);
      expect(policyText(host, "capsule"), "the capsule falls back to config while loading").toBe("Metadata only");
      expect(policyText(host, "row"), "the policy row falls back to config while loading").toContain("Metadata only");

      await vi.advanceTimersByTimeAsync(250);
      pending[0].resolve({ preview: { ...findingPreview, policy: "off", fields: [], grounding: [] } });
      await pump(host, 12);

      const disclosure = await openDisclosure(host);
      expect(treeHasText(disclosure, "No record context will be sent")).toBe(true);
      expect(treeHasText(disclosure, "Nothing will be sent"), "a server-off manifest suppresses record bytes, not the user's message").toBe(false);
      expect(treeHasText(disclosure, "Included fields")).toBe(false);
      expect(treeHasText(disclosure, "cveId")).toBe(false);
      expect(policyText(host, "capsule"), "the loaded manifest's policy wins over config").toBe("Off");
      expect(policyText(host, "row")).toBe("Off — No record or page context is sent.");
      expect(policyText(host, "composer"), "the composer chip must not contradict a server-off manifest").toBe("Context off");

      const clipboard = vi.fn(async (text: string) => { void text; });
      Object.defineProperty(navigator, "clipboard", { configurable: true, value: { writeText: clipboard } });
      typePrompt(host, "Export the off policy");
      submit(host);
      emit(host, { type: "meta", data: { ...meta, contextPolicy: "off", context: null, contextPreview: { ...findingPreview, policy: "off", fields: [], grounding: [] } } });
      emit(host, { type: "delta", data: { text: "Off answer" } });
      emit(host, done);
      calls[0].resolve();
      await pump(host);
      press(host, "Copy transcript");
      await pump(host);
      const transcript = clipboard.mock.calls.at(-1)![0] as string;
      expect(transcript, "the transcript's next-message line follows the server-off policy").toContain("- Next message context: Finding · CVE-2026-1234 (Off)");
    } finally {
      vi.useRealTimers();
    }
  });

  it("does not check context when no provider is configured", async () => {
    vi.useFakeTimers();
    try {
      const pending = mockPreviewApi();
      fixture.pointer = { owner: "/findings", type: "finding", id: "finding-1", label: "CVE-2026-1234" };
      fixture.config.resolvedProvider = null;
      const host = mount();
      await pump(host);
      await openPanel(host);
      const disclosure = await openDisclosure(host);
      await vi.advanceTimersByTimeAsync(500);

      const settled = await openDisclosure(host);
      expect(pending, "no provider means no preview read").toHaveLength(0);
      expect(treeHasText(settled, "Checking context…"), "a disabled preview must not sit on the loading message").toBe(false);
      expect(treeHasText(settled, "No provider is configured")).toBe(true);
      expect(treeHasText(settled, "nothing will be sent")).toBe(true);
      expect(findNode(settled, (element) => element.props["data-ai-policy"] === "row")).toBeTruthy();
      expect(treeHasText(disclosure, "Checking context…")).toBe(false);
    } finally {
      vi.useRealTimers();
    }
  });

  it.each([
    ["type", devicePreview],
    ["id", { ...findingPreview, pointer: { type: "finding" as const, id: "finding-2" } }],
  ])("treats a manifest for a different pointer %s as unavailable", async (_label, manifest) => {
    vi.useFakeTimers();
    try {
      const pending = mockPreviewApi();
      fixture.pointer = { owner: "/findings", type: "finding", id: "finding-1", label: "CVE-2026-1234" };
      const host = mount();
      await pump(host);
      await openPanel(host);
      await vi.advanceTimersByTimeAsync(250);
      pending[0].resolve({ preview: manifest });
      await pump(host, 12);

      const disclosure = await openDisclosure(host);
      expect(treeHasText(disclosure, "Preview unavailable")).toBe(true);
      expect(treeHasText(disclosure, "Device fields")).toBe(false);
      expect(treeHasText(disclosure, "findings.cveId")).toBe(false);
      expect(treeHasText(disclosure, "packageName")).toBe(false);
      expect(findNode(disclosure, (element) => element.props["data-ai-grounding"] === "preview")).toBeNull();
      expect(policyText(host, "capsule"), "a mismatched manifest must not drive the capsule").toBe("Metadata only");
      expect(policyText(host, "row")).toContain("Metadata only");
    } finally {
      vi.useRealTimers();
    }
  });

  it("includes per-answer Grounded in links in the exported transcript", async () => {
    const clipboard = vi.fn(async (_text: string) => {});
    Object.defineProperty(navigator, "clipboard", { configurable: true, value: { writeText: clipboard } });
    const host = mount();
    await pump(host);
    await openPanel(host);
    typePrompt(host, "Export the citations");
    submit(host);
    emit(host, { type: "meta", data: { ...meta, contextPreview: findingPreview } });
    emit(host, { type: "delta", data: { text: "Grounded answer" } });
    emit(host, done);
    calls[0].resolve();
    await pump(host);

    press(host, "Copy transcript");
    await pump(host);
    const transcript = clipboard.mock.calls.at(-1)![0] as string;
    expect(transcript).toContain(
      "- Grounded in: [Finding: CVE-2026-1234](/findings?deviceId=device-1&q=CVE-2026-1234) · " +
      "[Evidence: trivy evidence](/devices/device-1#evidence) · " +
      "[Task: pkg_update · openssl](/remediations?task=task-1)",
    );
  });

  it("marks per-answer transcript grounding approximate when the turn was truncated", async () => {
    const clipboard = vi.fn(async (text: string) => { void text; });
    Object.defineProperty(navigator, "clipboard", { configurable: true, value: { writeText: clipboard } });
    const host = mount();
    await pump(host);
    await openPanel(host);
    typePrompt(host, "Export the truncated citations");
    submit(host);
    emit(host, { type: "meta", data: { ...meta, contextPreview: { ...findingPreview, truncated: true } } });
    emit(host, { type: "delta", data: { text: "Approximate answer" } });
    emit(host, done);
    calls[0].resolve();
    await pump(host);

    press(host, "Copy transcript");
    await pump(host);
    const transcript = clipboard.mock.calls.at(-1)![0] as string;
    expect(transcript).toContain("[Finding: CVE-2026-1234](/findings?deviceId=device-1&q=CVE-2026-1234)");
    expect(transcript).toContain("(approximate — context was truncated)");
  });
});

describe("conversation history", () => {
  const firstThread = {
    id: "thread-1",
    title: "Saved finding question",
    createdAt: "2026-11-29T10:00:00.000Z",
    updatedAt: "2026-11-29T10:05:00.000Z",
    messageCount: 2,
  };
  const secondThread = {
    id: "thread-2",
    title: "Older device question",
    createdAt: "2026-11-28T10:00:00.000Z",
    updatedAt: "2026-11-28T10:05:00.000Z",
    messageCount: 4,
  };
  const storedThread = {
    ...firstThread,
    truncated: false,
    messages: [
      {
        id: "message-user-1",
        role: "user",
        text: "What grounds this finding?",
        provider: null,
        model: null,
        source: null,
        contextPolicy: null,
        contextType: null,
        contextId: null,
        contextLabel: null,
        usagePrompt: null,
        usageCompletion: null,
        contextPreview: null,
        createdAt: "2026-11-29T10:00:00.000Z",
      },
      {
        id: "message-assistant-1",
        role: "assistant",
        text: "The stored answer.",
        provider: "fixture-provider",
        model: "fixture-model",
        source: "user",
        contextPolicy: "metadata_only",
        contextType: "finding",
        contextId: "finding-1",
        contextLabel: "CVE-2026-1234",
        usagePrompt: 5,
        usageCompletion: 3,
        contextPreview: findingPreview,
        createdAt: "2026-11-29T10:00:01.000Z",
      },
    ],
  };

  function enableHistory(): void {
    fixture.config.features.historyEnabled = true;
  }

  function keepReservedThreadOnEmptyCleanup(): void {
    noContent.mockRejectedValue(Object.assign(new Error("AI thread is not empty"), {
      status: 409,
      code: "CONFLICT",
    }));
  }

  function saveControl(host: TestHost): any {
    const found = findNode(assistantTree(host), (element) =>
      element.type === Switch && element.props["aria-label"] === "Save this conversation",
    );
    if (!found) throw new Error("No Save this conversation switch in the assistant tree");
    return found;
  }

  function saveStateText(host: TestHost): string {
    const found = findNode(assistantTree(host), (element) => element.props["data-ai-save-state"] === "true");
    if (!found) throw new Error("No save-state readout in the assistant tree");
    return nodeText(found).trim();
  }

  function historyView(host: TestHost): any {
    return findNode(assistantTree(host), (element) => element.props["aria-label"] === "Conversation history");
  }

  function mockList(page: unknown): void {
    api.mockImplementation(async (path: string) => {
      if (path === "/ai/config") return fixture.config;
      if (path === "/ai/threads") return page;
      return {};
    });
  }

  it("hides History and save controls when history is disabled and rejects a config without the capability", async () => {
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    expect(panel(host), "positive control: the assistant remains open").toBeTruthy();
    expect(findNode(assistantTree(host), (element) => element.props["aria-label"] === "History")).toBeNull();
    expect(findNode(assistantTree(host), (element) => element.props["aria-label"] === "Save this conversation")).toBeNull();

    delete fixture.config.features.historyEnabled;
    const invalid = mount();
    await pump(invalid);
    expect(treeHasText(assistantTree(invalid), "Open AI assistant"), "a pre-history config is not silently treated as enabled").toBe(false);
  });

  it("loads owner threads with loading state and follows nextCursor pagination", async () => {
    enableHistory();
    let resolveList!: (value: unknown) => void;
    api.mockImplementation(((path: string) => {
      if (path === "/ai/config") return Promise.resolve(fixture.config);
      if (path === "/ai/threads") return new Promise<unknown>((resolve) => { resolveList = resolve; });
      if (path === "/ai/threads?cursor=cursor-1") return Promise.resolve({ threads: [secondThread], nextCursor: null });
      return Promise.resolve({});
    }) as typeof fetchApi);
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    press(host, "History");
    await pump(host);
    expect(treeHasText(historyView(host), "Loading conversations…")).toBe(true);

    resolveList({ threads: [firstThread], nextCursor: "cursor-1" });
    await pump(host);
    expect(treeHasText(historyView(host), firstThread.title)).toBe(true);
    expect(treeHasText(historyView(host), "Only you can see these conversations. Tenant admins cannot browse them.")).toBe(true);
    expect(named(host, `Resume ${firstThread.title}`)).toBeTruthy();
    expect(named(host, "Load more")).toBeTruthy();

    press(host, "Load more");
    await pump(host);
    expect(api.mock.calls.some(([path]) => path === "/ai/threads?cursor=cursor-1")).toBe(true);
    expect(treeHasText(historyView(host), secondThread.title)).toBe(true);
    expect(findNode(assistantTree(host), (element) => nodeText(element).trim() === "Load more")).toBeNull();
  });

  it("shows retryable list errors and a distinct empty state", async () => {
    enableHistory();
    let attempts = 0;
    api.mockImplementation(async (path: string) => {
      if (path === "/ai/config") return fixture.config;
      if (path === "/ai/threads") {
        attempts += 1;
        if (attempts === 1) throw new Error("offline");
        return { threads: [], nextCursor: null };
      }
      return {};
    });
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    press(host, "History");
    await pump(host);
    expect(treeHasText(historyView(host), "Conversation history could not be loaded.")).toBe(true);
    expect(treeHasText(historyView(host), "No saved conversations yet.")).toBe(false);

    press(host, "Retry history");
    await pump(host);
    expect(treeHasText(historyView(host), "No saved conversations yet.")).toBe(true);
    expect(treeHasText(historyView(host), "Conversation history could not be loaded.")).toBe(false);
  });

  it("resumes stored messages and exact citations without sending a historical pointer automatically", async () => {
    enableHistory();
    fixture.pointer = { owner: "/devices/device-1", type: "device", id: "device-1", label: "web-01" };
    api.mockImplementation(async (path: string) => {
      if (path === "/ai/config") return fixture.config;
      if (path === "/ai/threads") return { threads: [firstThread], nextCursor: null };
      if (path === `/ai/threads/${firstThread.id}`) return { thread: storedThread };
      return {};
    });
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    press(host, "History");
    await pump(host);
    press(host, `Resume ${firstThread.title}`);
    await pump(host);

    expect(historyView(host)).toBeNull();
    expect(treeHasText(assistantTree(host), "What grounds this finding?")).toBe(true);
    expect(treeHasText(assistantTree(host), "The stored answer.")).toBe(true);
    const answer = findNode(assistantTree(host), (element) => element.props["data-message-role"] === "assistant");
    const grounding = findNode(answer, (element) => element.props["data-ai-grounding"] === "answer");
    expect(anchorsIn(grounding).map((anchor) => anchor.props.href)).toEqual(findingPreview.grounding.map((link) => link.href));
    expect(findNode(assistantTree(host), (element) => element.props["data-ai-thread-truncation"] === "true")).toBeNull();
    expect(calls, "opening a thread must not generate or replay a prompt").toHaveLength(0);

    typePrompt(host, "Continue on the current page");
    submit(host);
    expect(calls).toHaveLength(1);
    expect(calls[0].body.threadId).toBe(firstThread.id);
    expect(calls[0].body.context).toEqual({ type: "device", id: "device-1" });
    expect(calls[0].body.context).not.toEqual({ type: "finding", id: "finding-1" });
  });

  it("shows the server truncation counts without filtering the returned messages", async () => {
    enableHistory();
    const truncatedThread = {
      ...storedThread,
      messageCount: 5,
      truncated: true,
    };
    api.mockImplementation(async (path: string) => {
      if (path === "/ai/config") return fixture.config;
      if (path === "/ai/threads") return { threads: [firstThread], nextCursor: null };
      if (path === `/ai/threads/${firstThread.id}`) return { thread: truncatedThread };
      return {};
    });
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    press(host, "History");
    await pump(host);
    press(host, `Resume ${firstThread.title}`);
    await pump(host);

    const notice = findNode(assistantTree(host), (element) => element.props["data-ai-thread-truncation"] === "true");
    expect(notice).toBeTruthy();
    expect(nodeText(notice).trim()).toBe("Showing the most recent 2 of 5 messages.");
    expect(findNode(assistantTree(host), (element) => element.props["data-message-role"] === "user")).toBeTruthy();
    expect(findNode(assistantTree(host), (element) => element.props["data-message-role"] === "assistant")).toBeTruthy();

    typePrompt(host, "Follow up on the truncated thread");
    submit(host);
    await pump(host);
    expect(calls[0].body.threadId).toBe(firstThread.id);
    emit(host, { type: "delta", data: { text: "New stored answer" } });
    emit(host, { ...done, data: { ...done.data, persisted: true } });
    calls[0].resolve();
    await pump(host);
    const updated = findNode(assistantTree(host), (element) => element.props["data-ai-thread-truncation"] === "true");
    expect(updated).toBeTruthy();
    expect(nodeText(updated).trim()).toBe("Showing the most recent 4 of 7 messages.");

    press(host, "New chat");
    await pump(host);
    expect(findNode(assistantTree(host), (element) => element.props["data-ai-thread-truncation"] === "true")).toBeNull();
  });

  it("does not show truncation when the returned messages are complete even if the server marks the read truncated", async () => {
    enableHistory();
    api.mockImplementation(async (path: string) => {
      if (path === "/ai/config") return fixture.config;
      if (path === "/ai/threads") return { threads: [firstThread], nextCursor: null };
      if (path === `/ai/threads/${firstThread.id}`) return { thread: { ...storedThread, truncated: true } };
      return {};
    });
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    press(host, "History");
    await pump(host);
    press(host, `Resume ${firstThread.title}`);
    await pump(host);

    expect(treeHasText(assistantTree(host), "The stored answer.")).toBe(true);
    expect(findNode(assistantTree(host), (element) => element.props["data-ai-thread-truncation"] === "true")).toBeNull();
  });

  it("offers Retry on a resumed saved thread that ends with an unanswered user turn", async () => {
    enableHistory();
    const unansweredThread = {
      ...firstThread,
      messageCount: 1,
      truncated: false,
      messages: [{
        id: "message-user-only",
        role: "user",
        text: "Resumed unanswered question",
        provider: null,
        model: null,
        source: null,
        contextPolicy: null,
        contextType: null,
        contextId: null,
        contextLabel: null,
        usagePrompt: null,
        usageCompletion: null,
        contextPreview: null,
        createdAt: "2026-11-29T10:00:00.000Z",
      }],
    };
    api.mockImplementation(async (path: string) => {
      if (path === "/ai/config") return fixture.config;
      if (path === "/ai/threads") return { threads: [firstThread], nextCursor: null };
      if (path === `/ai/threads/${firstThread.id}`) return { thread: unansweredThread };
      return {};
    });
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    press(host, "History");
    await pump(host);
    press(host, `Resume ${firstThread.title}`);
    await pump(host);

    const banner = findNode(assistantTree(host), (element) => element.props["data-ai-unanswered-turn"] === "true");
    expect(banner, "a resumed user-only turn must expose Retry").toBeTruthy();
    expect(treeHasText(banner, "This saved turn has no answer yet.")).toBe(true);
    press(host, "Retry");
    expect(calls).toHaveLength(1);
    expect(calls[0].body).toMatchObject({ threadId: firstThread.id, threadMode: "retry" });
    expect(calls[0].body.message).toBeUndefined();
    expect(calls[0].body.history).toBeUndefined();
  });

  it("keeps terminal saved actions after history is disabled mid-flight", async () => {
    enableHistory();
    keepReservedThreadOnEmptyCleanup();
    const listeners = new Map<string, () => void>();
    vi.spyOn(window, "addEventListener").mockImplementation(((type: string, listener: () => void) => {
      listeners.set(type, listener);
    }) as typeof window.addEventListener);
    api.mockImplementation(async (path: string, init?: RequestInit) => {
      if (path === "/ai/config") return fixture.config;
      if (path === "/ai/threads" && init?.method === "POST") return { thread: { ...firstThread, messageCount: 0, messages: [] } };
      return {};
    });
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    host.act(() => saveControl(host).props.onChange(true));
    typePrompt(host, "Mid-flight terminal error");
    submit(host);
    await pump(host);
    emit(host, { type: "delta", data: { text: "Partial before terminal error" } });

    fixture.config.features.historyEnabled = false;
    listeners.get("vmr-ai-config-change")!();
    await pump(host);
    emit(host, { type: "error", data: { code: "AI_THREAD_TURN_STATE", message: "stale turn" } });
    calls[0].resolve();
    await pump(host);
    fixture.config.features.historyEnabled = true;
    listeners.get("vmr-ai-config-change")!();
    await pump(host);

    expect(findNode(assistantTree(host), (element) =>
      nodeText(element).trim() === "Retry" && typeof element.props.onPress === "function",
    )).toBeNull();
    expect(named(host, "Reopen conversation")).toBeTruthy();
    expect(named(host, "New chat")).toBeTruthy();
    expect(saveStateText(host)).toBe("The saved conversation was not changed.");
  });

  it("keeps an inaccessible or malformed thread out of the transcript", async () => {
    enableHistory();
    api.mockImplementation(async (path: string) => {
      if (path === "/ai/config") return fixture.config;
      if (path === "/ai/threads") return { threads: [firstThread], nextCursor: null };
      if (path === `/ai/threads/${firstThread.id}`) throw Object.assign(new Error("AI thread not found"), { status: 404, code: "NOT_FOUND" });
      return {};
    });
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    press(host, "History");
    await pump(host);
    press(host, `Resume ${firstThread.title}`);
    await pump(host);
    expect(treeHasText(historyView(host), "This conversation could not be opened.")).toBe(true);
    expect(findNode(assistantTree(host), (element) => element.props["data-message-role"] !== undefined)).toBeNull();
    expect(treeHasText(historyView(host), firstThread.title), "positive control: the owner list is still usable").toBe(true);
  });

  it("creates a thread on the first saved send, then sends threadId and reports done.persisted", async () => {
    enableHistory();
    let resolveCreate!: (value: unknown) => void;
    api.mockImplementation(((path: string, init?: RequestInit) => {
      if (path === "/ai/config") return Promise.resolve(fixture.config);
      if (path === "/ai/threads" && init?.method === "POST") {
        return new Promise<unknown>((resolve) => { resolveCreate = resolve; });
      }
      return Promise.resolve({});
    }) as typeof fetchApi);
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    host.act(() => saveControl(host).props.onChange(true));
    typePrompt(host, "Save this first prompt");
    submit(host);
    await pump(host);
    expect(api.mock.calls.some(([path, init]) => path === "/ai/threads" && (init as RequestInit)?.method === "POST" &&
      (init as RequestInit & { json?: unknown }).json && JSON.stringify((init as RequestInit & { json?: unknown }).json).includes("Save this first prompt"))).toBe(true);
    expect(calls, "provider work waits for durable thread creation").toHaveLength(0);

    resolveCreate({ thread: { ...firstThread, title: "Save this first prompt", messageCount: 0, messages: [] } });
    await pump(host);
    expect(calls).toHaveLength(1);
    expect(calls[0].body.threadId).toBe(firstThread.id);
    expect(calls[0].body.message).toBe("Save this first prompt");
    emit(host, { type: "delta", data: { text: "Durable answer" } });
    emit(host, { ...done, data: { ...done.data, persisted: true } });
    calls[0].resolve();
    await pump(host);
    expect(treeHasText(assistantTree(host), "Durable answer")).toBe(true);
    expect(treeHasText(assistantTree(host), "Saved")).toBe(true);
  });

  it("deletes a just-created empty thread after the first saved send fails", async () => {
    enableHistory();
    api.mockImplementation(async (path: string, init?: RequestInit) => {
      if (path === "/ai/config") return fixture.config;
      if (path === "/ai/threads" && init?.method === "POST") return { thread: { ...firstThread, messageCount: 0, messages: [] } };
      if (path === "/ai/threads") return { threads: [], nextCursor: null };
      return {};
    });
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    host.act(() => saveControl(host).props.onChange(true));
    typePrompt(host, "Fail before reservation");
    submit(host);
    await pump(host);
    emit(host, { type: "error", data: { code: "AI_NOT_CONFIGURED", message: "No credential" } });
    calls[0].resolve();
    await pump(host);

    expect(api.mock.calls.filter(([path]) => path === `/ai/threads/${firstThread.id}`)).toHaveLength(0);
    expect(noContent).toHaveBeenCalledWith(`/ai/threads/${firstThread.id}?ifEmpty=1`, { method: "DELETE" });
    expect(treeHasText(assistantTree(host), "No credential")).toBe(true);
    expect(saveControl(host).props.isSelected).toBe(true);
    expect(saveControl(host).props.isDisabled).toBe(false);

    press(host, "History");
    await pump(host);
    expect(treeHasText(historyView(host), "No saved conversations yet.")).toBe(true);
    expect(treeHasText(historyView(host), firstThread.title)).toBe(false);
  });

  it("keeps a just-created thread when the atomic empty delete answers 409", async () => {
    enableHistory();
    noContent.mockRejectedValue(Object.assign(new Error("AI thread is not empty"), {
      status: 409,
      code: "CONFLICT",
    }));
    api.mockImplementation(async (path: string, init?: RequestInit) => {
      if (path === "/ai/config") return fixture.config;
      if (path === "/ai/threads" && init?.method === "POST") return { thread: { ...firstThread, messageCount: 0, messages: [] } };
      if (path === "/ai/threads") return { threads: [firstThread], nextCursor: null };
      return {};
    });
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    host.act(() => saveControl(host).props.onChange(true));
    typePrompt(host, "Fail after reservation");
    submit(host);
    await pump(host);
    emit(host, { type: "error", data: { code: "AI_PROVIDER_UNAVAILABLE", message: "Provider failed" } });
    calls[0].resolve();
    await pump(host);

    expect(noContent).toHaveBeenCalledWith(`/ai/threads/${firstThread.id}?ifEmpty=1`, { method: "DELETE" });
    expect(treeHasText(assistantTree(host), "Provider failed")).toBe(true);
    expect(saveControl(host).props.isSelected).toBe(true);
    expect(saveControl(host).props.isDisabled).toBe(true);
    press(host, "History");
    await pump(host);
    expect(treeHasText(historyView(host), firstThread.title)).toBe(true);
  });

  it("blocks Retry, send, History, and New chat while the empty cleanup is pending, then retries after 204", async () => {
    enableHistory();
    let resolveCleanup!: (value: { ok: true }) => void;
    noContent.mockImplementation(() => new Promise<{ ok: true }>((resolve) => { resolveCleanup = resolve; }));
    let created = 0;
    api.mockImplementation(async (path: string, init?: RequestInit) => {
      if (path === "/ai/config") return fixture.config;
      if (path === "/ai/threads" && init?.method === "POST") {
        created += 1;
        const thread = created === 1 ? firstThread : secondThread;
        return { thread: { ...thread, messageCount: 0, messages: [] } };
      }
      if (path === "/ai/threads") return { threads: [], nextCursor: null };
      return {};
    });
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    host.act(() => saveControl(host).props.onChange(true));
    typePrompt(host, "Blocked while cleaning");
    submit(host);
    await pump(host);
    emit(host, { type: "error", data: { code: "AI_NOT_CONFIGURED", message: "No credential" } });
    calls[0].resolve();
    await pump(host);
    expect(noContent).toHaveBeenCalledWith(`/ai/threads/${firstThread.id}?ifEmpty=1`, { method: "DELETE" });

    const sendButton = () => findNode(assistantTree(host), (element) =>
      element.props["aria-label"] === "Send message",
    );
    expect(named(host, "Retry").props.disabled).toBe(true);
    expect(named(host, "History").props.disabled).toBe(true);
    expect(named(host, "New chat").props.disabled).toBe(true);
    expect(saveControl(host).props.isDisabled).toBe(true);

    const countUsers = (): number => {
      let count = 0;
      walk(assistantTree(host), (element) => {
        if (element.props["data-message-role"] === "user") count += 1;
        return undefined;
      });
      return count;
    };
    const transcriptBefore = countUsers();
    press(host, "Retry");
    await pump(host);
    expect(calls, "a retry must not start while the conditional delete is pending").toHaveLength(1);
    expect(created).toBe(1);
    typePrompt(host, "Blocked new saved send");
    expect(sendButton()?.props.disabled, "a non-empty draft is still locked by the cleanup").toBe(true);
    submit(host);
    await pump(host);
    expect(calls, "a new send must not start while the conditional delete is pending").toHaveLength(1);
    expect(created).toBe(1);
    expect(composer(host).props.value).toBe("Blocked new saved send");
    press(host, "History");
    await pump(host);
    expect(historyView(host)).toBeNull();
    press(host, "New chat");
    await pump(host);
    expect(countUsers(), "New chat must not clear the transcript while cleanup is pending").toBe(transcriptBefore);

    resolveCleanup({ ok: true });
    await pump(host);
    expect(sendButton()?.props.disabled, "the lock releases after 204").toBe(false);
    expect(named(host, "Retry").props.disabled).toBe(false);
    press(host, "Retry");
    await pump(host);
    expect(created, "the retry after 204 must create a new saved thread").toBe(2);
    const retryCall = calls.at(-1)!;
    expect(retryCall.body.message).toBe("Blocked while cleaning");
    expect(retryCall.body.history).toEqual([]);
    expect(retryCall.body.threadId).toBe(secondThread.id);
    expect(retryCall.body.threadMode).toBeUndefined();

    emit(host, { type: "delta", data: { text: "Saved after cleanup" } });
    emit(host, { ...done, data: { ...done.data, persisted: true } });
    retryCall.resolve();
    await pump(host);
    expect(treeHasText(assistantTree(host), "Saved after cleanup")).toBe(true);
    expect(saveStateText(host)).toBe("Saved");
  });

  it("keeps the thread and reuses it for Retry after a 409 cleanup refusal", async () => {
    enableHistory();
    let rejectCleanup!: (error: unknown) => void;
    noContent.mockImplementation(() => new Promise<{ ok: true }>((_resolve, reject) => { rejectCleanup = reject; }));
    let created = 0;
    api.mockImplementation(async (path: string, init?: RequestInit) => {
      if (path === "/ai/config") return fixture.config;
      if (path === "/ai/threads" && init?.method === "POST") {
        created += 1;
        return { thread: { ...firstThread, messageCount: 0, messages: [] } };
      }
      if (path === "/ai/threads") return { threads: [firstThread], nextCursor: null };
      return {};
    });
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    host.act(() => saveControl(host).props.onChange(true));
    typePrompt(host, "Reserved cleanup race");
    submit(host);
    await pump(host);
    emit(host, { type: "error", data: { code: "AI_NOT_CONFIGURED", message: "No credential" } });
    calls[0].resolve();
    await pump(host);
    expect(noContent).toHaveBeenCalledWith(`/ai/threads/${firstThread.id}?ifEmpty=1`, { method: "DELETE" });

    rejectCleanup(Object.assign(new Error("AI thread is not empty"), { status: 409, code: "CONFLICT" }));
    await pump(host);
    expect(treeHasText(assistantTree(host), "No credential")).toBe(true);
    expect(saveControl(host).props.isSelected).toBe(true);
    expect(saveControl(host).props.isDisabled).toBe(true);
    press(host, "History");
    await pump(host);
    expect(treeHasText(historyView(host), firstThread.title)).toBe(true);
    press(host, "Back to conversation");
    await pump(host);

    press(host, "Retry");
    await pump(host);
    expect(created, "409 keeps the existing thread; no new thread is created").toBe(1);
    expect(calls.at(-1)!.body).toMatchObject({ threadId: firstThread.id, threadMode: "retry" });
  });

  it("reopens the kept thread after a 409 cleanup refusal on a terminal turn", async () => {
    enableHistory();
    let rejectCleanup!: (error: unknown) => void;
    noContent.mockImplementation(() => new Promise<{ ok: true }>((_resolve, reject) => { rejectCleanup = reject; }));
    api.mockImplementation(async (path: string, init?: RequestInit) => {
      if (path === "/ai/config") return fixture.config;
      if (path === "/ai/threads" && init?.method === "POST") return { thread: { ...firstThread, messageCount: 0, messages: [] } };
      if (path === "/ai/threads") return { threads: [firstThread], nextCursor: null };
      if (path === `/ai/threads/${firstThread.id}`) return { thread: storedThread };
      return {};
    });
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    host.act(() => saveControl(host).props.onChange(true));
    typePrompt(host, "Terminal cleanup race");
    submit(host);
    await pump(host);
    emit(host, { type: "error", data: { code: "AI_THREAD_TURN_IN_PROGRESS", message: "busy" } });
    calls[0].resolve();
    await pump(host);
    expect(noContent).toHaveBeenCalledWith(`/ai/threads/${firstThread.id}?ifEmpty=1`, { method: "DELETE" });
    const detailReadsBefore = api.mock.calls.filter(([path]) => path === `/ai/threads/${firstThread.id}`).length;

    press(host, "Reopen conversation");
    await pump(host);
    expect(api.mock.calls.filter(([path]) => path === `/ai/threads/${firstThread.id}`), "Reopen must wait for the cleanup verdict").toHaveLength(detailReadsBefore);

    rejectCleanup(Object.assign(new Error("AI thread is not empty"), { status: 409, code: "CONFLICT" }));
    await pump(host);
    press(host, "Reopen conversation");
    await pump(host);
    expect(api.mock.calls.filter(([path]) => path === `/ai/threads/${firstThread.id}`)).toHaveLength(detailReadsBefore + 1);
    expect(treeHasText(assistantTree(host), "The stored answer.")).toBe(true);
    expect(saveStateText(host)).toBe("Saved conversation");
  });

  it("keeps the thread, associations, and chat error after a generic cleanup failure", async () => {
    enableHistory();
    noContent.mockRejectedValue(Object.assign(new Error("cleanup failed"), { status: 500 }));
    api.mockImplementation(async (path: string, init?: RequestInit) => {
      if (path === "/ai/config") return fixture.config;
      if (path === "/ai/threads" && init?.method === "POST") return { thread: { ...firstThread, messageCount: 0, messages: [] } };
      if (path === "/ai/threads") return { threads: [firstThread], nextCursor: null };
      return {};
    });
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    host.act(() => saveControl(host).props.onChange(true));
    typePrompt(host, "Cleanup failure");
    submit(host);
    await pump(host);
    emit(host, { type: "error", data: { code: "AI_PROVIDER_UNAVAILABLE", message: "Provider failed" } });
    calls[0].resolve();
    await pump(host);

    expect(noContent).toHaveBeenCalledWith(`/ai/threads/${firstThread.id}?ifEmpty=1`, { method: "DELETE" });
    expect(treeHasText(assistantTree(host), "Provider failed")).toBe(true);
    expect(saveControl(host).props.isSelected).toBe(true);
    expect(saveControl(host).props.isDisabled).toBe(true);
    press(host, "History");
    await pump(host);
    expect(treeHasText(historyView(host), firstThread.title)).toBe(true);
    press(host, "Back to conversation");
    await pump(host);
    press(host, "Retry");
    await pump(host);
    expect(calls.at(-1)!.body).toMatchObject({ threadId: firstThread.id, threadMode: "retry" });
  });

  it("retries after empty cleanup by creating a saved thread without a duplicate user turn", async () => {
    enableHistory();
    let created = 0;
    api.mockImplementation(async (path: string, init?: RequestInit) => {
      if (path === "/ai/config") return fixture.config;
      if (path === "/ai/threads" && init?.method === "POST") {
        created += 1;
        const thread = created === 1 ? firstThread : secondThread;
        return { thread: { ...thread, messageCount: 0, messages: [] } };
      }
      if (path === "/ai/threads") return { threads: [], nextCursor: null };
      return {};
    });
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    host.act(() => saveControl(host).props.onChange(true));
    typePrompt(host, "Retry this saved question");
    submit(host);
    await pump(host);
    emit(host, { type: "error", data: { code: "AI_NOT_CONFIGURED", message: "No credential" } });
    calls[0].resolve();
    await pump(host);
    expect(noContent).toHaveBeenCalledWith(`/ai/threads/${firstThread.id}?ifEmpty=1`, { method: "DELETE" });

    press(host, "Retry");
    await pump(host);
    expect(created, "the retry must create a new saved thread").toBe(2);
    const retryCall = calls.at(-1)!;
    expect(retryCall.body.message).toBe("Retry this saved question");
    expect(retryCall.body.history).toEqual([]);
    expect(retryCall.body.threadId).toBe(secondThread.id);
    expect(retryCall.body.threadMode).toBeUndefined();
    const users: any[] = [];
    walk(assistantTree(host), (element) => {
      if (element.props["data-message-role"] === "user") users.push(element);
      return undefined;
    });
    expect(users, "the retry must reuse the existing local user turn").toHaveLength(1);

    emit(host, { type: "delta", data: { text: "Saved retry answer" } });
    emit(host, { ...done, data: { ...done.data, persisted: true } });
    retryCall.resolve();
    await pump(host);
    expect(treeHasText(assistantTree(host), "Saved retry answer")).toBe(true);
    expect(saveStateText(host)).toBe("Saved");
  });

  it("never cleans up an existing saved thread after a failed turn", async () => {
    enableHistory();
    api.mockImplementation(async (path: string) => {
      if (path === "/ai/config") return fixture.config;
      if (path === "/ai/threads") return { threads: [firstThread], nextCursor: null };
      if (path === `/ai/threads/${firstThread.id}`) return { thread: storedThread };
      return {};
    });
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    press(host, "History");
    await pump(host);
    press(host, `Resume ${firstThread.title}`);
    await pump(host);
    const detailReadsBefore = api.mock.calls.filter(([path]) => path === `/ai/threads/${firstThread.id}`).length;

    typePrompt(host, "Existing thread failure");
    submit(host);
    await pump(host);
    emit(host, { type: "error", data: { code: "AI_PROVIDER_UNAVAILABLE", message: "Provider failed" } });
    calls[0].resolve();
    await pump(host);

    expect(api.mock.calls.filter(([path]) => path === `/ai/threads/${firstThread.id}`)).toHaveLength(detailReadsBefore);
    expect(noContent).not.toHaveBeenCalled();
    expect(treeHasText(assistantTree(host), "Provider failed")).toBe(true);
    expect(saveControl(host).props.isSelected).toBe(true);
    expect(saveControl(host).props.isDisabled).toBe(true);
  });

  it("keeps the draft and never falls back to memory when thread creation fails", async () => {
    enableHistory();
    api.mockImplementation(async (path: string, init?: RequestInit) => {
      if (path === "/ai/config") return fixture.config;
      if (path === "/ai/threads" && init?.method === "POST") throw new Error("storage unavailable");
      return {};
    });
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    host.act(() => saveControl(host).props.onChange(true));
    typePrompt(host, "Do not lose this draft");
    submit(host);
    await pump(host);
    expect(calls).toHaveLength(0);
    expect(composer(host).props.value).toBe("Do not lose this draft");
    expect(saveControl(host).props.isSelected).toBe(true);
    expect(treeHasText(assistantTree(host), "The conversation could not be saved. Your draft is still here; nothing was sent.")).toBe(true);
  });

  it("shows Not saved from done.persisted=false without erasing the answer", async () => {
    enableHistory();
    api.mockImplementation(async (path: string, init?: RequestInit) => {
      if (path === "/ai/config") return fixture.config;
      if (path === "/ai/threads" && init?.method === "POST") return { thread: { ...firstThread, messageCount: 0, messages: [] } };
      return {};
    });
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    host.act(() => saveControl(host).props.onChange(true));
    typePrompt(host, "Persist this turn");
    submit(host);
    await pump(host);
    emit(host, { type: "delta", data: { text: "Answer retained in this tab" } });
    emit(host, { ...done, data: { ...done.data, persisted: false } });
    calls[0].resolve();
    await pump(host);
    expect(treeHasText(assistantTree(host), "Answer retained in this tab")).toBe(true);
    expect(treeHasText(assistantTree(host), "Not saved")).toBe(true);
    expect(findNode(assistantTree(host), (element) =>
      nodeText(element).trim() === "Regenerate" && typeof element.props.onPress === "function",
    )).toBeNull();
    press(host, "Retry");
    expect(calls).toHaveLength(2);
    expect(calls[1].body).toMatchObject({ threadId: firstThread.id, threadMode: "retry" });
    expect(calls[1].body.message).toBeUndefined();
    expect(calls[1].body.history).toBeUndefined();
  });

  it("offers Retry rather than Regenerate after a saved retry also persists false", async () => {
    enableHistory();
    keepReservedThreadOnEmptyCleanup();
    api.mockImplementation(async (path: string, init?: RequestInit) => {
      if (path === "/ai/config") return fixture.config;
      if (path === "/ai/threads" && init?.method === "POST") return { thread: { ...firstThread, messageCount: 0, messages: [] } };
      return {};
    });
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    host.act(() => saveControl(host).props.onChange(true));
    typePrompt(host, "Retry persists false");
    submit(host);
    await pump(host);
    emit(host, { type: "error", data: { code: "AI_PROVIDER_UNAVAILABLE", message: "Provider unavailable" } });
    calls[0].resolve();
    await pump(host);
    press(host, "Retry");
    emit(host, { type: "delta", data: { text: "Retry answer not saved" } });
    emit(host, { ...done, data: { ...done.data, persisted: false } });
    calls[1].resolve();
    await pump(host);

    expect(findNode(assistantTree(host), (element) =>
      nodeText(element).trim() === "Regenerate" && typeof element.props.onPress === "function",
    )).toBeNull();
    expect(saveStateText(host)).toBe("Not saved — the last answer is only in this tab.");
    press(host, "Retry");
    expect(calls).toHaveLength(3);
    expect(calls[2].body.threadMode).toBe("retry");
  });

  it("keeps the save opt-in across New chat so the next conversation is saved", async () => {
    enableHistory();
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    host.act(() => saveControl(host).props.onChange(true));
    typePrompt(host, "Discard this local draft");
    press(host, "New chat");
    await pump(host);
    expect(composer(host).props.value).toBe("");
    expect(saveControl(host).props.isSelected).toBe(true);
    expect(findNode(assistantTree(host), (element) => element.props["data-message-role"] !== undefined)).toBeNull();
  });

  it("requires delete confirmation and returns an active saved thread to a new local chat", async () => {
    enableHistory();
    let listed = [firstThread];
    noContent.mockImplementation(async () => {
      listed = [];
      return { ok: true };
    });
    api.mockImplementation(async (path: string) => {
      if (path === "/ai/config") return fixture.config;
      if (path === "/ai/threads") return { threads: listed, nextCursor: null };
      if (path === `/ai/threads/${firstThread.id}`) return { thread: { ...storedThread, messageCount: 5, truncated: true } };
      return {};
    });
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    press(host, "History");
    await pump(host);
    press(host, `Resume ${firstThread.title}`);
    await pump(host);
    expect(saveControl(host).props.isSelected).toBe(true);
    expect(findNode(assistantTree(host), (element) => element.props["data-ai-thread-truncation"] === "true")).toBeTruthy();

    press(host, "History");
    await pump(host);
    press(host, `Delete ${firstThread.title}`);
    await pump(host);
    expect(noContent).not.toHaveBeenCalled();
    expect(treeHasText(historyView(host), "Delete this conversation? This cannot be undone.")).toBe(true);
    press(host, "Cancel delete");
    await pump(host);
    expect(noContent).not.toHaveBeenCalled();

    press(host, `Delete ${firstThread.title}`);
    await pump(host);
    press(host, "Confirm delete");
    await pump(host);
    expect(noContent).toHaveBeenCalledWith(`/ai/threads/${firstThread.id}`, { method: "DELETE" });
    expect(treeHasText(assistantTree(host), "The stored answer.")).toBe(false);
    expect(findNode(assistantTree(host), (element) => element.props["data-ai-thread-truncation"] === "true")).toBeNull();
    expect(saveControl(host).props.isSelected).toBe(false);
    press(host, "History");
    await pump(host);
    expect(treeHasText(historyView(host), "No saved conversations yet.")).toBe(true);
  });

  it("cancels a pending resume when the user returns to the conversation", async () => {
    enableHistory();
    let resolveDetail!: (value: unknown) => void;
    api.mockImplementation(((path: string) => {
      if (path === "/ai/config") return Promise.resolve(fixture.config);
      if (path === "/ai/threads") return Promise.resolve({ threads: [firstThread], nextCursor: null });
      if (path === `/ai/threads/${firstThread.id}`) {
        return new Promise<unknown>((resolve) => { resolveDetail = resolve; });
      }
      return Promise.resolve({});
    }) as typeof fetchApi);
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    press(host, "History");
    await pump(host);
    press(host, `Resume ${firstThread.title}`);
    await pump(host);
    press(host, "Back to conversation");
    await pump(host);

    resolveDetail({ thread: storedThread });
    await pump(host);
    expect(findNode(assistantTree(host), (element) => element.props["data-message-role"] !== undefined)).toBeNull();
    expect(treeHasText(assistantTree(host), "The stored answer.")).toBe(false);
    expect(treeHasText(assistantTree(host), "What can you help with?"), "the assistant returns to its empty local state").toBe(true);
  });

  it("New chat cancels a never-resolving resume and never overwrites the new local draft", async () => {
    enableHistory();
    let resolveDetail!: (value: unknown) => void;
    api.mockImplementation(((path: string) => {
      if (path === "/ai/config") return Promise.resolve(fixture.config);
      if (path === "/ai/threads") return Promise.resolve({ threads: [firstThread], nextCursor: null });
      if (path === `/ai/threads/${firstThread.id}`) {
        return new Promise<unknown>((resolve) => { resolveDetail = resolve; });
      }
      return Promise.resolve({});
    }) as typeof fetchApi);
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    typePrompt(host, "Old draft");
    press(host, "History");
    await pump(host);
    press(host, `Resume ${firstThread.title}`);
    await pump(host);
    press(host, "New chat");
    await pump(host);
    expect(composer(host).props.value).toBe("");
    typePrompt(host, "New local draft");

    resolveDetail({ thread: storedThread });
    await pump(host);
    expect(findNode(assistantTree(host), (element) => element.props["data-message-role"] !== undefined)).toBeNull();
    expect(treeHasText(assistantTree(host), "The stored answer.")).toBe(false);
    expect(composer(host).props.value, "a late resume must not clear the new draft").toBe("New local draft");
    expect(saveControl(host).props.isSelected, "no thread may be adopted after leaving History").toBe(false);
    expect(saveControl(host).props.isDisabled).toBe(false);
  });

  it("reopening History cancels a never-resolving resume instead of opening it late", async () => {
    enableHistory();
    let resolveDetail!: (value: unknown) => void;
    api.mockImplementation(((path: string) => {
      if (path === "/ai/config") return Promise.resolve(fixture.config);
      if (path === "/ai/threads") return Promise.resolve({ threads: [firstThread], nextCursor: null });
      if (path === `/ai/threads/${firstThread.id}`) {
        return new Promise<unknown>((resolve) => { resolveDetail = resolve; });
      }
      return Promise.resolve({});
    }) as typeof fetchApi);
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    press(host, "History");
    await pump(host);
    press(host, `Resume ${firstThread.title}`);
    await pump(host);
    press(host, "History");
    await pump(host);

    resolveDetail({ thread: storedThread });
    await pump(host);
    expect(historyView(host), "History must remain the active view").toBeTruthy();
    expect(findNode(assistantTree(host), (element) => element.props["data-message-role"] !== undefined)).toBeNull();
    expect(treeHasText(assistantTree(host), "The stored answer.")).toBe(false);
  });

  it("Usage cancels a never-resolving resume and reopening stays in a local conversation", async () => {
    enableHistory();
    fixture.path = "/settings";
    let resolveDetail!: (value: unknown) => void;
    api.mockImplementation(((path: string) => {
      if (path === "/ai/config") return Promise.resolve(fixture.config);
      if (path === "/ai/threads") return Promise.resolve({ threads: [firstThread], nextCursor: null });
      if (path === `/ai/threads/${firstThread.id}`) {
        return new Promise<unknown>((resolve) => { resolveDetail = resolve; });
      }
      return Promise.resolve({});
    }) as typeof fetchApi);
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    press(host, "History");
    await pump(host);
    press(host, `Resume ${firstThread.title}`);
    await pump(host);
    press(host, "Usage");
    await pump(host);

    resolveDetail({ thread: storedThread });
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    expect(treeHasText(assistantTree(host), "The stored answer.")).toBe(false);
    expect(treeHasText(assistantTree(host), "What can you help with?"), "the panel reopens locally").toBe(true);
    expect(saveControl(host).props.isSelected).toBe(false);
  });

  it("losing assistant visibility cancels a never-resolving resume and reopening stays local", async () => {
    enableHistory();
    const listeners = new Map<string, () => void>();
    vi.spyOn(window, "addEventListener").mockImplementation(((type: string, listener: () => void) => {
      listeners.set(type, listener);
    }) as typeof window.addEventListener);
    let resolveDetail!: (value: unknown) => void;
    api.mockImplementation(((path: string) => {
      if (path === "/ai/config") return Promise.resolve(fixture.config);
      if (path === "/ai/threads") return Promise.resolve({ threads: [firstThread], nextCursor: null });
      if (path === `/ai/threads/${firstThread.id}`) {
        return new Promise<unknown>((resolve) => { resolveDetail = resolve; });
      }
      return Promise.resolve({});
    }) as typeof fetchApi);
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    press(host, "History");
    await pump(host);
    press(host, `Resume ${firstThread.title}`);
    await pump(host);

    fixture.config.features.assistantEnabled = false;
    listeners.get("vmr-ai-config-change")!();
    await pump(host);
    expect(findNode(assistantTree(host), (element) => element.type === "aside")).toBeNull();

    resolveDetail({ thread: storedThread });
    await pump(host);
    fixture.config.features.assistantEnabled = true;
    listeners.get("vmr-ai-config-change")!();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    expect(treeHasText(assistantTree(host), "The stored answer.")).toBe(false);
    expect(treeHasText(assistantTree(host), "What can you help with?")).toBe(true);
    expect(saveControl(host).props.isSelected).toBe(false);
  });

  it("shows Saving while creating a thread, Stop only while streaming, and marks a stopped saved turn not saved", async () => {
    enableHistory();
    let resolveCreate!: (value: unknown) => void;
    api.mockImplementation(((path: string, init?: RequestInit) => {
      if (path === "/ai/config") return Promise.resolve(fixture.config);
      if (path === "/ai/threads" && init?.method === "POST") {
        return new Promise<unknown>((resolve) => { resolveCreate = resolve; });
      }
      return Promise.resolve({});
    }) as typeof fetchApi);
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    host.act(() => saveControl(host).props.onChange(true));
    typePrompt(host, "Stop this saved answer");
    submit(host);
    await pump(host);

    const saving = findNode(assistantTree(host), (element) =>
      nodeText(element).trim() === "Saving…" && element.props.disabled === true,
    );
    expect(saving, "thread creation must show a disabled Saving state").toBeTruthy();
    expect(findNode(assistantTree(host), (element) => nodeText(element).trim() === "Stop")).toBeNull();

    resolveCreate({ thread: { ...firstThread, title: "Stop this saved answer", messageCount: 0, messages: [] } });
    await pump(host);
    emit(host, { type: "delta", data: { text: "Partial saved answer" } });
    expect(named(host, "Stop")).toBeTruthy();
    press(host, "Stop");
    await pump(host);
    expect(treeHasText(assistantTree(host), "Partial saved answer")).toBe(true);
    const stoppedState = findNode(assistantTree(host), (element) => element.props["data-ai-save-state"] === "true");
    expect(nodeText(stoppedState).trim()).toBe("Not saved — the last answer is only in this tab.");
    expect(findNode(assistantTree(host), (element) => nodeText(element).trim() === "Stop")).toBeNull();
    const stoppedRetry = findNode(assistantTree(host), (element) => element.props["data-ai-saved-retry"] === "true");
    expect(stoppedRetry, "a live stopped saved turn must offer Retry without reload").toBeTruthy();
    expect(treeHasText(stoppedRetry, "This saved answer was not saved.")).toBe(true);
    press(host, "Retry");
    expect(calls[1].body).toMatchObject({ threadId: firstThread.id, threadMode: "retry" });
  });

  it("keeps a completed saved turn saved when the assistant hides and reopens", async () => {
    enableHistory();
    const listeners = new Map<string, () => void>();
    vi.spyOn(window, "addEventListener").mockImplementation(((type: string, listener: () => void) => {
      listeners.set(type, listener);
    }) as typeof window.addEventListener);
    api.mockImplementation(async (path: string, init?: RequestInit) => {
      if (path === "/ai/config") return fixture.config;
      if (path === "/ai/threads" && init?.method === "POST") return { thread: { ...firstThread, messageCount: 0, messages: [] } };
      return {};
    });
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    host.act(() => saveControl(host).props.onChange(true));
    typePrompt(host, "Keep this saved after hiding");
    submit(host);
    await pump(host);
    emit(host, { type: "delta", data: { text: "Durably saved answer" } });
    emit(host, { ...done, data: { ...done.data, persisted: true } });
    calls[0].resolve();
    await pump(host);
    expect(saveStateText(host)).toBe("Saved");

    fixture.config.features.assistantEnabled = false;
    listeners.get("vmr-ai-config-change")!();
    await pump(host);
    expect(findNode(assistantTree(host), (element) => element.type === "aside")).toBeNull();

    fixture.config.features.assistantEnabled = true;
    listeners.get("vmr-ai-config-change")!();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    expect(saveStateText(host), "a terminal saved turn must survive the hidden-panel stop").toBe("Saved");
  });

  it("defers clearing the active thread until an in-flight saved turn settles after history disables", async () => {
    enableHistory();
    const listeners = new Map<string, () => void>();
    vi.spyOn(window, "addEventListener").mockImplementation(((type: string, listener: () => void) => {
      listeners.set(type, listener);
    }) as typeof window.addEventListener);
    api.mockImplementation(async (path: string, init?: RequestInit) => {
      if (path === "/ai/config") return fixture.config;
      if (path === "/ai/threads" && init?.method === "POST") return { thread: { ...firstThread, messageCount: 0, messages: [] } };
      return {};
    });
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    host.act(() => saveControl(host).props.onChange(true));
    typePrompt(host, "In flight when history disables");
    submit(host);
    await pump(host);
    emit(host, { type: "delta", data: { text: "Partial mid-flight answer" } });

    fixture.config.features.historyEnabled = false;
    listeners.get("vmr-ai-config-change")!();
    await pump(host);
    fixture.config.features.historyEnabled = true;
    listeners.get("vmr-ai-config-change")!();
    await pump(host);
    expect(saveControl(host).props.isSelected, "the association must survive until settlement").toBe(true);
    expect(saveControl(host).props.isDisabled).toBe(true);

    emit(host, { ...done, data: { ...done.data, persisted: true } });
    calls[0].resolve();
    await pump(host);
    expect(saveControl(host).props.isSelected, "settlement clears the disabled-history association").toBe(false);
    expect(saveControl(host).props.isDisabled).toBe(false);
    expect(saveStateText(host)).toBe("Not saved — this conversation stays in this tab.");

    typePrompt(host, "Fresh local after mid-flight disable");
    submit(host);
    expect(calls).toHaveLength(2);
    expect(calls[1].body.threadId).toBeUndefined();
  });

  it("shows an explicit failed-turn state after a saved partial answer errors", async () => {
    enableHistory();
    keepReservedThreadOnEmptyCleanup();
    api.mockImplementation(async (path: string, init?: RequestInit) => {
      if (path === "/ai/config") return fixture.config;
      if (path === "/ai/threads" && init?.method === "POST") return { thread: { ...firstThread, messageCount: 0, messages: [] } };
      return {};
    });
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    host.act(() => saveControl(host).props.onChange(true));
    typePrompt(host, "Saved partial failure");
    submit(host);
    await pump(host);
    emit(host, { type: "delta", data: { text: "Partial saved answer before failure" } });
    emit(host, { type: "error", data: { code: "AI_PROVIDER_UNAVAILABLE", message: "Provider unavailable" } });
    calls[0].resolve();
    await pump(host);

    expect(treeHasText(assistantTree(host), "Partial saved answer before failure")).toBe(true);
    expect(saveStateText(host)).toBe("Not saved — the last turn failed.");
  });

  it("regenerates a saved turn in place with threadMode and exactly one answer", async () => {
    enableHistory();
    api.mockImplementation(async (path: string, init?: RequestInit) => {
      if (path === "/ai/config") return fixture.config;
      if (path === "/ai/threads" && init?.method === "POST") return { thread: { ...firstThread, messageCount: 0, messages: [] } };
      return {};
    });
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    host.act(() => saveControl(host).props.onChange(true));
    typePrompt(host, "Saved regeneration");
    submit(host);
    await pump(host);
    emit(host, { type: "delta", data: { text: "Old saved answer" } });
    emit(host, { ...done, data: { ...done.data, persisted: true } });
    calls[0].resolve();
    await pump(host);

    press(host, "Regenerate");
    expect(calls).toHaveLength(2);
    expect(calls[1].body).toMatchObject({ threadId: firstThread.id, threadMode: "regenerate" });
    expect(calls[1].body.message).toBeUndefined();
    expect(calls[1].body.history).toBeUndefined();
    emit(host, { type: "delta", data: { text: "New saved answer" } });
    emit(host, { ...done, data: { ...done.data, persisted: true } });
    calls[1].resolve();
    await pump(host);

    const counts = { user: 0, assistant: 0 };
    walk(assistantTree(host), (element) => {
      const role = element.props["data-message-role"];
      if (role === "user") counts.user += 1;
      if (role === "assistant") counts.assistant += 1;
      return undefined;
    });
    expect(counts).toEqual({ user: 1, assistant: 1 });
    expect(treeHasText(assistantTree(host), "Old saved answer")).toBe(false);
    expect(treeHasText(assistantTree(host), "New saved answer")).toBe(true);
  });

  it("restores the saved answer and manifest when regenerate persistence fails", async () => {
    enableHistory();
    api.mockImplementation(async (path: string, init?: RequestInit) => {
      if (path === "/ai/config") return fixture.config;
      if (path === "/ai/threads" && init?.method === "POST") return { thread: { ...firstThread, messageCount: 0, messages: [] } };
      return {};
    });
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    host.act(() => saveControl(host).props.onChange(true));
    typePrompt(host, "Regenerate then fail persistence");
    submit(host);
    await pump(host);
    emit(host, { type: "meta", data: { ...meta, contextPreview: findingPreview } });
    emit(host, { type: "delta", data: { text: "Old saved answer" } });
    emit(host, { ...done, data: { ...done.data, persisted: true } });
    calls[0].resolve();
    await pump(host);

    press(host, "Regenerate");
    emit(host, { type: "delta", data: { text: "New answer not saved" } });
    emit(host, { ...done, data: { ...done.data, persisted: false } });
    calls[1].resolve();
    await pump(host);

    expect(treeHasText(assistantTree(host), "Old saved answer")).toBe(true);
    expect(findNode(assistantTree(host), (element) =>
      element.props["data-message-role"] === "assistant" && nodeText(element).includes("New answer not saved"),
    )).toBeNull();
    expect(saveStateText(host)).toBe("Saved");
    expect(treeHasText(assistantTree(host), "New answer not saved; previous answer kept.")).toBe(true);
    const notice = findNode(assistantTree(host), (element) => element.props["data-ai-save-notice"] === "true");
    expect(notice?.props.role).toBe("status");
    expect(notice?.props["aria-live"]).toBe("polite");
    const answer = findNode(assistantTree(host), (element) => element.props["data-message-role"] === "assistant");
    const grounding = findNode(answer, (element) => element.props["data-ai-grounding"] === "answer");
    expect(anchorsIn(grounding).map((anchor) => anchor.props.href)).toEqual(findingPreview.grounding.map((link) => link.href));
    expect(named(host, "Regenerate")).toBeTruthy();
  });

  it("retries a failed saved turn with threadMode and exactly one user plus one answer", async () => {
    enableHistory();
    keepReservedThreadOnEmptyCleanup();
    api.mockImplementation(async (path: string, init?: RequestInit) => {
      if (path === "/ai/config") return fixture.config;
      if (path === "/ai/threads" && init?.method === "POST") return { thread: { ...firstThread, messageCount: 0, messages: [] } };
      return {};
    });
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    host.act(() => saveControl(host).props.onChange(true));
    typePrompt(host, "Saved retry");
    submit(host);
    await pump(host);
    emit(host, { type: "delta", data: { text: "Old failed partial" } });
    emit(host, { type: "error", data: { code: "AI_PROVIDER_UNAVAILABLE", message: "Provider unavailable" } });
    calls[0].resolve();
    await pump(host);

    press(host, "Retry");
    expect(calls).toHaveLength(2);
    expect(calls[1].body).toMatchObject({ threadId: firstThread.id, threadMode: "retry" });
    expect(calls[1].body.message).toBeUndefined();
    expect(calls[1].body.history).toBeUndefined();
    emit(host, { type: "delta", data: { text: "Recovered saved answer" } });
    emit(host, { ...done, data: { ...done.data, persisted: true } });
    calls[1].resolve();
    await pump(host);

    const counts = { user: 0, assistant: 0 };
    walk(assistantTree(host), (element) => {
      const role = element.props["data-message-role"];
      if (role === "user") counts.user += 1;
      if (role === "assistant") counts.assistant += 1;
      return undefined;
    });
    expect(counts).toEqual({ user: 1, assistant: 1 });
    expect(treeHasText(assistantTree(host), "Old failed partial")).toBe(false);
    expect(treeHasText(assistantTree(host), "Recovered saved answer")).toBe(true);
    expect(saveStateText(host)).toBe("Saved");
  });

  it.each([
    ["AI_THREAD_TURN_IN_PROGRESS", "A turn is already in progress for this saved conversation."],
    ["AI_THREAD_TURN_STATE", "That saved turn can no longer be retried."],
    ["AI_THREAD_LIMIT", "This saved conversation has reached its 500-message limit."],
  ])("maps saved-thread error %s to clear copy", async (code, expected) => {
    enableHistory();
    keepReservedThreadOnEmptyCleanup();
    api.mockImplementation(async (path: string, init?: RequestInit) => {
      if (path === "/ai/config") return fixture.config;
      if (path === "/ai/threads" && init?.method === "POST") return { thread: { ...firstThread, messageCount: 0, messages: [] } };
      return {};
    });
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    host.act(() => saveControl(host).props.onChange(true));
    typePrompt(host, "Saved error mapping");
    submit(host);
    await pump(host);
    emit(host, { type: "error", data: { code, message: "raw server copy" } });
    calls[0].resolve();
    await pump(host);

    const alert = findNode(assistantTree(host), (element) => element.props.role === "alert");
    expect(treeHasText(alert, expected)).toBe(true);
    expect(findNode(assistantTree(host), (element) =>
      nodeText(element).trim() === "Retry" && typeof element.props.onPress === "function",
    )).toBeNull();
    expect(named(host, "Reopen conversation")).toBeTruthy();
    expect(named(host, "New chat")).toBeTruthy();
    expect(saveStateText(host)).toBe("The saved conversation was not changed.");
  });

  it("reserves the retry-refused sentence for a saved mode retry", async () => {
    enableHistory();
    keepReservedThreadOnEmptyCleanup();
    api.mockImplementation(async (path: string, init?: RequestInit) => {
      if (path === "/ai/config") return fixture.config;
      if (path === "/ai/threads" && init?.method === "POST") return { thread: { ...firstThread, messageCount: 0, messages: [] } };
      return {};
    });
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    host.act(() => saveControl(host).props.onChange(true));
    typePrompt(host, "Saved retry refusal");
    submit(host);
    await pump(host);
    emit(host, { type: "error", data: { code: "AI_PROVIDER_UNAVAILABLE", message: "Provider unavailable" } });
    calls[0].resolve();
    await pump(host);

    press(host, "Retry");
    expect(calls[1].body).toMatchObject({ threadId: firstThread.id, threadMode: "retry" });
    emit(host, { type: "error", data: { code: "AI_THREAD_TURN_IN_PROGRESS", message: "busy" } });
    calls[1].resolve();
    await pump(host);
    expect(saveStateText(host)).toBe("Retry was refused — the saved conversation was not changed.");
  });

  it("keeps in-progress and ceiling saved-thread copy distinct", () => {
    const inProgress = savedThreadErrorMessage({ code: "AI_THREAD_TURN_IN_PROGRESS", message: "raw" }, true);
    const ceiling = savedThreadErrorMessage({ code: "AI_THREAD_LIMIT", message: "raw" }, true);
    expect(inProgress).toBe("A turn is already in progress for this saved conversation.");
    expect(ceiling).toBe("This saved conversation has reached its 500-message limit.");
    expect(inProgress).not.toBe(ceiling);
  });

  it("does not relabel a lost-reservation CONFLICT as the ceiling and keeps Retry available", async () => {
    enableHistory();
    api.mockImplementation(async (path: string, init?: RequestInit) => {
      if (path === "/ai/config") return fixture.config;
      if (path === "/ai/threads" && init?.method === "POST") return { thread: { ...firstThread, messageCount: 0, messages: [] } };
      return {};
    });
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    host.act(() => saveControl(host).props.onChange(true));
    typePrompt(host, "Lost reservation conflict");
    submit(host);
    await pump(host);
    emit(host, {
      type: "error",
      data: { code: "CONFLICT", message: "AI thread assistant reservation is no longer pending" },
    });
    calls[0].resolve();
    await pump(host);

    const alert = findNode(assistantTree(host), (element) => element.props.role === "alert");
    expect(treeHasText(alert, "AI thread assistant reservation is no longer pending")).toBe(true);
    expect(treeHasText(alert, "500-message limit")).toBe(false);
    expect(named(host, "Retry")).toBeTruthy();
    expect(findNode(assistantTree(host), (element) => nodeText(element).trim() === "Reopen conversation")).toBeNull();
  });

  it("Reopen conversation resyncs a terminal saved-thread error from owner detail", async () => {
    enableHistory();
    keepReservedThreadOnEmptyCleanup();
    api.mockImplementation(async (path: string, init?: RequestInit) => {
      if (path === "/ai/config") return fixture.config;
      if (path === "/ai/threads" && init?.method === "POST") return { thread: { ...firstThread, messageCount: 0, messages: [] } };
      if (path === `/ai/threads/${firstThread.id}`) return { thread: storedThread };
      return {};
    });
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    host.act(() => saveControl(host).props.onChange(true));
    typePrompt(host, "Resync saved thread");
    submit(host);
    await pump(host);
    emit(host, { type: "error", data: { code: "AI_THREAD_TURN_IN_PROGRESS", message: "busy" } });
    calls[0].resolve();
    await pump(host);

    api.mockClear();
    press(host, "Reopen conversation");
    await pump(host);
    expect(api.mock.calls.filter(([path]) => path === `/ai/threads/${firstThread.id}`)).toHaveLength(1);
    expect(treeHasText(assistantTree(host), "The stored answer.")).toBe(true);
    expect(saveStateText(host)).toBe("Saved conversation");
  });

  it("surfaces Reopen conversation failure inside the terminal error card", async () => {
    enableHistory();
    keepReservedThreadOnEmptyCleanup();
    api.mockImplementation(async (path: string, init?: RequestInit) => {
      if (path === "/ai/config") return fixture.config;
      if (path === "/ai/threads" && init?.method === "POST") return { thread: { ...firstThread, messageCount: 0, messages: [] } };
      if (path === `/ai/threads/${firstThread.id}`) throw Object.assign(new Error("detail failed"), { status: 503 });
      return {};
    });
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    host.act(() => saveControl(host).props.onChange(true));
    typePrompt(host, "Reopen failure");
    submit(host);
    await pump(host);
    emit(host, { type: "error", data: { code: "AI_THREAD_TURN_IN_PROGRESS", message: "busy" } });
    calls[0].resolve();
    await pump(host);

    press(host, "Reopen conversation");
    await pump(host);
    const alert = findNode(assistantTree(host), (element) => element.props.role === "alert");
    expect(treeHasText(alert, "This conversation could not be opened.")).toBe(true);
    expect(named(host, "Reopen conversation")).toBeTruthy();
    expect(named(host, "New chat")).toBeTruthy();
  });

  it("New chat exits a terminal saved-thread error into a fresh conversation while preserving opt-in", async () => {
    enableHistory();
    keepReservedThreadOnEmptyCleanup();
    api.mockImplementation(async (path: string, init?: RequestInit) => {
      if (path === "/ai/config") return fixture.config;
      if (path === "/ai/threads" && init?.method === "POST") return { thread: { ...firstThread, messageCount: 0, messages: [] } };
      return {};
    });
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    host.act(() => saveControl(host).props.onChange(true));
    typePrompt(host, "Leave this saved error");
    submit(host);
    await pump(host);
    emit(host, { type: "error", data: { code: "AI_THREAD_TURN_STATE", message: "stale" } });
    calls[0].resolve();
    await pump(host);

    press(host, "New chat");
    await pump(host);
    expect(findNode(assistantTree(host), (element) => element.props["data-message-role"] !== undefined)).toBeNull();
    expect(saveControl(host).props.isSelected).toBe(true);
    expect(saveControl(host).props.isDisabled).toBe(false);
    expect(treeHasText(assistantTree(host), "What can you help with?")).toBe(true);
  });

  it("clears the active saved thread when history is disabled and starts fresh after re-enable", async () => {
    enableHistory();
    const listeners = new Map<string, () => void>();
    vi.spyOn(window, "addEventListener").mockImplementation(((type: string, listener: () => void) => {
      listeners.set(type, listener);
    }) as typeof window.addEventListener);
    api.mockImplementation(async (path: string, init?: RequestInit) => {
      if (path === "/ai/config") return fixture.config;
      if (path === "/ai/threads" && init?.method === "POST") return { thread: { ...firstThread, messageCount: 0, messages: [] } };
      return {};
    });
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    host.act(() => saveControl(host).props.onChange(true));
    typePrompt(host, "Saved before disable");
    submit(host);
    await pump(host);
    emit(host, { type: "delta", data: { text: "Saved answer" } });
    emit(host, { ...done, data: { ...done.data, persisted: true } });
    calls[0].resolve();
    await pump(host);
    expect(treeHasText(assistantTree(host), "Saved")).toBe(true);

    fixture.config.features.historyEnabled = false;
    listeners.get("vmr-ai-config-change")!();
    await pump(host);
    expect(findNode(assistantTree(host), (element) => element.type === Switch && element.props["aria-label"] === "Save this conversation")).toBeNull();

    fixture.config.features.historyEnabled = true;
    listeners.get("vmr-ai-config-change")!();
    await pump(host);
    const restored = saveControl(host);
    expect(restored.props.isSelected, "the old thread association must be gone").toBe(false);
    expect(restored.props.isDisabled).toBe(false);
    expect(treeHasText(assistantTree(host), "Not saved — this conversation stays in this tab.")).toBe(true);

    typePrompt(host, "Fresh local after re-enable");
    submit(host);
    expect(calls).toHaveLength(2);
    expect(calls[1].body.threadId).toBeUndefined();
    expect(calls[1].body.message).toBe("Fresh local after re-enable");
  });

  it("clears a retained saved error before a new local send and never retries the old thread", async () => {
    enableHistory();
    keepReservedThreadOnEmptyCleanup();
    const listeners = new Map<string, () => void>();
    vi.spyOn(window, "addEventListener").mockImplementation(((type: string, listener: () => void) => {
      listeners.set(type, listener);
    }) as typeof window.addEventListener);
    api.mockImplementation(async (path: string, init?: RequestInit) => {
      if (path === "/ai/config") return fixture.config;
      if (path === "/ai/threads" && init?.method === "POST") return { thread: { ...firstThread, messageCount: 0, messages: [] } };
      return {};
    });
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    host.act(() => saveControl(host).props.onChange(true));
    typePrompt(host, "Saved terminal error before local");
    submit(host);
    await pump(host);
    emit(host, { type: "error", data: { code: "AI_THREAD_TURN_STATE", message: "stale saved turn" } });
    calls[0].resolve();
    await pump(host);
    expect(named(host, "Reopen conversation")).toBeTruthy();

    fixture.config.features.historyEnabled = false;
    listeners.get("vmr-ai-config-change")!();
    await pump(host);
    fixture.config.features.historyEnabled = true;
    listeners.get("vmr-ai-config-change")!();
    await pump(host);

    typePrompt(host, "Fresh local after saved error");
    submit(host);
    await pump(host);
    expect(calls).toHaveLength(2);
    expect(calls[1].body.threadId).toBeUndefined();
    expect(calls[1].body.threadMode).toBeUndefined();
    expect(saveStateText(host), "a local send must not inherit the retained saved error").toBe("Not saved — this conversation stays in this tab.");

    emit(host, { type: "error", data: { code: "AI_PROVIDER_UNAVAILABLE", message: "Local provider failed" } });
    calls[1].resolve();
    await pump(host);
    expect(findNode(assistantTree(host), (element) => nodeText(element).trim() === "Reopen conversation")).toBeNull();
    press(host, "Retry");
    expect(calls).toHaveLength(3);
    expect(calls[2].body.threadId).toBeUndefined();
    expect(calls[2].body.threadMode).toBeUndefined();
    expect(calls[2].body.message).toBe("Fresh local after saved error");
  });

  it("shows a delete failure without removing the thread or changing the active transcript", async () => {
    enableHistory();
    noContent.mockRejectedValue(Object.assign(new Error("delete failed"), { status: 503 }));
    api.mockImplementation(async (path: string) => {
      if (path === "/ai/config") return fixture.config;
      if (path === "/ai/threads") return { threads: [firstThread], nextCursor: null };
      if (path === `/ai/threads/${firstThread.id}`) return { thread: storedThread };
      return {};
    });
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    press(host, "History");
    await pump(host);
    press(host, "Resume " + firstThread.title);
    await pump(host);
    press(host, "History");
    await pump(host);
    press(host, `Delete ${firstThread.title}`);
    await pump(host);
    press(host, "Confirm delete");
    await pump(host);

    expect(treeHasText(historyView(host), "This conversation could not be deleted. Try again.")).toBe(true);
    expect(treeHasText(historyView(host), firstThread.title), "the failed delete must leave the row").toBe(true);
    press(host, "Back to conversation");
    await pump(host);
    expect(treeHasText(assistantTree(host), "The stored answer."), "the active transcript is untouched").toBe(true);
  });

  it("deleting a non-active thread keeps the active transcript and its association", async () => {
    enableHistory();
    let listed = [firstThread, secondThread];
    noContent.mockImplementation(async () => {
      listed = [firstThread];
      return { ok: true };
    });
    api.mockImplementation(async (path: string) => {
      if (path === "/ai/config") return fixture.config;
      if (path === "/ai/threads") return { threads: listed, nextCursor: null };
      if (path === `/ai/threads/${firstThread.id}`) return { thread: storedThread };
      return {};
    });
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    press(host, "History");
    await pump(host);
    press(host, `Resume ${firstThread.title}`);
    await pump(host);
    press(host, "History");
    await pump(host);
    press(host, `Delete ${secondThread.title}`);
    await pump(host);
    press(host, "Confirm delete");
    await pump(host);
    expect(treeHasText(historyView(host), secondThread.title)).toBe(false);

    press(host, "Back to conversation");
    await pump(host);
    expect(treeHasText(assistantTree(host), "The stored answer.")).toBe(true);
    expect(saveControl(host).props.isSelected).toBe(true);
    expect(saveControl(host).props.isDisabled).toBe(true);
  });

  it("reloads the first page after deletion so a deleted pagination cursor is never reused", async () => {
    enableHistory();
    let listCalls = 0;
    let listed = [firstThread, secondThread];
    noContent.mockImplementation(async () => {
      listed = [firstThread];
      return { ok: true };
    });
    api.mockImplementation(async (path: string) => {
      if (path === "/ai/config") return fixture.config;
      if (path === "/ai/threads") {
        listCalls += 1;
        return listCalls === 1
          ? { threads: listed, nextCursor: secondThread.id }
          : { threads: listed, nextCursor: null };
      }
      return {};
    });
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    press(host, "History");
    await pump(host);
    expect(named(host, "Load more")).toBeTruthy();

    press(host, `Delete ${secondThread.title}`);
    await pump(host);
    press(host, "Confirm delete");
    await pump(host);
    expect(noContent).toHaveBeenCalledWith(`/ai/threads/${secondThread.id}`, { method: "DELETE" });
    expect(listCalls, "deletion refreshes the first page and recomputes nextCursor").toBe(2);
    expect(treeHasText(historyView(host), firstThread.title)).toBe(true);
    expect(treeHasText(historyView(host), secondThread.title)).toBe(false);
    expect(findNode(assistantTree(host), (element) => nodeText(element).trim() === "Load more")).toBeNull();
  });

  it("opens mobile History with a named back control and keeps controls in the modal focus order", async () => {
    enableHistory();
    fixture.mediaMatches = true;
    mockList({ threads: [firstThread], nextCursor: null });
    const host = mount();
    await pump(host);
    press(host, "Open AI assistant");
    await pump(host);
    press(host, "History");
    await pump(host);
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(panel(host).props["aria-modal"]).toBe("true");
    expect(named(host, "Back to conversation")).toBeTruthy();
    expect(focused).toContain("ai-history-back");
    const stops = tabOrder(historyView(host), new Set([UiButton, "button", Switch]));
    expect(stops.length).toBeGreaterThan(1);
    expect(stops.every((stop) => accessibleName(stop.el).length > 0)).toBe(true);
  });
});
