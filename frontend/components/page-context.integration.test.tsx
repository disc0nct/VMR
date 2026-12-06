import { useState } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createHookHost, installDomStub, nodeText } from "../lib/hook-host";
import type { AiConfig } from "../lib/ai-types";

const observed = vi.hoisted(() => ({
  actions: [] as Array<{ id: string; label: string }>,
  pointer: null as null | { owner: string; type: "finding" | "device" | "page"; id: string; label?: string },
  close: null as null | (() => void),
}));

vi.mock("next/navigation", () => ({
  usePathname: () => "/findings",
  useRouter: () => ({ push: vi.fn(), replace: vi.fn(), prefetch: vi.fn() }),
}));
vi.mock("./auth", () => ({
  useAuth: () => ({ user: { id: "user-1", email: "analyst@vmr.local", role: "Analyst" }, loaded: true }),
  AuthProvider: ({ children }: any) => children,
  getToken: () => "test-token",
  authHeaders: () => ({}),
  notifyAuthChange: () => {},
}));
vi.mock("./api", async () => {
  const actual = await vi.importActual<any>("./api");
  return { ...actual, fetchApi: vi.fn() };
});
vi.mock("../lib/ai-stream", () => ({ streamAiChat: vi.fn(), streamAiTest: vi.fn() }));

import { fetchApi } from "./api";
import { AiAssistantSession } from "./ai-assistant";
import {
  PageContextProvider,
  PageContextRegistry,
  useAiActionRegistry,
  usePageContext,
  useRegisterAiActions,
  useSetAiActionChipsEnabled,
  useSetPageContext,
} from "./page-context";

const api = vi.mocked(fetchApi);
const hosts: Array<{ unmount(): void }> = [];
const TEST_USER = { id: "user-1", email: "analyst@vmr.local", role: "Analyst" };

const config: AiConfig = {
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

function ActionPublisher() {
  useSetPageContext({ type: "finding", id: "f-1", label: "CVE-2026-1234" });
  useRegisterAiActions("/findings", [{ id: "finding-evidence", label: "View evidence" }], {
    "finding-evidence": () => {},
  });
  observed.pointer = usePageContext();
  observed.actions = useAiActionRegistry().actions;
  return <div data-testid="published-actions">{observed.actions.map((action) => action.label).join(",")}</div>;
}

function ConfigHarness() {
  return (
    <PageContextProvider>
      <AiAssistantSession user={TEST_USER} />
      <ActionPublisher />
    </PageContextProvider>
  );
}

function CleanupPublisher() {
  const [open, setOpen] = useState(true);
  observed.close = () => setOpen(false);
  useSetAiActionChipsEnabled(true);
  useSetPageContext(open ? { type: "finding", id: "f-1", label: "CVE-2026-1234" } : null);
  useRegisterAiActions("/findings", open ? [{ id: "finding-evidence", label: "View evidence" }] : [], {
    "finding-evidence": () => {},
  });
  observed.pointer = usePageContext();
  observed.actions = useAiActionRegistry().actions;
  return <button onClick={() => setOpen(false)}>Close fixture</button>;
}

function CleanupHarness() {
  return (
    <PageContextProvider>
      <CleanupPublisher />
    </PageContextProvider>
  );
}

function PageOnlyProbe() {
  observed.pointer = usePageContext();
  return <div data-testid="page-only-probe">probe</div>;
}

function PageOnlyHarness() {
  return (
    <PageContextProvider>
      <PageOnlyProbe />
    </PageContextProvider>
  );
}

async function pump(host: { render(): unknown }, rounds = 3): Promise<void> {
  for (let index = 0; index < rounds; index++) {
    for (let microtask = 0; microtask < 24; microtask++) await Promise.resolve();
    host.render();
  }
}

beforeEach(() => {
  installDomStub();
  observed.actions = [];
  observed.pointer = null;
  observed.close = null;
  api.mockReset();
});

afterEach(() => {
  for (const host of hosts.splice(0)) host.unmount();
  vi.restoreAllMocks();
});

describe("real PageContextProvider config gating", () => {
  it("registers and renders no actions before a deferred validated config resolves", async () => {
    let resolveConfig!: (value: AiConfig) => void;
    api.mockImplementation(() => new Promise<AiConfig>((resolve) => { resolveConfig = resolve; }));
    const setActions = vi.spyOn(PageContextRegistry.prototype, "setActions");
    const host = createHookHost(ConfigHarness, {}, { seams: [PageContextProvider, AiAssistantSession, ActionPublisher] });
    hosts.push(host);
    host.render();

    expect(setActions, "the real registry must receive no action registration before /ai/config resolves").not.toHaveBeenCalled();
    expect(observed.actions).toEqual([]);
    expect(host.seamTree(ActionPublisher), "positive control: the real publisher seam must render while chips are disabled").toBeTruthy();
    expect(nodeText(host.seamTree(ActionPublisher))).toBe("");
    expect(host.seamTree(AiAssistantSession)).toBeNull();

    resolveConfig(config);
    await pump(host);

    expect(setActions).toHaveBeenCalled();
    expect(setActions).toHaveBeenLastCalledWith("/findings", [{ id: "finding-evidence", label: "View evidence" }], expect.any(Object));
    expect(observed.actions).toEqual([{ id: "finding-evidence", label: "View evidence" }]);
    expect(nodeText(host.seamTree(ActionPublisher))).toContain("View evidence");
  });

  it("keeps actions unregistered and unrendered when validated config loading rejects", async () => {
    api.mockRejectedValue(new Error("offline"));
    const setActions = vi.spyOn(PageContextRegistry.prototype, "setActions");
    const host = createHookHost(ConfigHarness, {}, { seams: [PageContextProvider, AiAssistantSession, ActionPublisher] });
    hosts.push(host);
    host.render();
    await pump(host);

    expect(setActions).not.toHaveBeenCalled();
    expect(observed.actions).toEqual([]);
    expect(host.seamTree(ActionPublisher), "positive control: the real publisher seam must render after config failure").toBeTruthy();
    expect(nodeText(host.seamTree(ActionPublisher))).toBe("");
    expect(host.seamTree(AiAssistantSession)).toBeNull();
  });

  it("clears pointer and actions in layout effects before passive effects can drain", async () => {
    const setPointer = vi.spyOn(PageContextRegistry.prototype, "setPointer");
    const host = createHookHost(CleanupHarness, {}, {
      seams: [PageContextProvider, CleanupPublisher],
      manualPassiveEffects: true,
    });
    hosts.push(host);
    host.render();
    host.flushPassiveEffects();

    const registry = setPointer.mock.instances.at(-1) as PageContextRegistry | undefined;
    expect(registry, "positive control: the real provider registry must have published the open fixture").toBeTruthy();
    expect(registry!.getSnapshot().pointer?.id).toBe("f-1");
    expect(registry!.getSnapshot().actions).toEqual([{ id: "finding-evidence", label: "View evidence" }]);

    expect(observed.close).toBeTypeOf("function");
    host.act(() => observed.close!());

    // No flushPassiveEffects() here: layout cleanup must already have mutated
    // the real registry before a passive effect could run. The record pointer
    // is gone; the pathname-derived page fallback is what remains.
    expect(registry!.getSnapshot().pointer).toEqual({
      owner: "/findings", type: "page", id: "/findings", label: "Findings",
    });
    expect(registry!.getSnapshot().actions).toEqual([]);
  });

  it("derives a page pointer from the pathname when no record publisher exists", async () => {
    const host = createHookHost(PageOnlyHarness, {}, {
      seams: [PageContextProvider, PageOnlyProbe],
    });
    hosts.push(host);
    host.render();
    await pump(host);
    // Positive control first: the probe really rendered under the real provider.
    expect(nodeText(host.seamTree(PageOnlyProbe))).toBe("probe");
    expect(observed.pointer).toEqual({
      owner: "/findings", type: "page", id: "/findings", label: "Findings",
    });
  });
});
