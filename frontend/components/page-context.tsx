"use client";

import {
  createContext,
  useCallback,
  useContext,
  useLayoutEffect,
  useMemo,
  useState,
  useSyncExternalStore,
  type ReactNode,
} from "react";
import { usePathname } from "next/navigation";

export interface PageContextPointer {
  owner: string;
  type: "finding" | "device" | "page";
  id: string;
  label?: string;
}

/**
 * The fallback pointer for pages that publish no record pointer: the
 * allowlisted console route itself (mirrors PAGE_CONTEXT_PATHS server-side;
 * unknown routes yield null, i.e. no page context). The server resolves
 * tenant-scoped aggregates for the route - the client supplies only the
 * route key, never data. A record pointer (finding/device) always wins.
 */
const PAGE_POINTER_LABELS: Record<string, string> = {
  "/": "Dashboard",
  "/findings": "Findings",
  "/remediations": "Remediations",
  "/posture": "Posture",
  "/devices": "Devices",
  "/scans": "Scans",
  "/eol": "Lifecycle",
  "/policies": "Policies",
  "/users": "Users",
  "/audit": "Audit",
  "/reports": "Reports",
  "/integrations": "Integrations",
  "/settings": "Settings",
};

export function pagePointerForPath(pathname: string): PageContextPointer | null {
  const page = pathname.startsWith("/devices/") ? "/devices" : pathname;
  const label = PAGE_POINTER_LABELS[page];
  return label ? { owner: pathname, type: "page", id: page, label } : null;
}

export interface AiActionDescriptor {
  id: string;
  label: string;
}

export interface PageContextSnapshot {
  pointer: PageContextPointer | null;
  actions: AiActionDescriptor[];
}

type ActionEntry = {
  actions: AiActionDescriptor[];
  handlers: Record<string, () => void>;
};

function copyPointer(pointer: PageContextPointer): PageContextPointer {
  return pointer.label === undefined
    ? { owner: pointer.owner, type: pointer.type, id: pointer.id }
    : { owner: pointer.owner, type: pointer.type, id: pointer.id, label: pointer.label };
}

function copyActions(actions: AiActionDescriptor[]): AiActionDescriptor[] {
  return actions.map(({ id, label }) => ({ id, label }));
}

function samePointer(a: PageContextPointer | null, b: PageContextPointer | null): boolean {
  return a === b || (!!a && !!b && a.owner === b.owner && a.type === b.type && a.id === b.id && a.label === b.label);
}

function sameActions(a: AiActionDescriptor[], b: AiActionDescriptor[]): boolean {
  return a.length === b.length && a.every((action, index) =>
    action.id === b[index]?.id && action.label === b[index]?.label,
  );
}

/**
 * Pointer and action state shared by the persistent assistant and page-local
 * publishers. Handlers stay in this browser-only object; snapshots contain
 * descriptors only and are stable between real mutations.
 */
export class PageContextRegistry {
  private pointer: PageContextPointer | null = null;
  private fallbackPointer: PageContextPointer | null = null;
  private readonly actionEntries = new Map<string, ActionEntry>();
  private readonly listeners = new Set<() => void>();
  private snapshot: PageContextSnapshot = { pointer: null, actions: [] };

  getSnapshot = (): PageContextSnapshot => this.snapshot;

  subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => { this.listeners.delete(listener); };
  };

  setPointer(pointer: PageContextPointer | null): void {
    const next = pointer ? copyPointer(pointer) : null;
    if (samePointer(this.pointer, next)) return;
    this.pointer = next;
    this.publish();
  }

  /** Owner-qualified cleanup: a late cleanup cannot erase a newer page's pointer. */
  clearPointer(owner: string): void {
    if (this.pointer?.owner !== owner) return;
    this.pointer = null;
    this.publish();
  }

  /** The pathname-derived page pointer, used only while no record pointer is set. */
  setFallbackPointer(pointer: PageContextPointer | null): void {
    const next = pointer ? copyPointer(pointer) : null;
    if (samePointer(this.fallbackPointer, next)) return;
    this.fallbackPointer = next;
    this.publish();
  }

  clearFallbackPointer(owner: string): void {
    if (this.fallbackPointer?.owner !== owner) return;
    this.fallbackPointer = null;
    this.publish();
  }

  setActions(owner: string, actions: AiActionDescriptor[], handlers: Record<string, () => void>): void {
    const nextActions = copyActions(actions);
    const previous = this.actionEntries.get(owner);
    this.actionEntries.set(owner, { actions: nextActions, handlers: { ...handlers } });

    // A rerender often supplies fresh handler closures for the same descriptors.
    // Updating those closures is not a visible snapshot mutation.
    if (previous && sameActions(previous.actions, nextActions)) return;
    this.publish();
  }

  clearActions(owner: string): void {
    if (!this.actionEntries.delete(owner)) return;
    this.publish();
  }

  clearAllActions(): void {
    if (this.actionEntries.size === 0) return;
    this.actionEntries.clear();
    this.publish();
  }

  run(actionId: string): void {
    const owner = this.pointer?.owner;
    const owned = owner ? this.actionEntries.get(owner) : undefined;
    const ownedHandler = owned?.handlers[actionId];
    if (owned?.actions.some((action) => action.id === actionId)) {
      if (typeof ownedHandler === "function") ownedHandler();
      return;
    }

    // With no current owner (or no matching action there), only one entry may
    // DECLARE the id. A handler without a descriptor is not dispatchable, and
    // duplicate declarations remain ambiguous even if only one has a handler.
    const matches = [...this.actionEntries.values()]
      .filter((entry) => entry.actions.some((action) => action.id === actionId));
    if (matches.length !== 1) return;
    const handler = matches[0].handlers[actionId];
    if (typeof handler === "function") handler();
  }

  private publish(): void {
    const owners = this.pointer?.owner ? [this.pointer.owner, ...this.actionEntries.keys()] : [...this.actionEntries.keys()];
    const seen = new Set<string>();
    const actions: AiActionDescriptor[] = [];
    for (const owner of owners) {
      for (const action of this.actionEntries.get(owner)?.actions ?? []) {
        if (seen.has(action.id)) continue;
        seen.add(action.id);
        actions.push(action);
      }
    }
    this.snapshot = { pointer: this.pointer ?? this.fallbackPointer, actions };
    for (const listener of this.listeners) listener();
  }
}

type PageContextValue = {
  registry: PageContextRegistry;
  actionChipsEnabled: boolean;
  setActionChipsEnabled: (enabled: boolean) => void;
};

const PageContextContext = createContext<PageContextValue | null>(null);

export function PageContextProvider({
  children,
  actionChipsEnabled = true,
}: {
  children: ReactNode;
  actionChipsEnabled?: boolean;
}) {
  const [registry] = useState(() => new PageContextRegistry());
  const [assistantActionChipsEnabled, setAssistantActionChipsEnabled] = useState(false);
  const pathname = usePathname();
  const effectiveActionChipsEnabled = actionChipsEnabled && assistantActionChipsEnabled;
  const value = useMemo(() => ({
    registry,
    actionChipsEnabled: effectiveActionChipsEnabled,
    setActionChipsEnabled: setAssistantActionChipsEnabled,
  }), [registry, effectiveActionChipsEnabled]);

  useLayoutEffect(() => () => {
    registry.clearPointer(pathname);
    registry.clearFallbackPointer(pathname);
    registry.clearActions(pathname);
  }, [registry, pathname]);

  useLayoutEffect(() => {
    registry.setFallbackPointer(pagePointerForPath(pathname));
  }, [registry, pathname]);

  useLayoutEffect(() => {
    if (!effectiveActionChipsEnabled) registry.clearAllActions();
  }, [registry, effectiveActionChipsEnabled]);

  return <PageContextContext.Provider value={value}>{children}</PageContextContext.Provider>;
}

function usePageContextValue(): PageContextValue {
  const value = useContext(PageContextContext);
  if (!value) throw new Error("Page context hooks must be used inside PageContextProvider.");
  return value;
}

export function useSetPageContext(pointer: Omit<PageContextPointer, "owner"> | null): void {
  const { registry } = usePageContextValue();
  const owner = usePathname();
  const type = pointer?.type;
  const id = pointer?.id;
  const label = pointer?.label;

  useLayoutEffect(() => {
    if (!type || !id) {
      registry.clearPointer(owner);
      return;
    }
    registry.setPointer({ owner, type, id, ...(label === undefined ? {} : { label }) });
    return () => registry.clearPointer(owner);
  }, [registry, owner, type, id, label]);
}

export function usePageContext(): PageContextPointer | null {
  const { registry } = usePageContextValue();
  return useSyncExternalStore(registry.subscribe, registry.getSnapshot, registry.getSnapshot).pointer;
}

/**
 * The persistent assistant loads the server-owned feature flag and publishes it
 * to the provider without remounting pages. Until that read succeeds the caller
 * passes false, so action registration fails closed.
 */
export function useSetAiActionChipsEnabled(enabled: boolean): void {
  const { setActionChipsEnabled } = usePageContextValue();
  useLayoutEffect(() => { setActionChipsEnabled(enabled); }, [setActionChipsEnabled, enabled]);
}

export function useRegisterAiActions(
  owner: string,
  actions: AiActionDescriptor[],
  handlers: Record<string, () => void>,
): void {
  const { registry, actionChipsEnabled } = usePageContextValue();

  // Register after every render so changed handler closures are current. The
  // registry suppresses descriptor-identical publications, so this cannot loop.
  useLayoutEffect(() => {
    if (actionChipsEnabled) registry.setActions(owner, actions, handlers);
    else registry.clearActions(owner);
  });

  useLayoutEffect(() => () => registry.clearActions(owner), [registry, owner]);
}

export function useAiActionRegistry(): { actions: AiActionDescriptor[]; run: (id: string) => void } {
  const { registry, actionChipsEnabled } = usePageContextValue();
  const { actions } = useSyncExternalStore(registry.subscribe, registry.getSnapshot, registry.getSnapshot);
  const run = useCallback((id: string) => {
    if (actionChipsEnabled) registry.run(id);
  }, [registry, actionChipsEnabled]);
  return { actions: actionChipsEnabled ? actions : [], run };
}
