import { describe, expect, it, vi } from "vitest";
import { PageContextRegistry } from "../components/page-context";

describe("PageContextRegistry", () => {
  it("keeps one snapshot identity until a real mutation and supports unsubscribe", () => {
    const registry = new PageContextRegistry();
    const initial = registry.getSnapshot();
    expect(registry.getSnapshot()).toBe(initial);

    const listener = vi.fn();
    const unsubscribe = registry.subscribe(listener);
    registry.setPointer({ owner: "/findings", type: "finding", id: "f-1", label: "CVE-2026-1234" });

    expect(listener).toHaveBeenCalledTimes(1);
    expect(registry.getSnapshot()).not.toBe(initial);
    expect(registry.getSnapshot().pointer).toEqual({
      owner: "/findings",
      type: "finding",
      id: "f-1",
      label: "CVE-2026-1234",
    });

    const selected = registry.getSnapshot();
    registry.setPointer({ owner: "/findings", type: "finding", id: "f-1", label: "CVE-2026-1234" });
    expect(registry.getSnapshot()).toBe(selected);
    expect(listener).toHaveBeenCalledTimes(1);

    unsubscribe();
    registry.setPointer(null);
    expect(registry.getSnapshot().pointer).toBeNull();
    expect(listener).toHaveBeenCalledTimes(1);
  });

  it("clears only the pointer owned by the page being cleaned up", () => {
    const registry = new PageContextRegistry();
    registry.setPointer({ owner: "/findings", type: "finding", id: "f-old" });

    // A slow cleanup from the previous route lands after the new route has
    // already published its pointer. It must not clear the new owner's data.
    registry.setPointer({ owner: "/devices/d-1", type: "device", id: "d-1", label: "web-01" });
    registry.clearPointer("/findings");

    expect(registry.getSnapshot().pointer).toEqual({
      owner: "/devices/d-1",
      type: "device",
      id: "d-1",
      label: "web-01",
    });
    registry.clearPointer("/devices/d-1");
    expect(registry.getSnapshot().pointer).toBeNull();
  });

  it("replaces a stale entity pointer from the same owner", () => {
    const registry = new PageContextRegistry();
    registry.setPointer({ owner: "/findings", type: "finding", id: "f-old", label: "OLD" });
    registry.setPointer({ owner: "/findings", type: "finding", id: "f-new", label: "NEW" });
    expect(registry.getSnapshot().pointer?.id).toBe("f-new");
    expect(registry.getSnapshot().pointer?.label).toBe("NEW");
  });

  it("publishes only action descriptors and runs the current pointer owner's handler", () => {
    const registry = new PageContextRegistry();
    const approveOnFindings = vi.fn();
    const approveOnDevice = vi.fn();
    const descriptor = { id: "approve", label: "Approve" } as { id: string; label: string; secret?: string };
    descriptor.secret = "never-publish-me";

    registry.setPointer({ owner: "/findings", type: "finding", id: "f-1" });
    registry.setActions("/findings", [descriptor], { approve: approveOnFindings });
    registry.setActions("/devices/d-1", [{ id: "approve", label: "Approve on device" }], { approve: approveOnDevice });

    const snapshot = registry.getSnapshot();
    expect(snapshot.actions).toEqual([{ id: "approve", label: "Approve" }]);
    expect(JSON.stringify(snapshot)).not.toContain("never-publish-me");
    expect(JSON.stringify(snapshot)).not.toContain("approveOnFindings");

    registry.run("approve");
    expect(approveOnFindings).toHaveBeenCalledTimes(1);
    expect(approveOnDevice).not.toHaveBeenCalled();

    registry.setPointer({ owner: "/devices/d-1", type: "device", id: "d-1" });
    registry.run("approve");
    expect(approveOnFindings).toHaveBeenCalledTimes(1);
    expect(approveOnDevice).toHaveBeenCalledTimes(1);
  });

  it("updates handlers without changing the descriptor snapshot and clears one owner", () => {
    const registry = new PageContextRegistry();
    const first = vi.fn();
    const replacement = vi.fn();
    const other = vi.fn();
    const listener = vi.fn();
    registry.subscribe(listener);

    registry.setActions("/findings", [{ id: "open", label: "Open evidence" }], { open: first });
    const before = registry.getSnapshot();
    registry.setActions("/findings", [{ id: "open", label: "Open evidence" }], { open: replacement });
    expect(registry.getSnapshot()).toBe(before);
    expect(listener).toHaveBeenCalledTimes(1);

    registry.setActions("/devices/d-1", [{ id: "open", label: "Open device" }], { open: other });
    registry.setPointer({ owner: "/findings", type: "finding", id: "f-1" });
    registry.run("open");
    expect(replacement).toHaveBeenCalledTimes(1);
    expect(first).not.toHaveBeenCalled();
    expect(other).not.toHaveBeenCalled();

    registry.clearActions("/findings");
    expect(registry.getSnapshot().actions).toEqual([{ id: "open", label: "Open device" }]);
    registry.run("open");
    expect(other).toHaveBeenCalledTimes(1);
    expect(replacement).toHaveBeenCalledTimes(1);
  });

  it("can clear every action owner when action chips are disabled", () => {
    const registry = new PageContextRegistry();
    const handler = vi.fn();
    registry.setActions("/findings", [{ id: "open", label: "Open" }], { open: handler });
    registry.setActions("/devices/d-1", [{ id: "open", label: "Open" }], { open: handler });

    registry.clearAllActions();
    expect(registry.getSnapshot().actions).toEqual([]);
    registry.run("open");
    expect(handler).not.toHaveBeenCalled();
  });

  it("ignores unknown or handler-less action ids", () => {
    const registry = new PageContextRegistry();
    registry.setActions("/findings", [{ id: "missing-handler", label: "Missing" }], {});
    expect(() => registry.run("unknown")).not.toThrow();
    expect(() => registry.run("missing-handler")).not.toThrow();
  });

  it("never falls through to another owner when the current owner's action has no handler", () => {
    const registry = new PageContextRegistry();
    const staleHandler = vi.fn();
    registry.setPointer({ owner: "/findings", type: "finding", id: "f-1" });
    registry.setActions("/findings", [{ id: "open", label: "Open" }], {});
    registry.setActions("/devices/d-1", [{ id: "open", label: "Open" }], { open: staleHandler });

    registry.run("open");
    expect(staleHandler).not.toHaveBeenCalled();
  });

  it("fails closed for duplicate declared ids with no current pointer, even when only one has a handler", () => {
    const registry = new PageContextRegistry();
    const firstHandler = vi.fn();
    registry.setActions("/findings", [{ id: "open", label: "Open finding" }], { open: firstHandler });
    registry.setActions("/devices/d-1", [{ id: "open", label: "Open device" }], {});

    registry.run("open");
    expect(firstHandler).not.toHaveBeenCalled();
  });

  it("fails closed for duplicate declared ids when the current owner is unrelated", () => {
    const registry = new PageContextRegistry();
    const firstHandler = vi.fn();
    registry.setPointer({ owner: "/audit", type: "device", id: "audit" });
    registry.setActions("/findings", [{ id: "open", label: "Open finding" }], { open: firstHandler });
    registry.setActions("/devices/d-1", [{ id: "open", label: "Open device" }], {});

    registry.run("open");
    expect(firstHandler).not.toHaveBeenCalled();
  });

  it("ignores undeclared fallback handlers with no current pointer", () => {
    const registry = new PageContextRegistry();
    const declaredHandler = vi.fn();
    const undeclaredHandler = vi.fn();
    registry.setActions("/findings", [{ id: "declared", label: "Declared" }], {
      declared: declaredHandler,
      undeclared: undeclaredHandler,
    });

    registry.run("undeclared");
    expect(undeclaredHandler).not.toHaveBeenCalled();
    registry.run("declared");
    expect(declaredHandler).toHaveBeenCalledTimes(1);
  });

  it("ignores undeclared fallback handlers when the current owner is unrelated", () => {
    const registry = new PageContextRegistry();
    const declaredHandler = vi.fn();
    const undeclaredHandler = vi.fn();
    registry.setPointer({ owner: "/audit", type: "device", id: "audit" });
    registry.setActions("/findings", [{ id: "declared", label: "Declared" }], {
      declared: declaredHandler,
      undeclared: undeclaredHandler,
    });

    registry.run("undeclared");
    expect(undeclaredHandler).not.toHaveBeenCalled();
    registry.run("declared");
    expect(declaredHandler).toHaveBeenCalledTimes(1);
  });
});
