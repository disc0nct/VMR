import { beforeEach, describe, expect, it, vi } from "vitest";

const gate = vi.hoisted(() => ({ calls: [] as string[], dispatchAllowed: true }));
vi.mock("../components/rbac", async () => {
  const actual = await vi.importActual<any>("../components/rbac");
  return {
    ...actual,
    capabilityFor: (role: unknown, action: string, does?: string) => {
      gate.calls.push(action);
      const result = actual.capabilityFor(role, action, does);
      return action === "dispatch" && !gate.dispatchAllowed ? { ...result, allowed: false } : result;
    },
  };
});

import { buildAiActions } from "./ai-actions";

beforeEach(() => {
  gate.calls = [];
  gate.dispatchAllowed = true;
});

describe("device remediation capability boundary", () => {
  it("gates the device remediation descriptor with dispatch, not approve", () => {
    const actions = buildAiActions({
      pointer: { type: "device", id: "dev-1", label: "web-01" },
      role: "Analyst",
      available: { remediation: "package", findings: true },
    });
    expect(actions).toEqual([
      { id: "device-remediate", label: "Remediate" },
      { id: "device-findings", label: "View findings" },
    ]);
    expect(gate.calls).toContain("dispatch");
    expect(gate.calls).not.toContain("approve");
  });

  it("removes only remediation when dispatch is denied while navigation remains", () => {
    gate.dispatchAllowed = false;
    expect(buildAiActions({
      pointer: { type: "device", id: "dev-1", label: "web-01" },
      role: "Analyst",
      available: { remediation: "package", findings: true },
    })).toEqual([{ id: "device-findings", label: "View findings" }]);
  });
});
