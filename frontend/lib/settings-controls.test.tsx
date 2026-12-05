import { beforeEach, describe, expect, it, vi } from "vitest";
import { createHookHost, installDomStub } from "./hook-host";
import { useSettingsResource } from "./settings-resource";
import { useScanControls } from "./settings-scan-controls";
import { useTrivySettings } from "./settings-trivy";
import type { Capability } from "../components/rbac";

vi.mock("../components/api", async () => {
  const actual = await vi.importActual<any>("../components/api");
  return { ...actual, fetchApi: vi.fn() };
});

import { fetchApi } from "../components/api";
const api = vi.mocked(fetchApi);
const captured: {
  resource?: ReturnType<typeof useSettingsResource>;
  scan?: ReturnType<typeof useScanControls>;
  trivy?: ReturnType<typeof useTrivySettings>;
} = {};
const getResource = () => {
  if (!captured.resource) throw new Error("settings resource harness has not rendered");
  return captured.resource;
};
const getScan = () => {
  if (!captured.scan) throw new Error("settings scan harness has not rendered");
  return captured.scan;
};
const getTrivy = () => {
  if (!captured.trivy) throw new Error("settings trivy harness has not rendered");
  return captured.trivy;
};
let previewCapability: Capability;
let triggerCapability: Capability;

function Harness() {
  captured.resource = useSettingsResource({ allowed: true, roleLabel: "Operator", needs: "SuperAdmin" });
  captured.scan = useScanControls({ resource: captured.resource, preview: previewCapability, trigger: triggerCapability });
  captured.trivy = useTrivySettings({ resource: captured.resource, needs: "SuperAdmin" });
  return null;
}

async function pump(host: any, rounds = 30) {
  host.render();
  for (let i = 0; i < rounds; i++) await Promise.resolve();
  host.render();
}

const cap = (action: string, allowed: boolean, needs: string, reason: string): Capability => ({ action, allowed, needs, reason, role: "Operator", does: "" });

beforeEach(() => {
  installDomStub();
  api.mockReset();
  previewCapability = cap("preview_auto_remediation", true, "Operator", "");
  triggerCapability = cap("trigger_scan", true, "Analyst", "");
  api.mockImplementation(async (path: string, init?: any) => {
    if (path === "/settings") return { settings: { auto_remediation_enabled: "false" } };
    if (path === "/settings/trivy/install/status") return { state: "idle" };
    if (path === "/settings/trivy") return { autoUpdateEngine: true, autoUpdateDb: false, stagedVersion: "0.75.0" };
    if (path === "/remediations/preview") return { wouldCreate: [], blocked: [], globalEnabled: false };
    if (path === "/scans/trigger") return { message: "Fleet scan requested" };
    return {};
  });
});

describe("useScanControls", () => {
  it("refuses a preview locally when the role capability is denied", async () => {
    previewCapability = cap("preview_auto_remediation", false, "Operator", "Preview needs Operator");
    const host = createHookHost(Harness, {});
    await pump(host);
    await getScan().loadPreview();
    await pump(host);
    expect(api.mock.calls.some(([path]) => String(path) === "/remediations/preview")).toBe(false);
    expect(getResource().notice?.status).toBe("danger");
    host.unmount();
  });

  it("requires a second press before triggering the whole fleet", async () => {
    const host = createHookHost(Harness, {});
    await pump(host);
    await getScan().triggerAll();
    await pump(host);
    expect(getScan().triggerArmed).toBe(true);
    expect(api.mock.calls.some(([path, init]) => String(path) === "/scans/trigger" && (init as any)?.method === "POST")).toBe(false);

    await getScan().triggerAll();
    await pump(host);
    const call = api.mock.calls.find(([path, init]) => String(path) === "/scans/trigger" && (init as any)?.method === "POST");
    expect(call?.[1]?.json).toEqual({ confirmAll: true });
    expect(getScan().triggerArmed).toBe(false);
    host.unmount();
  });
});

describe("useTrivySettings", () => {
  it("treats missing auto-update booleans as an unanswered read", async () => {
    api.mockImplementation(async (path: string) => {
      if (path === "/settings") return { settings: {} };
      if (path === "/settings/trivy/install/status") return { state: "idle" };
      if (path === "/settings/trivy") return { stagedVersion: "0.75.0" };
      return {};
    });
    const host = createHookHost(Harness, {});
    await pump(host);
    expect(getTrivy().trivyRead).toBe("failed");
    expect(getTrivy().trivy).toBeNull();
    expect(getTrivy().trivyLoading).toBe(false);
    host.unmount();
  });

  it("keeps a healthy read's two booleans independently", async () => {
    const host = createHookHost(Harness, {});
    await pump(host);
    expect(getTrivy().trivyRead).toBe("ok");
    expect(getTrivy().trivy?.autoUpdateEngine).toBe(true);
    expect(getTrivy().trivy?.autoUpdateDb).toBe(false);
    host.unmount();
  });
});
