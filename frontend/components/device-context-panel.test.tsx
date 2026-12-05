import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createHookHost, findNode, installDomStub, nodeText, treeHasText } from "../lib/hook-host";

vi.mock("./api", async () => {
  const actual = await vi.importActual<any>("./api");
  return { ...actual, fetchApi: vi.fn() };
});

import { fetchApi, type DeviceContextPayload } from "./api";
import { DeviceContextModal } from "./device-context-panel";

const api = vi.mocked(fetchApi);
const device: DeviceContextPayload = {
  id: "dev-1",
  hostname: "HOST-1",
  criticality: 2,
  group: "servers",
  owner: null,
  environment: null,
  internetFacing: null,
  portsAt: null,
  assetExposure: { exposure: 2, internetFacing: false, source: "observed", listeningPorts: 0, runningServices: 0 },
  riskModel: { enabled: false, version: "v1" },
};

let active: any = null;
const onSaved = vi.fn();
const onClose = vi.fn();

function mount(over: Record<string, unknown> = {}): any {
  active = createHookHost(DeviceContextModal, {
    isOpen: true,
    payload: device,
    canEdit: true,
    onSaved,
    onClose,
    ...over,
  });
  return active;
}

async function pump(host: any, rounds = 16): Promise<void> {
  host.render();
  for (let i = 0; i < rounds; i++) await Promise.resolve();
  host.render();
}

function field(host: any, label: string): any {
  const el = findNode(host.tree(), (e) => e.props["aria-label"] === label);
  if (!el) throw new Error(`device context modal: no field labelled ${label}`);
  return el;
}

function button(host: any, label: string): any {
  const el = findNode(host.tree(), (e) => typeof e.props.onPress === "function" && nodeText(e).trim() === label);
  if (!el) throw new Error(`device context modal: no button labelled ${label}`);
  return el;
}

beforeEach(() => {
  installDomStub();
  api.mockReset();
  onSaved.mockReset();
  onClose.mockReset();
});

afterEach(() => {
  active?.unmount();
  active = null;
});

describe("DeviceContextModal", () => {
  it("renders accessible tri-state fields and never maps null internet-facing to No", async () => {
    const host = mount();
    await pump(host);
    expect(field(host, "Owner").props.value).toBe("");
    expect(field(host, "Environment").props.value).toBe("");
    expect(field(host, "Group").props.value).toBe("servers");
    expect(field(host, "Criticality").props.value).toBe(2);
    expect(field(host, "Internet-facing").props.value).toBe("unknown");
    expect(button(host, "Save details").props.disabled).toBe(true);
    expect(treeHasText(host.tree(), "Risk model v1 is active")).toBe(true);
    expect(treeHasText(host.tree(), "does not assert internet reachability")).toBe(true);
  });

  it("saves normalized payload through PUT /devices/:id and returns the updated device", async () => {
    api.mockResolvedValueOnce({
      device: { ...device, criticality: 4, group: "web", owner: "Team Ops", environment: "prod", internetFacing: true },
      riskRecompute: { status: "ok", updated: 3 },
    });
    const host = mount();
    await pump(host);
    host.act(() => {
      field(host, "Owner").props.onChange("  Team Ops  ");
      field(host, "Environment").props.onChange(" PROD ");
      field(host, "Group").props.onChange("web");
      field(host, "Criticality").props.onChange(4);
      field(host, "Internet-facing").props.onChange("true");
    });
    await pump(host);
    expect(button(host, "Save details").props.disabled).toBe(false);
    host.act(() => button(host, "Save details").props.onPress());
    await pump(host);

    expect(api).toHaveBeenCalledWith("/devices/dev-1", {
      method: "PUT",
      json: { criticality: 4, group: "web", owner: "Team Ops", environment: "prod", internetFacing: true },
    });
    expect(onSaved).toHaveBeenCalledWith(expect.objectContaining({ owner: "Team Ops", environment: "prod", internetFacing: true }));
    expect(onClose).not.toHaveBeenCalled();
    expect(treeHasText(host.tree(), "Device details saved")).toBe(true);
    expect(treeHasText(host.tree(), "3 finding(s) recomputed")).toBe(true);
  });

  it("enables Save only for a normalized dirty form and disables it again when reverted", async () => {
    const host = mount();
    await pump(host);
    expect(button(host, "Save details").props.disabled).toBe(true);
    host.act(() => field(host, "Owner").props.onChange("  Team Ops  "));
    await pump(host);
    expect(button(host, "Save details").props.disabled).toBe(false);
    host.act(() => field(host, "Owner").props.onChange(""));
    await pump(host);
    expect(button(host, "Save details").props.disabled).toBe(true);
    expect(api).not.toHaveBeenCalled();
  });

  it("keeps Unknown as null and clears blank owner/environment to null", async () => {
    api.mockResolvedValueOnce({ device: { ...device, owner: null, environment: null, internetFacing: null } });
    const host = mount({ payload: { ...device, owner: "Old owner", environment: "old", internetFacing: false } });
    await pump(host);
    host.act(() => {
      field(host, "Owner").props.onChange("   ");
      field(host, "Environment").props.onChange("");
      field(host, "Internet-facing").props.onChange("unknown");
    });
    await pump(host);
    host.act(() => button(host, "Save details").props.onPress());
    await pump(host);
    expect((api.mock.calls[0][1] as any).json).toMatchObject({ owner: null, environment: null, internetFacing: null });
  });

  it("shows the server error, preserves the draft and does not report a save", async () => {
    api.mockRejectedValueOnce(new Error("owner: String must contain at least 1 character(s)"));
    const host = mount();
    await pump(host);
    host.act(() => field(host, "Owner").props.onChange("Draft owner"));
    await pump(host);
    host.act(() => button(host, "Save details").props.onPress());
    await pump(host);
    expect(treeHasText(host.tree(), "Could not save device details")).toBe(true);
    expect(treeHasText(host.tree(), "owner: String must contain at least 1 character(s)")).toBe(true);
    expect(field(host, "Owner").props.value).toBe("Draft owner");
    expect(onSaved).not.toHaveBeenCalled();
    expect(onClose).not.toHaveBeenCalled();
  });

  it("disables editing for read-only roles", async () => {
    const host = mount({ canEdit: false });
    await pump(host);
    expect(field(host, "Owner").props.isDisabled).toBe(true);
    expect(field(host, "Environment").props.isDisabled).toBe(true);
    expect(button(host, "Save details").props.disabled).toBe(true);
  });

  it("explains operator exposure and v2 scoring without claiming public reachability", async () => {
    const host = mount({ payload: {
      ...device,
      internetFacing: true,
      assetExposure: { exposure: 8, internetFacing: true, source: "operator", listeningPorts: 2, runningServices: 4 },
      riskModel: { enabled: true, version: "v2" },
    } });
    await pump(host);
    expect(treeHasText(host.tree(), "Risk model v2 is active")).toBe(true);
    expect(treeHasText(host.tree(), "Operator asserts this device is internet-facing")).toBe(true);
    expect(treeHasText(host.tree(), "Exposure 8/10")).toBe(true);
    expect(treeHasText(host.tree(), "does not assert internet reachability")).toBe(true);
    expect(treeHasText(host.tree(), "Running services are reported but not scored")).toBe(true);
  });

  it("keeps a successful context save visible when risk recompute reports failure", async () => {
    api.mockResolvedValueOnce({ device: { ...device, internetFacing: true }, riskRecompute: { status: "failed", error: "read failed" } });
    const host = mount();
    await pump(host);
    host.act(() => field(host, "Internet-facing").props.onChange("true"));
    await pump(host);
    host.act(() => button(host, "Save details").props.onPress());
    await pump(host);
    expect(treeHasText(host.tree(), "Device details saved")).toBe(true);
    expect(treeHasText(host.tree(), "Risk recompute failed: read failed")).toBe(true);
    expect(onSaved).toHaveBeenCalledOnce();
  });
});
