import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createHookHost, installDomStub } from "./hook-host";
import { readSettingsMap, useSettingsResource } from "./settings-resource";

vi.mock("../components/api", async () => {
  const actual = await vi.importActual<any>("../components/api");
  return { ...actual, fetchApi: vi.fn() };
});

import { fetchApi } from "../components/api";
const api = vi.mocked(fetchApi);
const captured: { resource?: ReturnType<typeof useSettingsResource> } = {};
const getResource = () => {
  if (!captured.resource) throw new Error("settings resource harness has not rendered");
  return captured.resource;
};
let server: Record<string, string>;
let held: Array<() => void> = [];
let holdReads = false;
let refusePut: { status: number; code?: string; message: string } | null = null;
let putBody: unknown;

function Harness() {
  captured.resource = useSettingsResource({ allowed: true, roleLabel: "SuperAdmin", needs: "SuperAdmin" });
  return null;
}

async function pump(host: any, rounds = 30) {
  host.render();
  for (let i = 0; i < rounds; i++) await Promise.resolve();
  host.render();
}

function answer(path: string, init?: any): Promise<any> {
  if (path === "/settings" && init?.method === "PUT") {
    const json = init.json;
    if (refusePut) {
      const error: any = new Error(refusePut.message);
      error.status = refusePut.status;
      if (refusePut.code) error.code = refusePut.code;
      return Promise.reject(error);
    }
    if (putBody !== undefined) return Promise.resolve(putBody);
    server = { ...server, [json.key]: json.value };
    return Promise.resolve({ ok: true, key: json.key, value: json.value });
  }
  if (path === "/settings") {
    const snapshot = { settings: { ...server } };
    if (holdReads) return new Promise((resolve) => held.push(() => resolve(snapshot)));
    return Promise.resolve(snapshot);
  }
  return Promise.resolve({});
}

beforeEach(() => {
  installDomStub();
  api.mockReset();
  server = {
    auto_remediation_enabled: "false",
    auto_verify_remediation: "true",
    package_mirror_retain_server: "true",
    default_scan_group: "*",
    scan_frequency_hours: "6",
  };
  held = [];
  holdReads = false;
  refusePut = null;
  putBody = undefined;
  api.mockImplementation(answer as any);
});

afterEach(() => vi.restoreAllMocks());

describe("settings response contract", () => {
  it("accepts only a map of string settings", () => {
    expect(readSettingsMap({ settings: { auto_remediation_enabled: "false" } })).toEqual({ auto_remediation_enabled: "false" });
    expect(readSettingsMap({})).toBeNull();
    expect(readSettingsMap({ settings: [] })).toBeNull();
    expect(readSettingsMap({ settings: { auto_remediation_enabled: 0 } })).toBeNull();
  });
});

describe("useSettingsResource", () => {
  it("draws no value after a failed read and reports the outage", async () => {
    const error: any = new Error("Settings require DB");
    error.status = 503;
    error.code = "DB_UNAVAILABLE";
    api.mockImplementation(async () => { throw error; });
    const host = createHookHost(Harness, {});
    await pump(host);
    expect(getResource().readState).toBe("failed");
    expect(getResource().loading).toBe(false);
    expect(getResource().notice?.status).toBe("danger");
    expect(getResource().notice?.message).toMatch(/503|DB_UNAVAILABLE|database|unavailable/i);
    host.unmount();
  });

  it("reverts an optimistic toggle on 503 and reports danger", async () => {
    const host = createHookHost(Harness, {});
    await pump(host);
    refusePut = { status: 503, code: "DB_UNAVAILABLE", message: "Settings require DB" };
    host.act(() => getResource().toggleSetting("auto_remediation_enabled", getResource().autoRem, (value) => getResource().setAutoRem(value === "true")));
    expect(getResource().autoRem).toBe(true);
    await pump(host);
    expect(getResource().autoRem).toBe(false);
    expect(getResource().notice?.status).toBe("danger");
    host.unmount();
  });

  it("applies the value the server confirms, not merely the requested value", async () => {
    const host = createHookHost(Harness, {});
    await pump(host);
    putBody = { ok: true, key: "auto_remediation_enabled", value: "false" };
    host.act(() => getResource().toggleSetting("auto_remediation_enabled", getResource().autoRem, (value) => getResource().setAutoRem(value === "true")));
    expect(getResource().autoRem).toBe(true);
    await pump(host);
    expect(getResource().autoRem).toBe(false);
    expect(getResource().notice?.status).toBe("success");
    host.unmount();
  });

  it("drops an older reload that resolves after a newer write", async () => {
    const host = createHookHost(Harness, {});
    await pump(host);
    holdReads = true;

    host.act(() => getResource().toggleSetting("auto_remediation_enabled", getResource().autoRem, (value) => getResource().setAutoRem(value === "true")));
    await pump(host);
    const stale = held.shift();
    expect(stale).toBeTypeOf("function");

    host.act(() => getResource().toggleSetting("auto_verify_remediation", getResource().autoVerify, (value) => getResource().setAutoVerify(value === "true")));
    await pump(host);
    const fresh = held.shift();
    expect(fresh).toBeTypeOf("function");

    fresh!();
    await pump(host);
    stale!();
    await pump(host);
    expect(server.auto_remediation_enabled).toBe("true");
    expect(server.auto_verify_remediation).toBe("false");
    expect(getResource().autoRem).toBe(true);
    expect(getResource().autoVerify).toBe(false);
    host.unmount();
  });
});
