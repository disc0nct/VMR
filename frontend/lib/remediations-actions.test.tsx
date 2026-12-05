import { beforeEach, describe, expect, it, vi } from "vitest";
import { createHookHost, installDomStub } from "./hook-host";
import { useRemediationsActions } from "./remediations-actions";

vi.mock("../components/api", async () => {
  const actual = await vi.importActual<any>("../components/api");
  return { ...actual, fetchApi: vi.fn(), fetchRaw: vi.fn() };
});

import { fetchApi, fetchRaw } from "../components/api";
const api = vi.mocked(fetchApi);
const raw = vi.mocked(fetchRaw);
const captured: { actions?: ReturnType<typeof useRemediationsActions> } = {};
const getActions = () => {
  if (!captured.actions) throw new Error("remediations actions harness has not rendered");
  return captured.actions;
};
let selected: Set<string>;
const setSelected = (next: Set<string> | ((prev: Set<string>) => Set<string>)) => {
  selected = typeof next === "function" ? next(selected) : next;
};
const load = vi.fn(async () => {});
const hosts: any[] = [];

function Harness() {
  captured.actions = useRemediationsActions({ selected, setSelected, load, role: "Operator" });
  return null;
}

async function pump(host: any, rounds = 16) {
  host.render();
  for (let i = 0; i < rounds; i++) await Promise.resolve();
  host.render();
}

const response = (status: number, body: any) => ({ ok: status >= 200 && status < 300, status, json: async () => body }) as any;
const failedTask = {
  id: "t1",
  status: "failed",
  action: "pkg_update",
  deviceId: "dev-1",
  findingId: "f1",
  paramsJson: JSON.stringify({ pkg: "openssl", targetVersion: "1.1.1n" }),
  resultJson: JSON.stringify({ exitCode: 100, stdout: "Unable to locate package openssl" }),
};

beforeEach(() => {
  installDomStub();
  api.mockReset();
  raw.mockReset();
  load.mockClear();
  selected = new Set(["t1", "t2"]);
  api.mockImplementation(async (path: string, init?: any) => {
    if (path === "/remediations/bulk") return { ok: 2, failed: 0, results: [{ ok: true }, { ok: true }] };
    if (path === "/remediations") return { task: { id: "t-new" } };
    return {};
  });
  raw.mockImplementation(async () => response(200, {}));
});

describe("useRemediationsActions", () => {
  it("posts a row action and announces the server outcome", async () => {
    raw.mockResolvedValue(response(200, { task: { status: "scheduled" } }));
    const host = createHookHost(Harness, {});
    hosts.push(host);
    await pump(host);
    await getActions().act("t1", "approve");
    await pump(host);
    expect(raw.mock.calls[0][0]).toBe("/remediations/t1/approve");
    expect((raw.mock.calls[0][1] as any).body).toBe("{}");
    expect(getActions().msg).toContain("Task approved");
    expect(load).toHaveBeenCalled();
    host.unmount();
  });

  it("sends one bulk request for the selection and clears it after success", async () => {
    const host = createHookHost(Harness, {});
    hosts.push(host);
    await pump(host);
    await getActions().bulkAct("approve");
    await pump(host);
    expect(api.mock.calls.find(([path]) => String(path) === "/remediations/bulk")?.[1]?.json)
      .toEqual({ ids: ["t1", "t2"], action: "approve" });
    expect(selected.size).toBe(0);
    expect(getActions().msg).toContain("2 tasks approved");
    host.unmount();
  });

  it("resolves a fallback bundle and creates the pinned offline task with merged params", async () => {
    raw.mockResolvedValue(response(200, {
      taskId: "t1",
      params: { pkg: "openssl", kind: "deb", targetVersion: "1.1.1n", sha256: "a".repeat(64) },
      bundle: { url: "https://example.test/openssl.deb", sha256: "a".repeat(64), origin: "security.debian.org" },
    }));
    const host = createHookHost(Harness, {});
    hosts.push(host);
    await pump(host);
    await getActions().resolveFallback(failedTask);
    await pump(host);
    expect(getActions().fallbackBundles.t1).toMatchObject({ pkg: "openssl", targetVersion: "1.1.1n", origin: "security.debian.org" });

    await getActions().createOfflineTask(failedTask);
    await pump(host);
    expect(api.mock.calls.find(([path, init]) => String(path) === "/remediations" && (init as any)?.method === "POST")?.[1]?.json).toEqual({
      deviceId: "dev-1",
      action: "offline_pkg_install",
      params: { pkg: "openssl", kind: "deb", sha256: "a".repeat(64), url: "https://example.test/openssl.deb", targetVersion: "1.1.1n" },
      findingId: "f1",
    });
    expect(getActions().fallbackBundles.t1).toBeUndefined();
    host.unmount();
  });
});
