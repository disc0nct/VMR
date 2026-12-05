import { beforeEach, describe, expect, it, vi } from "vitest";
import { createHookHost, installDomStub } from "./hook-host";
import { useFindingsActions } from "./findings-actions";

vi.mock("../components/api", async () => {
  const actual = await vi.importActual<any>("../components/api");
  return { ...actual, fetchApi: vi.fn() };
});

import { fetchApi } from "../components/api";

const api = vi.mocked(fetchApi);
const captured: { actions?: ReturnType<typeof useFindingsActions> } = {};
const getActions = () => {
  if (!captured.actions) throw new Error("findings actions harness has not rendered");
  return captured.actions;
};
const ensurePage = vi.fn(async () => {});
const setFindings = vi.fn();
const findingsRef = { current: [] as any[] };

function Harness() {
  captured.actions = useFindingsActions({
    role: "Operator",
    can: (action: string) => !["dispatch", "triage", "approve", "reopen", "dismiss_finding"].includes(action) || action !== "never",
    findingsRef,
    setFindings,
    ensurePage,
    page: 1,
  });
  return null;
}

async function pump(host: any, rounds = 12) {
  host.render();
  for (let i = 0; i < rounds; i++) await Promise.resolve();
  host.render();
}

const finding = {
  id: "f1",
  deviceId: "dev-1",
  status: "open",
  riskScore: 91,
  vulnerability: { cveId: "CVE-2026-0001", description: "test" },
};

beforeEach(() => {
  installDomStub();
  api.mockReset();
  ensurePage.mockClear();
  setFindings.mockClear();
  findingsRef.current = [];
  api.mockImplementation(async (path: string) => {
    if (String(path) === "/findings/assignees") return { users: [] };
    if (String(path).endsWith("/triage")) return { siblings: [] };
    if (String(path).endsWith("/assign")) return { finding: { ...finding, assigneeId: "u1" } };
    return {};
  });
});

describe("useFindingsActions", () => {
  it("opens triage on the shared opening status and posts the full audited payload", async () => {
    const host = createHookHost(Harness, {});
    await pump(host);
    host.act(() => getActions().openTriageFor(finding));
    expect(getActions().triageStatus).toBe("triaged");

    host.act(() => {
      getActions().setTriageStatus("dismissed");
      getActions().setTriageReason("false positive per vendor");
      getActions().setTriageUntil("2026-12-01");
    });
    await getActions().handleTriage();
    await pump(host);

    const call = api.mock.calls.find(([path]) => String(path) === "/findings/f1/triage");
    expect(call?.[1]?.json).toEqual({
      status: "dismissed",
      dismissedReason: "false positive per vendor",
      dismissedUntil: "2026-12-01T23:59:59.999Z",
      mitigation: undefined,
      expectedStatus: "open",
    });
    expect(getActions().triageTarget).toBeNull();
    expect(ensurePage).toHaveBeenCalledWith(1, true);
    host.unmount();
  });

  it("bulk-remediates only real finding ids and preserves the server skip report", async () => {
    api.mockImplementation(async (path: string) => {
      if (String(path) === "/findings/assignees") return { users: [] };
      if (String(path) === "/remediations/bulk-create") {
        return { created: [{ id: "t1" }], skipped: [{ id: "f3", reason: "OS-level finding" }] };
      }
      return {};
    });
    const host = createHookHost(Harness, {});
    await pump(host);
    host.act(() => getActions().setChecked(new Set(["f1", "pkg:dev-1::openssl", "f2"])));
    await getActions().bulkRemediate();
    await pump(host);

    expect(api.mock.calls.find(([path]) => String(path) === "/remediations/bulk-create")?.[1]?.json)
      .toEqual({ findingIds: ["f1", "f2"] });
    expect(getActions().remMsg).toContain("1 task queued for approval");
    expect(getActions().remMsg).toContain("OS-level finding");
    expect(getActions().checked.size).toBe(0);
    host.unmount();
  });

  it("drops a stale evidence response instead of painting it over a newer finding", async () => {
    const deferred: Array<(value: any) => void> = [];
    api.mockImplementation(async (path: string) => {
      if (String(path) === "/findings/assignees") return { users: [] };
      if (String(path).includes("/reports/evidence/")) return new Promise((resolve) => deferred.push(resolve));
      return {};
    });
    const host = createHookHost(Harness, {});
    await pump(host);

    const first = getActions().openEvidence({ ...finding, id: "f1" });
    const second = getActions().openEvidence({ ...finding, id: "f2" });
    expect(deferred).toHaveLength(2);
    deferred[1]({ evidence: { findingId: "f2", verified: true } });
    await second;
    await pump(host);
    expect(getActions().evData).toEqual({ findingId: "f2", verified: true });

    deferred[0]({ evidence: { findingId: "f1", verified: false } });
    await first;
    await pump(host);
    expect(getActions().evData).toEqual({ findingId: "f2", verified: true });
    expect(getActions().evTarget?.id).toBe("f2");
    host.unmount();
  });
});
