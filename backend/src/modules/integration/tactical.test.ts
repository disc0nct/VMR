import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import * as tactical from "./adapters/tactical.js";

const ENV_KEYS = ["TACTICAL_URL", "TACTICAL_RMM_URL", "TACTICAL_TOKEN", "TACTICAL_API_TOKEN"] as const;

function saveEnv(): Record<string, string | undefined> {
  const saved: Record<string, string | undefined> = {};
  for (const k of ENV_KEYS) saved[k] = process.env[k];
  return saved;
}

function restoreEnv(saved: Record<string, string | undefined>) {
  for (const k of ENV_KEYS) {
    if (saved[k] === undefined) delete process.env[k];
    else process.env[k] = saved[k] as string;
  }
}

function clearEnv() {
  for (const k of ENV_KEYS) delete process.env[k];
}

function setLiveEnv() {
  process.env.TACTICAL_URL = "https://tactical.example.com";
  process.env.TACTICAL_TOKEN = "test-token-123";
}

function mockRes(status: number, data: any) {
  return {
    ok: status >= 200 && status < 300,
    status,
    json: async () => data,
    text: async () => (typeof data === "string" ? data : JSON.stringify(data)),
  };
}

describe("tactical adapter", () => {
  let saved: Record<string, string | undefined>;
  let origFetch: any;

  beforeEach(() => {
    saved = saveEnv();
    origFetch = (globalThis as any).fetch;
  });

  afterEach(() => {
    restoreEnv(saved);
    (globalThis as any).fetch = origFetch;
    vi.restoreAllMocks();
  });

  it("stub mode without env never touches network", async () => {
    clearEnv();
    const fetchMock = vi.fn(async () => {
      throw new Error("must not call network in stub mode");
    });
    (globalThis as any).fetch = fetchMock;

    const t: any = await tactical.testConnection();
    expect(t.ok).toBe(true);
    expect(t.stub).toBe(true);
    expect(t.url).toBe("stub://tactical");
    expect(typeof t.latency).toBe("number");

    const agents = await tactical.fetchAgents();
    expect(agents).toEqual([]);

    const sw = await tactical.getSoftware("42");
    expect(sw).toEqual([]);

    const run: any = await tactical.runScript("agent-1", "Write-Host hi");
    expect(run.stub).toBe(true);
    expect(typeof run.jobId).toBe("string");

    const d: any = await tactical.dispatch("finding.created", { cve: "CVE-2024-3094" });
    // BE-045: this arm made NO request, so `delivered: true` was the
    // boolean-over-nothing shape. `notConfigured` is what tells the delivery
    // receipt WHICH nothing happened, and no task id is minted for a Tactical
    // that was never contacted.
    expect(d.delivered).toBe(false);
    expect(d.provider).toBe("tactical");
    expect(d.stub).toBe(true);
    expect(d.notConfigured).toBe(true);
    expect(d.id ?? null).toBeNull();

    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("testConnection success maps agentCount", async () => {
    setLiveEnv();
    const fetchMock = vi.fn(async (url: any, opts: any) => {
      expect(String(url)).toContain("/api/v3/agents/");
      expect(opts?.headers?.Authorization).toBe("Token test-token-123");
      return mockRes(200, [
        { hostname: "host-1", operating_system: "Windows 11", status: "online", version: "2.1", last_seen: "2026-01-01T00:00:00Z" },
        { hostname: "host-2", operating_system: "Ubuntu 22.04", status: "offline", version: "2.1" },
      ]);
    });
    (globalThis as any).fetch = fetchMock;

    const r: any = await tactical.testConnection();
    expect(r.ok).toBe(true);
    expect(r.stub).toBe(false);
    expect(r.agentCount).toBe(2);
    expect(typeof r.latency).toBe("number");
  });

  it("testConnection maps auth failure and unreachable", async () => {
    setLiveEnv();
    (globalThis as any).fetch = vi.fn(async () => mockRes(401, { detail: "bad token" }));
    const auth: any = await tactical.testConnection();
    expect(auth.ok).toBe(false);
    expect(auth.stub).toBe(false);
    expect(String(auth.error || "")).toContain("auth");

    (globalThis as any).fetch = vi.fn(async () => {
      throw new Error("down");
    });
    const down: any = await tactical.testConnection();
    expect(down.ok).toBe(false);
    expect(down.stub).toBe(false);
    expect(typeof down.error).toBe("string");
  });

  it("fetchAgents maps hostname/os/status/version/lastSeen", async () => {
    setLiveEnv();
    (globalThis as any).fetch = vi.fn(async () =>
      mockRes(200, {
        results: [
          { hostname: "srv-01", operating_system: "Windows Server 2022", status: "online", version: "2.4.0", last_seen: "2026-02-01T10:00:00Z" },
          { name: "ws-02", os: "Debian 12", online: true, agent_version: "2.3.1", last_checkin: "2026-02-02T00:00:00Z", id: "7" },
        ],
      })
    );
    const agents: any[] = await tactical.fetchAgents();
    expect(agents.length).toBe(2);
    expect(agents[0]).toMatchObject({ hostname: "srv-01", os: "Windows Server 2022", status: "online", version: "2.4.0" });
    expect(agents[0].lastSeen).toBe("2026-02-01T10:00:00Z");
    expect(agents[1].hostname).toBe("ws-02");
    expect(agents[1].status).toBe("online");
    expect(agents[1].version).toBe("2.3.1");
  });

  it("getSoftware maps to {name, version}", async () => {
    setLiveEnv();
    (globalThis as any).fetch = vi.fn(async (url: any) => {
      expect(String(url)).toContain("/software/");
      return mockRes(200, [{ name: "7-Zip", version: "23.01" }, { software: "Chrome", ver: "120.0" }]);
    });
    const sw: any[] = await tactical.getSoftware("42");
    expect(sw).toEqual([
      { name: "7-Zip", version: "23.01" },
      { name: "Chrome", version: "120.0" },
    ]);
  });

  it("runScript POSTs script payload with Token auth and returns job id", async () => {
    setLiveEnv();
    const calls: any[] = [];
    (globalThis as any).fetch = vi.fn(async (url: any, opts: any) => {
      calls.push({ url: String(url), opts });
      if (String(url).endsWith("/api/v3/agents/")) {
        return mockRes(200, [{ id: "42", hostname: "srv-01", operating_system: "Windows", status: "online", version: "1" }]);
      }
      return mockRes(202, { id: "job-99" });
    });
    const r: any = await tactical.runScript("srv-01", "Get-Process", { shell: "powershell" });
    expect(r.ok).toBe(true);
    expect(r.jobId).toBe("job-99");
    expect(r.stub).toBe(false);
    const post = calls.find((c) => c.url.includes("/runscript/"));
    expect(post).toBeDefined();
    expect(post.opts.method).toBe("POST");
    expect(post.opts.headers.Authorization).toBe("Token test-token-123");
    const body = JSON.parse(post.opts.body);
    expect(body.script).toBe("Get-Process");
    expect(body.shell).toBe("powershell");
  });

  it("dispatch routes stub vs live", async () => {
    clearEnv();
    (globalThis as any).fetch = vi.fn(async () => {
      throw new Error("must not call network in stub");
    });
    const stub: any = await tactical.dispatch("finding.created", { cve: "CVE-2024-3094" });
    // BE-045: no request was made, so nothing was delivered. See the same file's
    // "stub mode without env never touches network" case for the full receipt.
    expect(stub.delivered).toBe(false);
    expect(stub.provider).toBe("tactical");
    expect(stub.stub).toBe(true);
    expect(stub.notConfigured).toBe(true);
    expect(stub.id ?? null).toBeNull();

    setLiveEnv();
    (globalThis as any).fetch = vi.fn(async (url: any, opts: any) => {
      expect(String(url)).toContain("/api/v3/tasks/");
      expect(opts?.method).toBe("POST");
      expect(opts?.headers?.Authorization).toBe("Token test-token-123");
      const body = JSON.parse(opts.body);
      expect(body.event).toBe("finding.created");
      return mockRes(201, { id: "task-5" });
    });
    const live: any = await tactical.dispatch("finding.created", { cve: "CVE-2024-3094" });
    expect(live.delivered).toBe(true);
    expect(live.provider).toBe("tactical");
    expect(live.stub).toBe(false);
    expect(live.id).toBe("task-5");
  });

  it("getHealth mirrors testConnection", async () => {
    clearEnv();
    (globalThis as any).fetch = vi.fn(async () => {
      throw new Error("no network");
    });
    const r: any = await tactical.getHealth();
    expect(r.ok).toBe(true);
    expect(r.stub).toBe(true);
  });
});
