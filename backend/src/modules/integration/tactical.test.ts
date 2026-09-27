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
    // BE-047: this arm made NO request, so nothing was queued. It used to answer
    // `ok: true, status: 200, jobId: 'tactical-stub-<epoch>'` — a script that
    // never left the box, reported as launched, with an id to poll. A script
    // submission is a submission only when Tactical issued a task id, and the
    // type is `string | null` so a minted one cannot be returned.
    expect(run.ok).toBe(false);
    expect(run.delivered).toBe(false);
    expect(run.stub).toBe(true);
    expect(run.notConfigured).toBe(true);
    expect(run.status).toBeNull();
    expect(run.id).toBeNull();
    // And it is honest under the shared classifier, not merely differently shaped.
    const { classifyProviderDelivery } = await import("./provider-receipt.js");
    const classified = classifyProviderDelivery(run, "tactical");
    expect(classified).toMatchObject({ outcome: "not-delivered", delivered: false, reason: "not-configured", requestSent: false, providerId: null });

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
    expect(r.id).toBe("job-99");
    expect(r.stub).toBe(false);
    const post = calls.find((c) => c.url.includes("/runscript/"));
    expect(post).toBeDefined();
    expect(post.opts.method).toBe("POST");
    expect(post.opts.headers.Authorization).toBe("Token test-token-123");
    const body = JSON.parse(post.opts.body);
    expect(body.script).toBe("Get-Process");
    expect(body.shell).toBe("powershell");
  });

  /* ------------------------------------------------------------------ *
   * BE-047 — "did anything arrive" for a script submission.             *
   *                                                                   *
   * The task id is the ONLY evidence a script was queued: it is what a  *
   * caller polls. The pre-fix code minted one (`tactical-<epoch>`) when- *
   * ever the body had none, inside a `res.ok` branch, and reported       *
   * `ok: true` — so a 202 with an empty body, and a 202 whose body said  *
   * `ok: false`, were both "queued, here is your task". Every refusal    *
   * test below runs the ACCEPTING 202 first, on the same fetch seam, and  *
   * asserts a real job id, so a refusal line cannot pass because the seam *
   * is dead or the arm was never reached.                                *
   * ------------------------------------------------------------------ */
  describe("runScript reports a submission only when Tactical issued a task id", () => {
    const agents = () => mockRes(200, [{ id: "42", hostname: "srv-01", operating_system: "Windows", status: "online", version: "1" }]);
    /** Accepting 202 with a real id: the positive control for the arms below. */
    const accepts = () => {
      setLiveEnv();
      (globalThis as any).fetch = vi.fn(async (url: any) =>
        String(url).endsWith("/api/v3/agents/") ? agents() : mockRes(202, { id: "job-99" }));
    };
    /** 404 on runscript so the call falls through to /cmd/, then the given answer. */
    const onlyVia = (answer: () => any) => {
      setLiveEnv();
      (globalThis as any).fetch = vi.fn(async (url: any) => {
        if (String(url).endsWith("/api/v3/agents/")) return agents();
        if (String(url).includes("/runscript/")) return mockRes(404, { detail: "not found" });
        return answer();
      });
    };

    it("CONTROL: a 202 carrying a task id is a submission", async () => {
      accepts();
      const r: any = await tactical.runScript("srv-01", "Get-Process");
      expect(r.ok).toBe(true);
      expect(r.delivered).toBe(true);
      expect(r.id).toBe("job-99");
      expect(r.endpoint).toBe("runscript");
      const { classifyProviderDelivery } = await import("./provider-receipt.js");
      expect(classifyProviderDelivery(r, "tactical")).toMatchObject({ outcome: "delivered", delivered: true, providerId: "job-99" });
    });

    it("a 202 with an EMPTY body is not a submission and mints no id", async () => {
      accepts();
      expect((await tactical.runScript("srv-01", "Get-Process")).id).toBe("job-99");

      onlyVia(() => mockRes(202, {}));
      const r: any = await tactical.runScript("srv-01", "Get-Process");
      // Pre-fix: `?? 'tactical-<epoch>'` inside `res.ok`, with `ok: true`.
      expect(r.ok).toBe(false);
      expect(r.delivered).toBe(false);
      expect(r.id).toBeNull();
      expect(r.endpoint).toBe("cmd");
      const { classifyProviderDelivery } = await import("./provider-receipt.js");
      expect(classifyProviderDelivery(r, "tactical")).toMatchObject({
        outcome: "not-delivered", delivered: false, reason: "error-shaped-response", requestSent: true, providerId: null,
      });
    });

    it("a 2xx whose body says ok:false is not a submission, even with an id in it", async () => {
      accepts();
      expect((await tactical.runScript("srv-01", "Get-Process")).ok).toBe(true);

      onlyVia(() => mockRes(202, { ok: false, id: "job-99", error: "agent offline" }));
      const r: any = await tactical.runScript("srv-01", "Get-Process");
      // BE-045 gave `dispatch()` this body check; `runScript` never had it.
      expect(r.ok).toBe(false);
      expect(r.id).toBeNull();
      expect(r.bodyOk).toBe(false);
      expect(String(r.error)).toContain("ok:false");
    });

    it("a 401 from Tactical is a credential refusal, reported with the status it sent", async () => {
      accepts();
      expect((await tactical.runScript("srv-01", "Get-Process")).ok).toBe(true);

      onlyVia(() => mockRes(401, { detail: "bad token" }));
      const r: any = await tactical.runScript("srv-01", "Get-Process");
      expect(r.ok).toBe(false);
      expect(r.id).toBeNull();
      expect(r.status).toBe(401);
      const { classifyProviderDelivery } = await import("./provider-receipt.js");
      expect(classifyProviderDelivery(r, "tactical")).toMatchObject({
        outcome: "not-delivered", delivered: false, reason: "rejected-unauthorized", retryable: false, requestSent: true, providerStatus: 401,
      });
    });

    it("a 404 on BOTH endpoints is reported as a 404, not as an unreachable Tactical", async () => {
      accepts();
      expect((await tactical.runScript("srv-01", "Get-Process")).ok).toBe(true);

      setLiveEnv();
      (globalThis as any).fetch = vi.fn(async (url: any) =>
        String(url).endsWith("/api/v3/agents/") ? agents() : mockRes(404, { detail: "no such endpoint" }));
      const r: any = await tactical.runScript("srv-01", "Get-Process");
      // "This Tactical has no runscript API" is a reportable fact about a
      // misconfigured server, not an outage and not a queued script — and the
      // fallback endpoint's 404 must not be laundered into `status: 0`.
      expect(r.ok).toBe(false);
      expect(r.id).toBeNull();
      expect(r.status).toBe(404);
      expect(r.endpoint).toBe("cmd");
    });

    it("a Tactical that never answers is `unreachable`, with status 0 and no id", async () => {
      accepts();
      expect((await tactical.runScript("srv-01", "Get-Process")).ok).toBe(true);

      setLiveEnv();
      (globalThis as any).fetch = vi.fn(async (url: any) => {
        if (String(url).endsWith("/api/v3/agents/")) return agents();
        throw Object.assign(new Error("connect ECONNREFUSED"), { code: "ECONNREFUSED" });
      });
      const r: any = await tactical.runScript("srv-01", "Get-Process");
      expect(r.ok).toBe(false);
      expect(r.delivered).toBe(false);
      expect(r.id).toBeNull();
      expect(r.status).toBe(0);
      const { classifyProviderDelivery } = await import("./provider-receipt.js");
      expect(classifyProviderDelivery(r, "tactical")).toMatchObject({
        outcome: "not-delivered", delivered: false, reason: "unreachable", retryable: true, requestSent: true, providerStatus: null,
      });
    });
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
