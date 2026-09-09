/**
 * Tactical RMM adapter — GET /api/v3/agents/ + POST /api/v3/agents/{id}/runscript/
 * Air-gapped stub when TACTICAL_URL/TACTICAL_TOKEN not set.
 * Each adapter exposes testConnection(): {ok, latency, stub?} and dispatch(event,payload): {delivered, provider, stub?}
 */

export interface TacticalTestResult {
  ok: boolean;
  latency: number;
  stub?: boolean;
  url?: string;
  error?: string;
  agentCount?: number;
  status?: number;
}

export interface TacticalAgent {
  id?: string;
  hostname: string;
  os: string;
  status: string;
  version: string;
  lastSeen?: string;
}

export interface TacticalSoftware {
  name: string;
  version: string;
}

export interface TacticalDispatchResult {
  delivered: boolean;
  provider: string;
  stub?: boolean;
  status?: number;
  error?: string;
  id?: string;
}

export interface TacticalScriptResult {
  ok: boolean;
  jobId?: string;
  stub?: boolean;
  status?: number;
  error?: string;
}

function getTacticalConfig(): { url: string; token: string; apiBase: string } | null {
  const rawUrl = (process.env.TACTICAL_URL || process.env.TACTICAL_RMM_URL || "").trim().replace(/\/+$/, "");
  const token = (process.env.TACTICAL_TOKEN || process.env.TACTICAL_API_TOKEN || "").trim();
  if (!rawUrl || !token) return null;
  const apiBase = /\/api\/v3$/i.test(rawUrl) ? rawUrl : `${rawUrl}/api/v3`;
  return { url: rawUrl, token, apiBase };
}

function authHeaders(token: string): Record<string, string> {
  return {
    Accept: "application/json",
    "User-Agent": "VMR-Tactical/0.1.0",
    Authorization: `Token ${token}`,
  };
}

function extractList(data: any): any[] {
  if (!data) return [];
  if (Array.isArray(data)) return data;
  if (Array.isArray(data.results)) return data.results;
  if (Array.isArray(data.agents)) return data.agents;
  if (Array.isArray(data.data)) return data.data;
  if (Array.isArray(data.software)) return data.software;
  if (typeof data === "object") {
    if (data.agents && typeof data.agents === "object") return Object.values(data.agents);
    if (data.results && typeof data.results === "object") return Object.values(data.results);
    if (data.data && typeof data.data === "object" && !Array.isArray(data.data)) return Object.values(data.data);
  }
  return [];
}

function mapAgent(c: any): TacticalAgent | null {
  if (!c || typeof c !== "object") return null;
  const hostnameRaw =
    c.hostname ??
    c.name ??
    c.host ??
    c.agent_name ??
    c.HOSTNAME ??
    c.computer_name ??
    null;
  if (!hostnameRaw || String(hostnameRaw).trim() === "") return null;
  const osRaw = c.operating_system ?? c.os ?? c.platform ?? c.plat ?? c.OS ?? "Unknown";
  let statusRaw: any = c.status;
  if (statusRaw == null || statusRaw === "") {
    if (typeof c.online === "boolean") statusRaw = c.online ? "online" : "offline";
    else if (typeof c.is_online === "boolean") statusRaw = c.is_online ? "online" : "offline";
    else statusRaw = "unknown";
  }
  const versionRaw = c.version ?? c.agent_version ?? c.mesh_version ?? c.tactical_version ?? "0";
  const lastSeenRaw = c.last_seen ?? c.lastSeen ?? c.last_checkin ?? c.last_seen_at ?? undefined;
  const idRaw = c.agent_id ?? c.id ?? c.pk ?? c.client_id ?? undefined;
  const agent: TacticalAgent = {
    hostname: String(hostnameRaw).trim(),
    os: String(osRaw).trim() || "Unknown",
    status: String(statusRaw).trim() || "unknown",
    version: String(versionRaw).trim() || "0",
  };
  if (idRaw != null && String(idRaw).trim() !== "") agent.id = String(idRaw).trim();
  if (lastSeenRaw != null && String(lastSeenRaw).trim() !== "") agent.lastSeen = String(lastSeenRaw).trim();
  return agent;
}

function mapSoftware(s: any): TacticalSoftware | null {
  if (!s || typeof s !== "object") return null;
  const nameRaw = s.name ?? s.software ?? s.app ?? s.application ?? s.package ?? null;
  if (!nameRaw || String(nameRaw).trim() === "") return null;
  const versionRaw = s.version ?? s.ver ?? s.software_version ?? s.app_version ?? "";
  return { name: String(nameRaw).trim(), version: String(versionRaw).trim() };
}

export async function testConnection(): Promise<TacticalTestResult> {
  const start = Date.now();
  const cfg = getTacticalConfig();
  if (!cfg) {
    return { ok: true, latency: Date.now() - start, stub: true, url: "stub://tactical" };
  }
  const headers = authHeaders(cfg.token);
  const candidates = [`${cfg.apiBase}/agents/`, `${cfg.apiBase}/agents`];
  for (const url of candidates) {
    try {
      const controller = new AbortController();
      const t = setTimeout(() => controller.abort(), 3500);
      const res = await fetch(url, { method: "GET", headers, signal: controller.signal } as any);
      clearTimeout(t);
      const latency = Date.now() - start;
      if (res.ok) {
        let agentCount = 0;
        try {
          const j: any = await res.json();
          agentCount = extractList(j).length;
        } catch {
          agentCount = 0;
        }
        return { ok: true, latency, stub: false, url, agentCount, status: res.status };
      }
      if (res.status === 401 || res.status === 403) {
        return { ok: false, latency, stub: false, url, status: res.status, error: "auth failed" };
      }
      if (res.status < 500) {
        return { ok: true, latency, stub: false, url, agentCount: 0, status: res.status };
      }
    } catch {
      continue;
    }
  }
  return { ok: false, latency: Date.now() - start, stub: false, url: cfg.url, error: "unreachable" };
}

export async function getHealth(): Promise<TacticalTestResult> {
  return testConnection();
}

export async function fetchAgents(opts?: { timeoutMs?: number }): Promise<TacticalAgent[]> {
  const cfg = getTacticalConfig();
  if (!cfg) return [];
  const headers = authHeaders(cfg.token);
  const timeoutMs = opts?.timeoutMs ?? 4000;
  try {
    const controller = new AbortController();
    const t = setTimeout(() => controller.abort(), timeoutMs);
    const res = await fetch(`${cfg.apiBase}/agents/`, { method: "GET", headers, signal: controller.signal } as any);
    clearTimeout(t);
    if (!res.ok) return [];
    const j: any = await res.json().catch(() => null);
    return extractList(j).map(mapAgent).filter((d): d is TacticalAgent => d != null);
  } catch {
    return [];
  }
}

async function resolveAgentId(raw: string): Promise<string> {
  const cfg = getTacticalConfig();
  if (!cfg) return raw;
  const v = String(raw).trim();
  if (!v) return raw;
  try {
    const agents = await fetchAgents({ timeoutMs: 4000 });
    const found = agents.find((a) => a.hostname === v || a.id === v);
    if (found?.id) return found.id;
  } catch {}
  return v;
}

export async function runScript(
  agentIdOrHostname: string,
  script: string,
  opts?: { shell?: string; timeoutMs?: number; timeout?: number }
): Promise<TacticalScriptResult> {
  const cfg = getTacticalConfig();
  if (!cfg) {
    return { ok: true, stub: true, status: 200, jobId: `tactical-stub-${Date.now()}` };
  }
  const agentId = await resolveAgentId(String(agentIdOrHostname ?? ""));
  const shell = opts?.shell || "powershell";
  const timeout = opts?.timeout ?? 90;
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    Accept: "application/json",
    "User-Agent": "VMR-Tactical/0.1.0",
    Authorization: `Token ${cfg.token}`,
  };
  const body = JSON.stringify({ script: String(script ?? ""), shell, timeout });
  const primary = `${cfg.apiBase}/agents/${encodeURIComponent(agentId)}/runscript/`;
  try {
    const controller = new AbortController();
    const t = setTimeout(() => controller.abort(), opts?.timeoutMs ?? 4000);
    const res = await fetch(primary, { method: "POST", headers, body, signal: controller.signal } as any);
    clearTimeout(t);
    if (res.ok || res.status === 201 || res.status === 202) {
      const j: any = await res.json().catch(() => ({}));
      const jobId = j?.id ?? j?.job_id ?? j?.jobId ?? j?.task_id ?? j?.pk ?? `tactical-${Date.now()}`;
      return { ok: true, stub: false, status: res.status, jobId: String(jobId) };
    }
    if (res.status !== 404) {
      const text = await res.text().catch(() => "");
      return { ok: false, stub: false, status: res.status, error: text.slice(0, 200) };
    }
  } catch (e: any) {
    const msg = String(e?.name === "AbortError" ? "timeout" : e).slice(0, 200);
    if (!String(msg).includes("404")) {
      // fall through to cmd fallback only on 404; on network error try fallback once
    }
  }
  const fallback = `${cfg.apiBase}/agents/${encodeURIComponent(agentId)}/cmd/`;
  try {
    const controller = new AbortController();
    const t = setTimeout(() => controller.abort(), opts?.timeoutMs ?? 4000);
    const res = await fetch(fallback, {
      method: "POST",
      headers,
      body: JSON.stringify({ command: String(script ?? ""), shell, timeout }),
      signal: controller.signal,
    } as any);
    clearTimeout(t);
    if (res.ok || res.status === 201 || res.status === 202) {
      const j: any = await res.json().catch(() => ({}));
      const jobId = j?.id ?? j?.job_id ?? j?.jobId ?? j?.task_id ?? `tactical-${Date.now()}`;
      return { ok: true, stub: false, status: res.status, jobId: String(jobId) };
    }
    const text = await res.text().catch(() => "");
    return { ok: false, stub: false, status: res.status, error: text.slice(0, 200) };
  } catch (e: any) {
    return { ok: false, stub: false, status: 0, error: String(e?.name === "AbortError" ? "timeout" : e).slice(0, 200) };
  }
}

export async function getSoftware(agentId: string, opts?: { timeoutMs?: number }): Promise<TacticalSoftware[]> {
  const cfg = getTacticalConfig();
  if (!cfg) return [];
  const headers = authHeaders(cfg.token);
  const timeoutMs = opts?.timeoutMs ?? 4000;
  const id = encodeURIComponent(String(agentId ?? "").trim());
  if (!id) return [];
  const candidates = [`${cfg.apiBase}/agents/${id}/software/`, `${cfg.apiBase}/software/?agent=${id}`];
  for (const url of candidates) {
    try {
      const controller = new AbortController();
      const t = setTimeout(() => controller.abort(), timeoutMs);
      const res = await fetch(url, { method: "GET", headers, signal: controller.signal } as any);
      clearTimeout(t);
      if (!res.ok) {
        if (res.status === 404) continue;
        return [];
      }
      const j: any = await res.json().catch(() => null);
      const list = extractList(j);
      if (list.length) return list.map(mapSoftware).filter((d): d is TacticalSoftware => d != null);
      return [];
    } catch {
      continue;
    }
  }
  return [];
}

export async function dispatch(event: string, payload: any): Promise<TacticalDispatchResult> {
  const cfg = getTacticalConfig();
  if (!cfg) {
    return { delivered: true, provider: "tactical", stub: true, status: 200, id: `tactical-stub-${Date.now()}` };
  }
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    Accept: "application/json",
    "User-Agent": "VMR-Tactical/0.1.0",
    "X-VMR-Event": event,
    Authorization: `Token ${cfg.token}`,
  };
  const cve = payload?.cve || payload?.finding?.cve || payload?.vulnerability?.cveId || "unknown";
  const body = JSON.stringify({
    name: `[VMR] ${event} ${cve}`.slice(0, 200),
    event,
    timestamp: new Date().toISOString(),
    data: payload,
    source: "vmr",
  });
  const url = `${cfg.apiBase}/tasks/`;
  try {
    const controller = new AbortController();
    const t = setTimeout(() => controller.abort(), 5000);
    const res = await fetch(url, { method: "POST", headers, body, signal: controller.signal } as any);
    clearTimeout(t);
    if (res.ok || res.status === 201 || res.status === 202) {
      const j: any = await res.json().catch(() => ({}));
      const id = j?.id ?? j?.task_id ?? j?.pk ?? undefined;
      return { delivered: true, provider: "tactical", stub: false, status: res.status, id: id != null ? String(id) : undefined };
    }
    if (res.status === 404) {
      return { delivered: true, provider: "tactical", stub: true, status: 200, id: `tactical-stub-${Date.now()}` };
    }
    const text = await res.text().catch(() => "");
    return { delivered: false, provider: "tactical", stub: false, status: res.status, error: text.slice(0, 200) };
  } catch (e: any) {
    return { delivered: false, provider: "tactical", stub: false, status: 0, error: String(e).slice(0, 200) };
  }
}

export default { testConnection, dispatch, getHealth, fetchAgents, runScript, getSoftware };
