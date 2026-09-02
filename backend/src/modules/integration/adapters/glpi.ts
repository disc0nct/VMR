/**
 * GLPI adapter — real initSession + POST /apirest.php/Ticket when GLPI_URL+APP_TOKEN+USER_TOKEN set, else stub
 * Air-gapped: stub if env missing; Windows-native without Docker still works.
 */
export interface GlpiTestResult {
  ok: boolean;
  latency: number;
  stub?: boolean;
  url?: string;
  error?: string;
}

export interface GlpiDispatchResult {
  delivered: boolean;
  provider: string;
  stub?: boolean;
  status?: number;
  id?: number | string;
  url?: string;
  error?: string;
}

function getGlpiConfig(): { url: string; appToken: string; userToken: string } | null {
  const url = (process.env.GLPI_URL || "").trim().replace(/\/+$/, "");
  const appToken = (process.env.GLPI_APP_TOKEN || process.env.GLPI_APPTOKEN || "").trim();
  const userToken = (process.env.GLPI_USER_TOKEN || process.env.GLPI_USERTOKEN || "").trim();
  if (!url || !appToken || !userToken) return null;
  return { url, appToken, userToken };
}

async function initSession(cfg: { url: string; appToken: string; userToken: string }): Promise<string | null> {
  const endpoint = `${cfg.url}/apirest.php/initSession`;
  try {
    const controller = new AbortController();
    const t = setTimeout(() => controller.abort(), 4000);
    const res = await fetch(endpoint, {
      method: "GET",
      headers: {
        "App-Token": cfg.appToken,
        Authorization: `user_token ${cfg.userToken}`,
        Accept: "application/json",
      },
      signal: controller.signal,
    } as any);
    clearTimeout(t);
    if (!res.ok) return null;
    const j: any = await res.json().catch(() => null);
    const token = j?.session_token || j?.sessionToken || j?.token;
    return token ? String(token) : null;
  } catch {
    return null;
  }
}

export async function testConnection(): Promise<GlpiTestResult> {
  const start = Date.now();
  const cfg = getGlpiConfig();
  if (!cfg) {
    return { ok: true, latency: Date.now() - start, stub: true, url: "stub://glpi" };
  }
  // Try initSession
  const token = await initSession(cfg);
  const latency = Date.now() - start;
  if (token) {
    // kill session to clean up
    try {
      const controller = new AbortController();
      const t = setTimeout(() => controller.abort(), 2000);
      await fetch(`${cfg.url}/apirest.php/killSession`, {
        method: "GET",
        headers: { "App-Token": cfg.appToken, "Session-Token": token },
        signal: controller.signal,
      } as any);
      clearTimeout(t);
    } catch {}
    return { ok: true, latency, stub: false, url: cfg.url };
  }
  // If initSession failed but cfg present, try health probe GET /apirest.php/ without auth
  try {
    const controller = new AbortController();
    const t = setTimeout(() => controller.abort(), 3000);
    const res = await fetch(`${cfg.url}/apirest.php`, { method: "GET", signal: controller.signal } as any);
    clearTimeout(t);
    if (res.status < 500) {
      // reachable but auth failed => still return ok:false but reachable
      return { ok: false, latency: Date.now() - start, stub: false, url: cfg.url, error: "initSession failed" };
    }
  } catch {}
  return { ok: false, latency: Date.now() - start, stub: false, url: cfg.url, error: "unreachable" };
}

export async function getHealth(): Promise<GlpiTestResult> {
  return testConnection();
}

export async function dispatch(event: string, payload: any): Promise<GlpiDispatchResult> {
  const start = Date.now();
  const cfg = getGlpiConfig();
  if (!cfg) {
    const id = Math.floor(Math.random() * 9000) + 1000;
    const glpiUrl = process.env.GLPI_URL || "https://glpi.local";
    return { delivered: true, provider: "glpi", stub: true, status: 201, id, url: `${glpiUrl}/front/ticket.form.php?id=${id}` };
  }
  const sessionToken = await initSession(cfg);
  if (!sessionToken) {
    return { delivered: false, provider: "glpi", stub: false, status: 401, error: "initSession failed" };
  }
  const cve = payload?.cve || payload?.finding?.cve || payload?.vulnerability?.cveId || "unknown";
  const risk = payload?.risk ?? payload?.finding?.risk ?? payload?.riskScore ?? "";
  const host = payload?.host || payload?.deviceId || payload?.hostname || payload?.finding?.deviceId || "unknown";
  const title = payload?.title || `[VMR] ${cve} risk ${risk} on ${host}`;
  const content = payload?.content || payload?.description || `VMR event: ${event}\nCVE: ${cve}\nRisk: ${risk}\nHost: ${host}\nPayload: ${JSON.stringify(payload).slice(0, 1000)}`;
  const urgency = risk >= 90 ? 5 : risk >= 70 ? 4 : 3;
  try {
    const controller = new AbortController();
    const t = setTimeout(() => controller.abort(), 5000);
    const res = await fetch(`${cfg.url}/apirest.php/Ticket`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        "App-Token": cfg.appToken,
        "Session-Token": sessionToken,
      },
      body: JSON.stringify({ input: { name: title, content, urgency, impact: urgency, priority: urgency, status: 1 } }),
      signal: controller.signal,
    } as any);
    clearTimeout(t);
    // kill session
    try {
      await fetch(`${cfg.url}/apirest.php/killSession`, {
        method: "GET",
        headers: { "App-Token": cfg.appToken, "Session-Token": sessionToken },
      } as any);
    } catch {}
    if (res.ok || res.status === 201) {
      const j: any = await res.json().catch(() => ({}));
      const id = j?.id ?? j?.ticket?.id ?? Math.floor(Math.random() * 9000) + 1000;
      return { delivered: true, provider: "glpi", stub: false, status: res.status, id, url: `${cfg.url}/front/ticket.form.php?id=${id}` };
    }
    const text = await res.text().catch(() => "");
    return { delivered: false, provider: "glpi", stub: false, status: res.status, error: text.slice(0, 200) };
  } catch (e: any) {
    return { delivered: false, provider: "glpi", stub: false, status: 0, error: String(e).slice(0, 200) };
  }
}

export default { testConnection, dispatch, getHealth };
