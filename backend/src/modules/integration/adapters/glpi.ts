/**
 * GLPI adapter — real initSession + POST /apirest.php/Ticket when GLPI_URL+APP_TOKEN+USER_TOKEN set, else stub
 * Air-gapped: stub if env missing; Windows-native without Docker still works.
 */
import { readIntegrationConfig } from '../../../lib/integration-credentials.js';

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
  status?: number | null;
  id?: number | string;
  url?: string;
  error?: string;
  /** BE-045: true ONLY on the arm that made no request because nothing is configured. */
  notConfigured?: boolean;
  /** BE-045: `false` when a 2xx body says the ticket was not created. */
  bodyOk?: boolean;
}

async function getGlpiConfig(): Promise<{ url: string; appToken: string; userToken: string } | null> {
  const cfg = await readIntegrationConfig('glpi');
  const url = (cfg.url || "").trim().replace(/\/+$/, "");
  const appToken = (cfg.appToken || "").trim();
  const userToken = (cfg.userToken || "").trim();
  if (!url || !appToken || !userToken) return null;
  return { url, appToken, userToken };
}

/**
 * BE-045: report the status ALONGSIDE the session token. The old signature
 * returned `string | null`, so every failure collapsed to "no token" and the
 * dispatch arm answered a hard-coded `status: 401` for what could have been a
 * 403, a 500, or a host that never answered — three different operator
 * problems reported as one, and one of them (a dead host) as a credential
 * problem.
 */
async function initSession(cfg: { url: string; appToken: string; userToken: string }): Promise<{ token: string | null; status: number }> {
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
    if (!res.ok) return { token: null, status: res.status };
    const j: any = await res.json().catch(() => null);
    const token = j?.session_token || j?.sessionToken || j?.token;
    return { token: token ? String(token) : null, status: res.status };
  } catch {
    // No response at all. `0` is the only honest report and the delivery receipt
    // reads it as `unreachable` rather than as a credential refusal.
    return { token: null, status: 0 };
  }
}

export async function testConnection(): Promise<GlpiTestResult> {
  const start = Date.now();
  const cfg = await getGlpiConfig();
  if (!cfg) {
    return { ok: true, latency: Date.now() - start, stub: true, url: "stub://glpi" };
  }
  // Try initSession
  const session = await initSession(cfg);
  const latency = Date.now() - start;
  if (session.token) {
    const token = session.token;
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
  const cfg = await getGlpiConfig();
  if (!cfg) {
    // BE-045: no request was made, so no ticket exists. The old arm minted a
    // RANDOM ticket number and a `.../ticket.form.php?id=<n>` URL — a fabricated
    // receipt that looks exactly like a real GLPI ticket, for a GLPI that was
    // never contacted. A random id is the most dangerous kind of lie on this
    // route: it survives a manual eyeball of the answer.
    return { delivered: false, provider: "glpi", stub: true, notConfigured: true, status: null };
  }
  const session = await initSession(cfg);
  if (!session.token) {
    // The REAL status, not a hard-coded 401 (see initSession).
    return { delivered: false, provider: "glpi", stub: false, status: session.status, error: `initSession failed (GLPI answered ${session.status || 'nothing'})` };
  }
  const sessionToken = session.token;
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
    const text = await res.text().catch(() => "");
    let j: any = {};
    try { j = JSON.parse(text) || {}; } catch {}
    // BE-045: a success status whose body says `ok: false` is an error in a
    // success envelope, and a success status with NO ticket id is not a ticket.
    // The old arm invented an id in both cases.
    const bodyOk = typeof j.ok === "boolean" ? j.ok : undefined;
    const realId = j?.id ?? j?.ticket?.id;
    if ((res.ok || res.status === 201) && bodyOk !== false && realId != null) {
      return { delivered: true, provider: "glpi", stub: false, status: res.status, id: realId, url: `${cfg.url}/front/ticket.form.php?id=${realId}`, ...(bodyOk === undefined ? {} : { bodyOk }) };
    }
    return {
      delivered: false, provider: "glpi", stub: false, status: res.status,
      error: (bodyOk === false
        ? `GLPI answered ${res.status} with ok:false`
        : realId == null ? `GLPI answered ${res.status} with no ticket id` : `GLPI answered ${res.status}`) + (text ? `: ${text.slice(0, 200)}` : ""),
      ...(bodyOk === undefined ? {} : { bodyOk }),
    };
  } catch (e: any) {
    // A request went out and never came back.
    return { delivered: false, provider: "glpi", stub: false, status: 0, error: String(e).slice(0, 200) };
  }
}

export default { testConnection, dispatch, getHealth };
