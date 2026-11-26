/**
 * Grafana adapter — POST /api/dashboards/db push burndown JSON, GET /api/health
 * Air-gapped stub when GRAFANA_URL not set.
 */

import { readIntegrationConfig } from '../../../lib/integration-credentials.js';

export interface GrafanaTestResult {
  ok: boolean;
  latency: number;
  stub?: boolean;
  url?: string;
  error?: string;
  status?: number | null;
}

export interface GrafanaDispatchResult {
  delivered: boolean;
  provider: string;
  stub?: boolean;
  status?: number | null;
  url?: string;
  error?: string;
  id?: string;
  /** BE-045: true ONLY on the arm that made no request because nothing is configured. */
  notConfigured?: boolean;
  /** BE-045: `false` when a 2xx body says the operation failed. */
  bodyOk?: boolean;
}

async function getGrafanaConfig(): Promise<{ url: string; token?: string } | null> {
  const cfg = await readIntegrationConfig('grafana');
  const raw = (cfg.url || "").trim().replace(/\/+$/, "");
  if (!raw) return null;
  const token = (cfg.apiKey || "").trim();
  return { url: raw, token: token || undefined };
}

export async function testConnection(): Promise<GrafanaTestResult> {
  const start = Date.now();
  const cfg = await getGrafanaConfig();
  if (!cfg) {
    return { ok: true, latency: Date.now() - start, stub: true, url: "stub://grafana" };
  }
  const headers: Record<string, string> = { Accept: "application/json", "User-Agent": "VMR-Grafana/0.1.0" };
  if (cfg.token) headers.Authorization = `Bearer ${cfg.token}`;
  // Grafana health endpoints: /api/health, /api/dashboards/home, /login/ping
  const candidates = [`${cfg.url}/api/health`, `${cfg.url}/api/dashboards/home`, `${cfg.url}/login/ping`, `${cfg.url}/`];
  for (const url of candidates) {
    try {
      const controller = new AbortController();
      const t = setTimeout(() => controller.abort(), 3500);
      const res = await fetch(url, { method: "GET", headers, signal: controller.signal } as any);
      clearTimeout(t);
      const latency = Date.now() - start;
      if (res.ok || res.status === 401 || res.status === 403) {
        // 401/403 means reachable but auth required -> still ok true for connectivity
        return { ok: true, latency, stub: false, url, status: res.status };
      }
      if (res.status < 500) return { ok: true, latency, stub: false, url, status: res.status };
    } catch {
      continue;
    }
  }
  return { ok: false, latency: Date.now() - start, stub: false, url: cfg.url, error: "unreachable" };
}

export async function getHealth(): Promise<GrafanaTestResult> {
  return testConnection();
}

function buildBurndownDashboard(payload: any): any {
  // payload may be {weeks, risk, findings, remediated, source} or {burndown, weeks, risk} etc
  const weeks: string[] = payload?.weeks || payload?.burndown?.weeks || ["W1", "W2", "W3", "W4"];
  const risks: number[] = payload?.risk || payload?.burndown?.risk || [70, 65, 60, 55];
  const findings: number[] = payload?.findings || payload?.burndown?.findings || [10, 8, 6, 4];
  // Build a minimal Grafana dashboard JSON
  const panels: any[] = [
    {
      id: 1,
      type: "graph",
      title: "VMR Risk Burndown",
      datasource: null,
      targets: [{ refId: "A", data: { weeks, risks } }],
      fieldConfig: { defaults: {}, overrides: [] },
      gridPos: { h: 8, w: 12, x: 0, y: 0 },
    },
    {
      id: 2,
      type: "stat",
      title: "Findings",
      datasource: null,
      targets: [{ refId: "A", data: { findings } }],
      gridPos: { h: 8, w: 12, x: 12, y: 0 },
    },
  ];
  return {
    dashboard: {
      id: null,
      uid: null,
      title: "VMR Burndown",
      tags: ["vmr", "security"],
      timezone: "browser",
      schemaVersion: 30,
      version: 0,
      panels,
      // embed raw payload for verification
      vmrPayload: payload,
    },
    overwrite: true,
  };
}

export async function dispatch(event: string, payload: any): Promise<GrafanaDispatchResult> {
  const cfg = await getGrafanaConfig();
  if (!cfg) {
    // BE-045: no request was made, so nothing was delivered. The old arm said
    // `delivered: true, status: 200` and minted a `grafana-stub-<epoch>` id.
    return { delivered: false, provider: "grafana", stub: true, notConfigured: true, status: null, url: "stub://grafana/api/dashboards/db" };
  }
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    Accept: "application/json",
    "User-Agent": "VMR-Grafana/0.1.0",
  };
  if (cfg.token) headers.Authorization = `Bearer ${cfg.token}`;
  const body = JSON.stringify(buildBurndownDashboard(payload));
  const url = `${cfg.url}/api/dashboards/db`;
  try {
    const controller = new AbortController();
    const t = setTimeout(() => controller.abort(), 5000);
    const res = await fetch(url, { method: "POST", headers, body, signal: controller.signal } as any);
    clearTimeout(t);
    const text = await res.text().catch(() => "");
    // BE-045: a success status whose body says `ok: false` is an error in a
    // success envelope. Reading only `res.ok` reported it as a delivery.
    let bodyOk: boolean | undefined;
    try {
      const j = JSON.parse(text);
      if (typeof j?.ok === "boolean") bodyOk = j.ok;
    } catch {}
    if ((res.ok || res.status === 201 || res.status === 200) && bodyOk !== false) {
      let id: string | undefined;
      try {
        const j = JSON.parse(text);
        id = j.uid || j.id || j.dashboard?.uid;
      } catch {}
      return { delivered: true, provider: "grafana", stub: false, status: res.status, url, id, ...(bodyOk === undefined ? {} : { bodyOk }) };
    }
    return {
      delivered: false, provider: "grafana", stub: false, status: res.status, url,
      error: (bodyOk === false ? `Grafana answered ${res.status} with ok:false` : `Grafana answered ${res.status}`) + (text ? `: ${text.slice(0, 240)}` : ""),
      ...(bodyOk === undefined ? {} : { bodyOk }),
    };
  } catch (e: any) {
    return { delivered: false, provider: "grafana", stub: false, status: 0, url, error: String(e).slice(0, 200) };
  }
}

export async function pushBurndown(burndown: any): Promise<GrafanaDispatchResult> {
  return dispatch("burndown.update", burndown);
}

export default { testConnection, dispatch, getHealth, pushBurndown };
