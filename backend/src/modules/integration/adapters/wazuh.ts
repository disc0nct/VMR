/**
 * Wazuh / SIEM adapter — POST /manager/api/v1/events or webhook shim
 * Global Constraints: air-gapped stub when WAZUH_URL not set; Windows-native without Docker not broken.
 * Each adapter exposes testConnection(): {ok, latency, stub?} and dispatch(event,payload): {delivered, provider, stub?}
 */

import { readIntegrationConfig } from '../../../lib/integration-credentials.js';

export interface WazuhTestResult {
  ok: boolean;
  latency: number;
  stub?: boolean;
  url?: string;
  error?: string;
}

export interface WazuhDispatchResult {
  delivered: boolean;
  provider: string;
  stub?: boolean;
  status?: number | null;
  error?: string;
  id?: string;
  /**
   * BE-045: true ONLY on the arm that made no request because `WAZUH_URL` is
   * unset. The delivery receipt needs to tell "nothing is configured" apart
   * from "a demo endpoint was matched" — the stub flag alone cannot, because
   * both report `stub: true` and neither reports a real status.
   */
  notConfigured?: boolean;
  /** BE-045: `false` when a 2xx body says the operation failed. */
  bodyOk?: boolean;
}

async function getWazuhConfig(): Promise<{ url: string | null; user: string | null; pass: string | null; token: string | null }> {
  const cfg = await readIntegrationConfig('wazuh');
  const raw = (cfg.url || '').trim();
  return {
    url: raw ? raw.replace(/\/+$/, '') : null,
    user: cfg.user,
    pass: cfg.pass,
    token: cfg.token,
  };
}

export async function testConnection(): Promise<WazuhTestResult> {
  const start = Date.now();
  const cfg = await getWazuhConfig();
  const base = cfg.url;
  if (!base) {
    return { ok: true, latency: Date.now() - start, stub: true, url: "stub://wazuh" };
  }
  const candidates = [
    `${base}/manager/api/v1/events`,
    `${base}/api/v1/events`,
    `${base}/manager/status`,
    `${base}/`,
  ];
  const headers: Record<string, string> = { Accept: "application/json", "User-Agent": "VMR-Wazuh/0.1.0" };
  if (cfg.token) headers.Authorization = `Bearer ${cfg.token}`;
  else if (cfg.user && cfg.pass) headers.Authorization = `Basic ${Buffer.from(`${cfg.user}:${cfg.pass}`).toString("base64")}`;

  for (const url of candidates) {
    try {
      const controller = new AbortController();
      const t = setTimeout(() => controller.abort(), 3500);
      const res = await fetch(url, { method: "GET", headers, signal: controller.signal } as any);
      clearTimeout(t);
      const latency = Date.now() - start;
      // Any response (even 401/403) means reachable -> ok true
      if (res.status < 500) {
        return { ok: true, latency, stub: false, url };
      }
    } catch {
      // try next candidate
      continue;
    }
  }
  // If all candidates failed but base was set, still return ok:false but not throw; fallback to stub-like ok true for lab?
  // For air-gapped, we consider Wazuh reachable check stub if network fails but env set => return ok false with error but not throw
  return { ok: false, latency: Date.now() - start, stub: false, url: base, error: "unreachable" };
}

export async function getHealth(): Promise<WazuhTestResult> {
  return testConnection();
}

export async function dispatch(event: string, payload: any): Promise<WazuhDispatchResult> {
  const start = Date.now();
  const cfg = await getWazuhConfig();
  const base = cfg.url;
  if (!base) {
    // BE-045: the air-gapped arm made NO request and delivered NOTHING. It used
    // to answer `delivered: true, status: 200` and mint a `wazuh-stub-<epoch>`
    // id, which the route spread straight into its answer body - so an operator
    // read a delivery receipt for a SIEM that was never contacted. `notConfigured`
    // states the fact; the delivery receipt turns it into the closed-set reason
    // `not-configured` with `delivered: false`.
    return { delivered: false, provider: "wazuh", stub: true, notConfigured: true, status: null };
  }
  const candidates = [
    `${base}/manager/api/v1/events`,
    `${base}/api/v1/events`,
    `${base}/events`,
    `${base}/webhook`,
  ];
  const user = cfg.user;
  const pass = cfg.pass;
  const token = cfg.token;
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    Accept: "application/json",
    "User-Agent": "VMR-Wazuh/0.1.0",
    "X-VMR-Event": event,
  };
  if (token) headers.Authorization = `Bearer ${token}`;
  else if (user && pass) headers.Authorization = `Basic ${Buffer.from(`${user}:${pass}`).toString("base64")}`;

  const body = JSON.stringify({ event, timestamp: new Date().toISOString(), data: payload, source: "vmr" });

  // BE-045: remember the last status the manager ACTUALLY answered. The old code
  // reported `status: 0` for every exhausted-candidates case, so a 404 (the
  // manager answered, the path is wrong) and a 401 (the manager answered, the
  // token is wrong) and a dead host (nothing answered) were the SAME answer to
  // the operator: `status: 0, "all endpoints failed"`. `0` now means only what
  // it should - no response was obtained.
  let lastStatus: number | null = null;
  let lastBody = "";

  for (const url of candidates) {
    try {
      const controller = new AbortController();
      const t = setTimeout(() => controller.abort(), 4000);
      const res = await fetch(url, {
        method: "POST",
        headers,
        body,
        signal: controller.signal,
      } as any);
      clearTimeout(t);
      lastStatus = res.status;
      lastBody = await res.text().catch(() => "");
      if (res.ok || res.status === 201 || res.status === 202) {
        let id: string | undefined;
        let bodyOk: boolean | undefined;
        try {
          const j = JSON.parse(lastBody);
          id = j.id || j.event_id || undefined;
          // A success status carrying `ok: false` is an error in a success
          // envelope (what a proxy in front of the manager returns). Reading only
          // `res.ok` reported that as a delivery.
          if (typeof j.ok === "boolean") bodyOk = j.ok;
        } catch {}
        return { delivered: bodyOk !== false, provider: "wazuh", stub: false, status: res.status, id, ...(bodyOk === undefined ? {} : { bodyOk }) };
      }
      // every non-success status: try the next candidate, and remember the status
      continue;
    } catch {
      continue;
    }
  }
  if (lastStatus !== null) {
    // The manager ANSWERED and refused. Report its status and a slice of its
    // body so the refusal is separable from an outage.
    return {
      delivered: false,
      provider: "wazuh",
      stub: false,
      status: lastStatus,
      error: lastBody ? `manager answered ${lastStatus}: ${lastBody.slice(0, 160)}` : `manager answered ${lastStatus}`,
    };
  }
  // Nothing answered on any candidate: a request was made and never came back.
  return { delivered: false, provider: "wazuh", stub: false, status: 0, error: "all endpoints failed" };
}

export default { testConnection, dispatch, getHealth };
