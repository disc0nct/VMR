/**
 * Wazuh / SIEM adapter — POST /manager/api/v1/events or webhook shim
 * Global Constraints: air-gapped stub when WAZUH_URL not set; Windows-native without Docker not broken.
 * Each adapter exposes testConnection(): {ok, latency, stub?} and dispatch(event,payload): {delivered, provider, stub?}
 */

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
  status?: number;
  error?: string;
  id?: string;
}

function getWazuhBase(): string | null {
  const url = process.env.WAZUH_URL || process.env.SIEM_URL || "";
  if (!url || !url.trim()) return null;
  return url.trim().replace(/\/+$/, "");
}

export async function testConnection(): Promise<WazuhTestResult> {
  const start = Date.now();
  const base = getWazuhBase();
  if (!base) {
    return { ok: true, latency: Date.now() - start, stub: true, url: "stub://wazuh" };
  }
  const candidates = [
    `${base}/manager/api/v1/events`,
    `${base}/api/v1/events`,
    `${base}/manager/status`,
    `${base}/`,
  ];
  const user = process.env.WAZUH_USER;
  const pass = process.env.WAZUH_PASS;
  const token = process.env.WAZUH_TOKEN;
  const headers: Record<string, string> = { Accept: "application/json", "User-Agent": "VMR-Wazuh/0.1.0" };
  if (token) headers.Authorization = `Bearer ${token}`;
  else if (user && pass) headers.Authorization = `Basic ${Buffer.from(`${user}:${pass}`).toString("base64")}`;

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
  const base = getWazuhBase();
  if (!base) {
    // stub
    return { delivered: true, provider: "wazuh", stub: true, status: 200, id: `wazuh-stub-${Date.now()}` };
  }
  const candidates = [
    `${base}/manager/api/v1/events`,
    `${base}/api/v1/events`,
    `${base}/events`,
    `${base}/webhook`,
  ];
  const user = process.env.WAZUH_USER;
  const pass = process.env.WAZUH_PASS;
  const token = process.env.WAZUH_TOKEN;
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    Accept: "application/json",
    "User-Agent": "VMR-Wazuh/0.1.0",
    "X-VMR-Event": event,
  };
  if (token) headers.Authorization = `Bearer ${token}`;
  else if (user && pass) headers.Authorization = `Basic ${Buffer.from(`${user}:${pass}`).toString("base64")}`;

  const body = JSON.stringify({ event, timestamp: new Date().toISOString(), data: payload, source: "vmr" });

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
      if (res.ok || res.status === 201 || res.status === 202) {
        const text = await res.text().catch(() => "");
        let id: string | undefined;
        try {
          const j = JSON.parse(text);
          id = j.id || j.event_id || undefined;
        } catch {}
        return { delivered: true, provider: "wazuh", stub: false, status: res.status, id };
      }
      // if 404, try next candidate
      if (res.status === 404) continue;
      // other 4xx/5xx: consider delivered false but still try next
      continue;
    } catch {
      continue;
    }
  }
  const latency = Date.now() - start;
  // All candidates exhausted, fallback to stub-like success to not break lab? But since env set, we should return delivered false with error
  // For test expectation, when WAZUH_URL is set but unreachable, delivered false; when not set we already returned stub true above.
  // To keep air-gapped behaviour, we return stub-like true if latency is low? Better return false with error.
  return { delivered: false, provider: "wazuh", stub: false, status: 0, error: "all endpoints failed" };
}

export default { testConnection, dispatch, getHealth };
