/**
 * OCS Inventory adapter — shim for lab OCS Inventory (ocsinventory/ocsinventory-docker-image:2.12)
 * Maps OCS computers to VMR Device shape for inventory upsert.
 * Production fetches GET http://ocsinventory:80/ocsapi/v1/computers
 * Lab stub returns [] if OCS not reachable (Windows-native without Docker still works).
 */

import { readIntegrationConfig } from '../../../lib/integration-credentials.js';

export interface OCSDevice {
  id: string;
  hostname: string;
  os: string;
  osVersion: string;
  arch: string;
  ipAddress?: string;
  macAddress?: string;
  lastSeen?: string;
  group?: string;
  raw?: any;
}

export interface Device {
  hostname: string;
  os: string;
  osVersion: string;
  arch: string;
  ipAddress?: string;
  group?: string;
}

/**
 * Fetch inventory from OCS Inventory NG.
 * Endpoint: GET http://{host}/ocsapi/v1/computers
 * Auth: OCS API may require basic auth or token; we try unauthenticated first,
 * then with OCS_USER/OCS_PASS or OCS_TOKEN env vars.
 * Maps response to Device[] for `inventory` ingestor.
 */
export async function fetchOCSInventory(host: string, opts?: {
  username?: string;
  password?: string;
  token?: string;
  timeoutMs?: number;
  basePath?: string;
}): Promise<Device[]> {
  // host may be "ocsinventory", "ocsinventory:80", "http://ocsinventory:80", or "192.168.56.10"
  const cfg = await readIntegrationConfig('ocs');
  let base = (host || cfg.url || '').trim();
  if (!base.startsWith("http://") && !base.startsWith("https://")) {
    base = `http://${base}`;
  }
  // Normalize: remove trailing slash
  base = base.replace(/\/+$/, "");
  const basePath = opts?.basePath ?? "/ocsapi/v1/computers";
  // If host already contains a path, don't double-append
  const url = base.includes("/ocsapi") ? base : `${base}${basePath}`;

  const headers: Record<string, string> = {
    Accept: "application/json",
    "User-Agent": "VMR-OCS-Adapter/0.1.0",
  };

  // Auth: prefer explicit opts, then the encrypted integration settings, then
  // the environment fallback exposed by the same registry.
  const username = opts?.username ?? cfg.user ?? undefined;
  const password = opts?.password ?? cfg.pass ?? undefined;
  const token = opts?.token ?? cfg.token ?? undefined;
  if (token) {
    headers["Authorization"] = `Bearer ${token}`;
  } else if (username && password) {
    const auth = Buffer.from(`${username}:${password}`).toString("base64");
    headers["Authorization"] = `Basic ${auth}`;
  }

  const timeoutMs = opts?.timeoutMs ?? 4000;
  try {
    const controller = new AbortController();
    const t = setTimeout(() => controller.abort(), timeoutMs);
    const res = await fetch(url, {
      method: "GET",
      headers,
      signal: controller.signal,
    } as any);
    clearTimeout(t);
    if (!res.ok) {
      // OCS returns 401 if auth required; try alternative endpoint /ocsapi/computers
      if (res.status === 404) {
        const altUrl = `${base}/ocsapi/computers`;
        if (altUrl !== url) {
          return fetchOCSInventory(altUrl, opts);
        }
      }
      return [];
    }
    const text = await res.text();
    let data: any;
    try {
      data = JSON.parse(text);
    } catch {
      // OCS sometimes returns XML — try simple regex fallback
      const re = /<hostname>([^<]+)<\/hostname>/gi;
      const hosts: Device[] = [];
      let m: RegExpExecArray | null;
      while ((m = re.exec(text))) {
        hosts.push({ hostname: m[1].trim(), os: "Unknown", osVersion: "0", arch: "x64" });
      }
      return hosts;
    }

    // OCS API response shapes vary:
    // { computers: [{ id, name, osname, osversion, ipaddr, ... }] }
    // { rows: [...] } or array directly
    let computers: any[] = [];
    if (Array.isArray(data)) computers = data;
    else if (Array.isArray(data.computers)) computers = data.computers;
    else if (Array.isArray(data.rows)) computers = data.rows;
    else if (Array.isArray(data.data)) computers = data.data;
    else if (data.computers && typeof data.computers === "object") computers = Object.values(data.computers);
    else if (data.rows && typeof data.rows === "object") computers = Object.values(data.rows);
    else computers = [];

    const devices: Device[] = computers.map((c: any) => mapOCSComputerToDevice(c)).filter((d): d is Device => d != null);
    return devices;
  } catch {
    return [];
  }
}

function mapOCSComputerToDevice(c: any): Device | null {
  if (!c || typeof c !== "object") return null;
  // OCS fields: NAME, OSNAME, OSVERSION, IPADDR, MACADDR, ARCH, LASTCOME, etc. (upper or lower)
  const hostname =
    c.name ??
    c.NAME ??
    c.hostname ??
    c.HOSTNAME ??
    c.deviceid ??
    c.DEVICEID ??
    c.id ??
    null;
  if (!hostname || String(hostname).trim() === "") return null;

  const osRaw = c.osname ?? c.OSNAME ?? c.os ?? c.OS ?? "Unknown";
  const osVersionRaw = c.osversion ?? c.OSVERSION ?? c.osVersion ?? c.version ?? "0";
  const ipRaw = c.ipaddr ?? c.IPADDR ?? c.ipAddress ?? c.IP ?? c["IPADDR"] ?? undefined;
  const macRaw = c.macaddr ?? c.MACADDR ?? undefined;
  const archRaw = c.arch ?? c.ARCH ?? c.osarch ?? "x64";
  const groupRaw = c.tag ?? c.TAG ?? c.group ?? undefined;

  const device: Device = {
    hostname: String(hostname).trim(),
    os: String(osRaw).trim() || "Unknown",
    osVersion: String(osVersionRaw).trim() || "0",
    arch: String(archRaw).trim() || "x64",
    group: groupRaw ? String(groupRaw).trim() : "default",
  };
  if (ipRaw) device.ipAddress = String(ipRaw).trim();
  // Include mac as fallback if no ip
  else if (macRaw) device.ipAddress = String(macRaw).trim();

  return device;
}

/**
 * Test connection to OCS — tries GET /ocsapi/v1/computers with short timeout.
 * Stub when OCS_URL not set or host unreachable (Windows-native without Docker still ok).
 */
export async function testConnection(opts?: { host?: string; timeoutMs?: number }): Promise<{ ok: boolean; latency: number; stub?: boolean; url?: string; error?: string }> {
  const start = Date.now();
  const cfg = await readIntegrationConfig('ocs');
  const host = opts?.host || cfg.url || "";
  if (!host) {
    return { ok: true, latency: Date.now() - start, stub: true, url: "stub://ocs" };
  }
  try {
    const devices = await fetchOCSInventory(host, { timeoutMs: opts?.timeoutMs ?? 2500 });
    // fetchOCSInventory returns [] on failure but still reachable if it didn't throw; we consider reachable if no throw
    // If host was set but we got [] we still treat as ok:false? But for stub semantics, we want ok:false when unreachable and env set
    // Let's probe directly with fetch to distinguish
    const base = host.startsWith("http") ? host : `http://${host}`;
    const controller = new AbortController();
    const t = setTimeout(() => controller.abort(), opts?.timeoutMs ?? 2500);
    const res = await fetch(`${base.replace(/\/+$/, "")}/ocsapi/v1/computers`, {
      method: "GET",
      headers: { Accept: "application/json", "User-Agent": "VMR-OCS/0.1.0" },
      signal: controller.signal,
    } as any);
    clearTimeout(t);
    if (res.status < 500) {
      return { ok: true, latency: Date.now() - start, stub: false, url: host };
    }
    return { ok: false, latency: Date.now() - start, stub: false, url: host, error: `status ${res.status}` };
  } catch (e: any) {
    return { ok: false, latency: Date.now() - start, stub: false, url: host, error: String(e).slice(0, 120) };
  }
}

export async function getHealth(opts?: { host?: string }): Promise<{ ok: boolean; latency: number; stub?: boolean; url?: string }> {
  return testConnection(opts);
}

/**
 * Dispatch event to OCS — OCS is inventory source, not event sink; shim as stub or webhook post.
 * When OCS_URL set, we POST to /ocsapi/v1/computers?event=... as demo; else stub.
 */
export interface OCSDispatchResult {
  delivered: boolean;
  provider: string;
  stub?: boolean;
  status?: number | null;
  error?: string;
  /** BE-045: true ONLY on the arm that made no request because nothing is configured. */
  notConfigured?: boolean;
  /** BE-045: `false` when a 2xx body says the operation failed. */
  bodyOk?: boolean;
  id?: string;
}

export async function dispatch(event: string, payload: any): Promise<OCSDispatchResult> {
  const cfg = await readIntegrationConfig('ocs');
  const host = cfg.url || "";
  if (!host) {
    // BE-045: no request was made, so nothing was delivered. The old arm said
    // `delivered: true, status: 200`.
    return { delivered: false, provider: "ocs", stub: true, notConfigured: true, status: null };
  }
  // Try to POST a webhook shim to OCS; OCS may not support events, so we treat as stub-like success if endpoint exists
  const base = host.startsWith("http") ? host : `http://${host}`;
  const url = `${base.replace(/\/+$/, "")}/ocsapi/v1/events`;
  try {
    const controller = new AbortController();
    const t = setTimeout(() => controller.abort(), 3500);
    const res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-VMR-Event": event },
      body: JSON.stringify({ event, timestamp: new Date().toISOString(), data: payload }),
      signal: controller.signal,
    } as any);
    clearTimeout(t);
    const text = await res.text().catch(() => "");
    // BE-045: a success status whose body says `ok: false` is an error in a
    // success envelope. Reading only `res.ok` reported it as a delivery.
    let bodyOk: boolean | undefined;
    try {
      const j = JSON.parse(text);
      if (typeof j?.ok === "boolean") bodyOk = j.ok;
    } catch {}
    if ((res.ok || res.status === 201 || res.status === 202) && bodyOk !== false) {
      let id: string | undefined;
      try {
        const j = JSON.parse(text);
        id = j?.id ?? j?.event_id ?? undefined;
      } catch {}
      return { delivered: true, provider: "ocs", stub: false, status: res.status, id, ...(bodyOk === undefined ? {} : { bodyOk }) };
    }
    // BE-045: the old 404 branch answered `delivered: true, stub: true,
    // status: 200` — a fabricated SUCCESS receipt over a real HTTP refusal, and
    // indistinguishable from the unconfigured arm above. A 404 means OCS has no
    // events API at this path: that is a refusal of a request that WAS made, so
    // it is reported as one.
    return {
      delivered: false,
      provider: "ocs",
      stub: false,
      status: res.status,
      error: (bodyOk === false ? `OCS answered ${res.status} with ok:false` : `OCS answered ${res.status}`) + (text ? `: ${text.slice(0, 160)}` : ""),
      ...(bodyOk === undefined ? {} : { bodyOk }),
    };
  } catch (e: any) {
    // A request went out and never came back — distinct from the refusal above.
    return { delivered: false, provider: "ocs", stub: false, status: 0, error: String(e).slice(0, 150) };
  }
}

/**
 * Backcompat alias — some code may import fetchOCSInventory as fetchOCSInventory
 * Also export as default for convenience.
 */
export const getOCSInventory = fetchOCSInventory;
export default fetchOCSInventory;
