/**
 * OCS Inventory adapter — shim for lab OCS Inventory (ocsinventory/ocsinventory-docker-image:2.12)
 * Maps OCS computers to VMR Device shape for inventory upsert.
 * Production fetches GET http://ocsinventory:80/ocsapi/v1/computers
 * Lab stub returns [] if OCS not reachable (Windows-native without Docker still works).
 */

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
  let base = host.trim();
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

  // Auth: prefer explicit opts, then env, then unauthenticated
  const username = opts?.username ?? process.env.OCS_USER;
  const password = opts?.password ?? process.env.OCS_PASS;
  const token = opts?.token ?? process.env.OCS_TOKEN;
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
 * Backcompat alias — some code may import fetchOCSInventory as fetchOCSInventory
 * Also export as default for convenience.
 */
export const getOCSInventory = fetchOCSInventory;
export default fetchOCSInventory;
