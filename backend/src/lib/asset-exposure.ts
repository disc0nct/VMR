/** Attack-surface evidence derived from the latest agent snapshot. Pure and
 * fail-soft: a malformed or stale snapshot is missing evidence, never an
 * internet-reachability claim or a scoring outage. */
export interface AssetExposure {
  exposure: number;
  internetFacing: boolean;
  source: 'operator' | 'observed';
  listeningPorts: number;
  runningServices: number;
}

export interface AssetExposureDevice {
  internetFacing?: unknown;
  portsJson?: unknown;
  servicesJson?: unknown;
  portsAt?: unknown;
}

export const PORT_SNAPSHOT_MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000;

function snapshotArray(raw: unknown): unknown[] {
  try {
    if (raw == null) return [];
    const value = typeof raw === 'string' ? JSON.parse(raw) : raw;
    return Array.isArray(value) ? value : [];
  } catch {
    return [];
  }
}

function text(value: unknown): string {
  return typeof value === 'string' ? value.trim().toLowerCase() : '';
}

function validPort(value: unknown): number | null {
  const port = typeof value === 'number' ? value : (typeof value === 'string' && /^\d+$/.test(value.trim()) ? Number(value) : NaN);
  return Number.isInteger(port) && port >= 1 && port <= 65535 ? port : null;
}

function snapshotIsFresh(raw: unknown, now: Date): boolean {
  if (raw == null) return false;
  const at = raw instanceof Date ? raw.getTime() : (typeof raw === 'string' || typeof raw === 'number' ? new Date(raw).getTime() : NaN);
  const age = now.getTime() - at;
  return Number.isFinite(age) && age >= 0 && age <= PORT_SNAPSHOT_MAX_AGE_MS;
}

/** A missing bind address proves neither public nor non-loopback exposure. */
function hasNonLoopbackBind(row: Record<string, unknown>): boolean {
  const raw = text(row.local ?? row.localAddress ?? row.bindAddress ?? row.address);
  if (!raw) return false;
  let host = raw;
  if (raw.startsWith('[')) {
    const end = raw.indexOf(']');
    host = end >= 0 ? raw.slice(1, end) : raw;
  } else if (raw !== '::' && raw !== '*') {
    const colon = raw.lastIndexOf(':');
    if (colon >= 0) host = raw.slice(0, colon);
  }
  host = host.replace(/^\[|\]$/g, '').split('%')[0].toLowerCase();
  if (!host) return false;
  if (host === '127.0.0.1' || host === '::1' || host === 'localhost' || /^127\./.test(host)) return false;
  return true;
}

function isListeningPort(row: unknown): boolean {
  if (!row || typeof row !== 'object' || Array.isArray(row)) return false;
  const item = row as Record<string, unknown>;
  if (validPort(item.port ?? item.local_port ?? item.localPort) == null) return false;
  const state = text(item.state ?? item.status);
  if (state !== '' && state !== 'listen' && state !== 'listening') return false;
  const protocol = text(item.protocol ?? item.proto);
  if (protocol !== '' && protocol !== 'tcp' && !protocol.startsWith('tcp6')) return false;
  return hasNonLoopbackBind(item);
}

function isRunningService(row: unknown): boolean {
  if (!row || typeof row !== 'object' || Array.isArray(row)) return false;
  const state = text((row as Record<string, unknown>).status ?? (row as Record<string, unknown>).state);
  return state === 'running';
}

/**
 * Explicit operator context wins. Otherwise only fresh (<=7 days), non-loopback
 * TCP listeners in LISTEN/listening (or with no state) affect exposure. Services
 * are counted for explanation but never scored. Common remote-admin/web ports
 * add one point total, capped at 6, and never set internetFacing.
 */
export function deriveAssetExposure(device: AssetExposureDevice, now: Date = new Date()): AssetExposure {
  const ports = snapshotArray(device?.portsJson);
  const services = snapshotArray(device?.servicesJson);
  const fresh = snapshotIsFresh(device?.portsAt, now);
  const eligiblePorts = fresh ? ports.filter(isListeningPort) : [];
  const listeningPorts = eligiblePorts.length;
  const runningServices = services.filter(isRunningService).length;

  if (device?.internetFacing === true) {
    return { exposure: 8, internetFacing: true, source: 'operator', listeningPorts, runningServices };
  }

  let exposure = 2;
  if (listeningPorts >= 1 && listeningPorts <= 2) exposure = 3;
  else if (listeningPorts >= 3 && listeningPorts <= 5) exposure = 4;
  else if (listeningPorts >= 6) exposure = 5;

  const commonPort = eligiblePorts.some((row) => {
    const item = row as Record<string, unknown>;
    const port = validPort(item.port ?? item.local_port ?? item.localPort);
    return port === 80 || port === 443 || port === 22 || port === 3389;
  });
  if (commonPort) exposure = Math.min(6, exposure + 1);

  return { exposure, internetFacing: false, source: 'observed', listeningPorts, runningServices };
}
