// F-18 stage 6: the demo fallback stores, shared by the inventory routes
// and the ingest pipeline. Behaviour unchanged.
import { isDbAvailable } from '../../lib/prisma.js';
// Fallback in-memory stores ONLY when DB is not available (Windows without `prisma migrate`)
// Real data is in Prisma (sqlite file:./dev.db or postgres). This fallback is empty after startup and populated only if DB unreachable.
export const devices: any[] = [];
export const softwareDb: any[] = [];
export let fallbackSeeded = false;
export async function ensureFallbackSeeded() {
  if (fallbackSeeded || await isDbAvailable()) return;
  if (devices.length) return;
  fallbackSeeded = true;
  // Minimal fallback for demo without DB (should not happen after `npm run seed` with sqlite)
  devices.push(
    { id: 'dev_001', tenantId: 't_default', hostname: 'WKS-012', os: 'Windows', osVersion: '10.0.19045', arch: 'x64', criticality: 4, lastSeen: new Date().toISOString(), group: 'workstations', ip: '10.0.1.12' },
    { id: 'dev_002', tenantId: 't_default', hostname: 'SRV-DB01', os: 'Windows', osVersion: 'Server 2019', arch: 'x64', criticality: 4, lastSeen: new Date().toISOString(), group: 'servers', ip: '10.0.1.20' },
    { id: 'dev_003', tenantId: 't_default', hostname: 'ubuntu-web01', os: 'Linux', osVersion: 'Ubuntu 22.04', arch: 'x64', criticality: 3, lastSeen: new Date().toISOString(), group: 'servers', ip: '10.0.1.31' },
  );
  softwareDb.push(
    { deviceId: 'dev_001', name: 'Chrome', version: '120.0.0.0', vendor: 'Google', cpe: 'cpe:2.3:a:google:chrome:120.0.0.0:*:*:*:*:*:*:*' },
    { deviceId: 'dev_003', name: 'openssl', version: '3.0.2', vendor: 'OpenSSL', cpe: 'cpe:2.3:a:openssl:openssl:3.0.2:*:*:*:*:*:*:*' },
  );
}
