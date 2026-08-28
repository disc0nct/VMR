import { Router } from 'express';
import { z } from 'zod';
import { computeRiskScore, computeSlaDue } from '../../lib/risk.js';

export const inventoryRouter = Router();

// In-memory demo stores (replace with Prisma in prod)
const devices: any[] = [
  { id: 'dev_001', tenantId: 't_default', hostname: 'WKS-012', os: 'Windows', osVersion: '10.0.19045', arch: 'x64', criticality: 4, lastSeen: new Date().toISOString(), group: 'workstations', ip: '10.0.1.12' },
  { id: 'dev_002', tenantId: 't_default', hostname: 'SRV-DB01', os: 'Windows', osVersion: 'Server 2019', arch: 'x64', criticality: 4, lastSeen: new Date().toISOString(), group: 'servers', ip: '10.0.1.20' },
  { id: 'dev_003', tenantId: 't_default', hostname: 'ubuntu-web01', os: 'Linux', osVersion: 'Ubuntu 22.04', arch: 'x64', criticality: 3, lastSeen: new Date().toISOString(), group: 'servers', ip: '10.0.1.31' },
];

const softwareDb: any[] = [
  { deviceId: 'dev_001', name: 'Chrome', version: '120.0.0.0', vendor: 'Google', cpe: 'cpe:2.3:a:google:chrome:120.0.0.0:*:*:*:*:*:*:*' },
  { deviceId: 'dev_003', name: 'openssl', version: '3.0.2', vendor: 'OpenSSL', cpe: 'cpe:2.3:a:openssl:openssl:3.0.2:*:*:*:*:*:*:*' },
];

inventoryRouter.get('/', (req, res) => {
  const group = req.query.group as string | undefined;
  const filtered = group ? devices.filter(d => d.group === group) : devices;
  res.json({ devices: filtered, total: filtered.length });
});

inventoryRouter.get('/:id', (req, res) => {
  const d = devices.find(x => x.id === req.params.id);
  if (!d) return res.status(404).json({ error: 'Device not found' });
  const sw = softwareDb.filter(s => s.deviceId === d.id);
  res.json({ device: d, software: sw });
});

const inventorySchema = z.object({
  hostname: z.string().optional(),
  os: z.string(),
  osVersion: z.string(),
  arch: z.string().optional(),
  criticality: z.number().min(1).max(4).optional(),
  ipAddress: z.string().optional(),
  collectors: z.object({
    software: z.array(z.object({ name: z.string(), version: z.string(), vendor: z.string().optional(), cpe: z.string().optional() })).optional(),
    ports: z.array(z.object({ port: z.number(), protocol: z.string(), state: z.string() })).optional(),
    services: z.array(z.object({ name: z.string(), status: z.string() })).optional(),
  }).optional(),
});

inventoryRouter.post('/:id/inventory', (req, res) => {
  const parsed = inventorySchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: parsed.error.issues });
  const dev = devices.find(d => d.id === req.params.id);
  if (!dev) return res.status(404).json({ error: 'Device not found' });
  Object.assign(dev, { lastSeen: new Date().toISOString(), ...parsed.data });
  // upsert software
  if (parsed.data.collectors?.software) {
    // naive replace
    for (const s of parsed.data.collectors.software) {
      const existing = softwareDb.findIndex(x => x.deviceId === dev.id && x.name === s.name);
      if (existing >= 0) softwareDb[existing] = { deviceId: dev.id, ...s };
      else softwareDb.push({ deviceId: dev.id, ...s });
    }
  }
  res.json({ accepted: true, device: dev });
});

inventoryRouter.post('/:id/heartbeat', (req, res) => {
  const dev = devices.find(d => d.id === req.params.id);
  if (!dev) return res.status(404).json({ error: 'Device not found' });
  dev.lastSeen = new Date().toISOString();
  // Return queued commands (stub). In prod, read from NATS topic commands.{deviceId}
  const commands: any[] = []; // e.g., [{ id: 'cmd_1', action: 'pkg_update', params: {...}}]
  res.json({ status: 'ok', commands, serverTime: new Date().toISOString() });
});

inventoryRouter.post('/', (req, res) => {
  const id = 'dev_' + Math.random().toString(36).slice(2, 8);
  const dev = { id, tenantId: 't_default', lastSeen: new Date().toISOString(), group: 'default', ...req.body };
  devices.push(dev);
  res.status(201).json({ device: dev });
});
