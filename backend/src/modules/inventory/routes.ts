import { Router } from 'express';
import { z } from 'zod';
import { computeRiskScore, computeSlaDue } from '../../lib/risk.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { withDb, isSqliteUrl } from '../../lib/db.js';

export const inventoryRouter = Router();

// Fallback in-memory stores ONLY when DB is not available (Windows without `prisma migrate`)
// Real data is in Prisma (sqlite file:./dev.db or postgres). This fallback is empty after startup and populated only if DB unreachable.
const devices: any[] = [];
const softwareDb: any[] = [];
let fallbackSeeded = false;
async function ensureFallbackSeeded() {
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

inventoryRouter.get('/', async (req, res) => {
  const group = req.query.group as string | undefined;
  const data = await withDb(async () => {
    const where: any = {};
    // Get default tenant
    const tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    if (tenant) where.tenantId = tenant.id;
    if (group) where.group = group;
    const devs = await prisma.device.findMany({ where, orderBy: { lastSeen: 'desc' }, include: { agent: true } });
    return { devices: devs.map((d: any) => ({ ...d, ip: d.agent?.ipAddress })), total: devs.length, source: 'db' };
  }, async () => {
    await ensureFallbackSeeded();
    const filtered = group ? devices.filter(d => d.group === group) : devices;
    return { devices: filtered, total: filtered.length, source: 'fallback' };
  });
  res.json(data);
});

inventoryRouter.get('/:id', async (req, res) => {
  const data = await withDb(async () => {
    const d: any = await prisma.device.findUnique({ where: { id: req.params.id }, include: { agent: true, software: true } });
    if (!d) return null;
    const sw = await prisma.software.findMany({ where: { deviceId: d.id } });
    return { device: { ...d, ip: d.agent?.ipAddress }, software: sw, source: 'db' };
  }, async () => {
    await ensureFallbackSeeded();
    const d = devices.find(x => x.id === req.params.id);
    if (!d) return null;
    const sw = softwareDb.filter(s => s.deviceId === d.id);
    return { device: d, software: sw, source: 'fallback' };
  });
  if (!data) return res.status(404).json({ error: 'Device not found' });
  res.json(data);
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

inventoryRouter.post('/:id/inventory', async (req, res) => {
  const parsed = inventorySchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: parsed.error.issues });
  const result = await withDb(async () => {
    const dev: any = await prisma.device.findUnique({ where: { id: req.params.id } });
    if (!dev) return null;
    const updated = await prisma.device.update({
      where: { id: req.params.id },
      data: {
        lastSeen: new Date(),
        ...(parsed.data.hostname ? { hostname: parsed.data.hostname } : {}),
        ...(parsed.data.os ? { os: parsed.data.os } : {}),
        ...(parsed.data.osVersion ? { osVersion: parsed.data.osVersion } : {}),
        ...(parsed.data.arch ? { arch: parsed.data.arch } : {}),
        ...(parsed.data.criticality ? { criticality: parsed.data.criticality } : {}),
      },
    });
    if (parsed.data.collectors?.software) {
      for (const s of parsed.data.collectors.software) {
        const existing = await prisma.software.findFirst({ where: { deviceId: updated.id, name: s.name } });
        if (existing) {
          await prisma.software.update({ where: { id: existing.id }, data: { version: s.version, vendor: s.vendor, cpe: s.cpe } });
        } else {
          await prisma.software.create({ data: { deviceId: updated.id, name: s.name, version: s.version, vendor: s.vendor, cpe: s.cpe } });
        }
      }
    }
    if (parsed.data.ipAddress) {
      await prisma.agent.upsert({
        where: { deviceId: updated.id },
        update: { ipAddress: parsed.data.ipAddress, lastHeartbeat: new Date() },
        create: { deviceId: updated.id, version: '0.1.0', status: 'active', ipAddress: parsed.data.ipAddress },
      });
    }
    return { accepted: true, device: updated, source: 'db' };
  }, async () => {
    await ensureFallbackSeeded();
    const dev = devices.find(d => d.id === req.params.id);
    if (!dev) return null;
    Object.assign(dev, { lastSeen: new Date().toISOString(), ...parsed.data });
    if (parsed.data.collectors?.software) {
      for (const s of parsed.data.collectors.software) {
        const existing = softwareDb.findIndex(x => x.deviceId === dev.id && x.name === s.name);
        if (existing >= 0) softwareDb[existing] = { deviceId: dev.id, ...s };
        else softwareDb.push({ deviceId: dev.id, ...s });
      }
    }
    return { accepted: true, device: dev, source: 'fallback' };
  });
  if (!result) return res.status(404).json({ error: 'Device not found' });
  res.json(result);
});

inventoryRouter.post('/:id/heartbeat', async (req, res) => {
  const result = await withDb(async () => {
    const dev: any = await prisma.device.findUnique({ where: { id: req.params.id }, include: { agent: true } });
    if (!dev) return null;
    await prisma.device.update({ where: { id: req.params.id }, data: { lastSeen: new Date() } });
    if (dev.agent) await prisma.agent.update({ where: { id: dev.agent.id }, data: { lastHeartbeat: new Date(), status: 'active' } });
    // In prod, read from NATS topic commands.{deviceId} — for now, check for pending remediation tasks
    const pending = await prisma.remediationTask.findMany({ where: { deviceId: req.params.id, status: 'dispatched' }, take: 5 });
    const commands = pending.map((t: any) => ({ id: t.id, action: t.action, params: (() => { try { return typeof t.paramsJson === 'string' ? JSON.parse(t.paramsJson) : t.paramsJson; } catch { return t.paramsJson; } })(), payloadHash: t.payloadHash, signature: t.signature }));
    return { status: 'ok', commands, serverTime: new Date().toISOString(), source: 'db' };
  }, async () => {
    await ensureFallbackSeeded();
    const dev = devices.find(d => d.id === req.params.id);
    if (!dev) return null;
    dev.lastSeen = new Date().toISOString();
    const commands: any[] = [];
    // Fallback: check in-memory tasks
    try {
      const remMod: any = await import('../remediation/routes.js');
      const tasks: any[] = (remMod as any).tasks || [];
      const pending = tasks.filter((t: any) => t.deviceId === req.params.id && t.status === 'dispatched').slice(0,5);
      commands.push(...pending.map((t: any) => ({ id: t.id, action: t.action, params: t.paramsJson, payloadHash: t.payloadHash, signature: t.signature })));
    } catch {}
    return { status: 'ok', commands, serverTime: new Date().toISOString(), source: 'fallback' };
  });
  if (!result) return res.status(404).json({ error: 'Device not found' });
  res.json(result);
});

inventoryRouter.post('/', async (req, res) => {
  const data = await withDb(async () => {
    const tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    const tenantId = tenant?.id || 't_default';
    const dev = await prisma.device.create({
      data: {
        tenantId,
        hostname: req.body.hostname || `host-${Math.random().toString(36).slice(2,6)}`,
        os: req.body.os || 'Windows',
        osVersion: req.body.osVersion || '10.0',
        arch: req.body.arch || 'x64',
        criticality: req.body.criticality || 2,
        group: req.body.group || 'default',
        certFingerprint: `fp_${Math.random().toString(36).slice(2,8)}`,
      },
    });
    if (req.body.ipAddress) {
      await prisma.agent.create({ data: { deviceId: dev.id, version: '0.1.0', status: 'active', ipAddress: req.body.ipAddress } });
    }
    return { device: dev, source: 'db' };
  }, async () => {
    const id = 'dev_' + Math.random().toString(36).slice(2, 8);
    const dev = { id, tenantId: 't_default', lastSeen: new Date().toISOString(), group: 'default', ...req.body };
    devices.push(dev);
    return { device: dev, source: 'fallback' };
  });
  res.status(201).json(data);
});
