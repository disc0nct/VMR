import { Router } from 'express';
import crypto from 'node:crypto';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { withDb } from '../../lib/db.js';
import { signCommand } from '../../lib/pki.js';
export const scanRouter = Router();

// Fallback when DB not available — real data in Prisma
let scans: any[] = [
  { id: 's_001', deviceId: 'dev_001', status: 'completed', startedAt: new Date(Date.now()-3600000).toISOString(), finishedAt: new Date().toISOString(), reportHash: 'sha256:aaa' },
  { id: 's_002', deviceId: 'dev_003', status: 'running', startedAt: new Date().toISOString(), reportHash: null },
];

scanRouter.get('/', async (req, res) => {
  const deviceId = req.query.deviceId as string | undefined;
  const data = await withDb(async () => {
    const where: any = {};
    if (deviceId) where.deviceId = deviceId;
    const dbScans: any[] = await prisma.scan.findMany({ where, orderBy: { startedAt: 'desc' } });
    const mapped = dbScans.map((s: any) => ({ ...s, startedAt: s.startedAt.toISOString(), finishedAt: s.finishedAt?.toISOString(), reportHash: s.reportHash }));
    return { scans: mapped, source: 'db' };
  }, async () => {
    const filtered = deviceId ? scans.filter(s => s.deviceId === deviceId) : scans;
    return { scans: filtered, source: 'fallback' };
  });
  res.json(data);
});

scanRouter.post('/trigger', async (req, res) => {
  const { deviceId, deviceIds, full } = req.body;
  const targets: string[] = deviceIds || (deviceId ? [deviceId] : []);
  if (targets.length === 0) return res.status(400).json({ error: 'deviceId or deviceIds required' });
  const data = await withDb(async () => {
    const created: any[] = [];
    for (const did of targets) {
      const scan: any = await prisma.scan.create({
        data: { deviceId: did, status: 'requested', startedAt: new Date(), reportHash: null },
      });
      created.push({ ...scan, startedAt: scan.startedAt.toISOString(), finishedAt: null, note: 'Agent will run scan on next heartbeat (60s) and mark completed' });
      // Targeted rescan: push run_scan so agent re-collects collectInventory then doInventory posting full payload (server correlates and returns diff)
      try {
        const { pushCommands } = await import('../../lib/realtime.js');
        const payload = { action: 'run_scan', deviceId: did, full: !!full };
        const payloadHash = 'sha256:' + crypto.createHash('sha256').update(JSON.stringify(payload)).digest('hex').slice(0,16);
        const signature = signCommand(payloadHash);
        pushCommands(did, [{ id: scan.id, action: 'run_scan', params: { full: !!full }, payloadHash, signature }]);
      } catch {}
    }
    return { scans: created, source: 'db', message: `${created.length} scan(s) requested — agent executes on next heartbeat (collectInventory→doInventory)` };
  }, async () => {
    const created: any[] = [];
    for (const did of targets) {
      const payload = { action: 'run_scan', deviceId: did, full: !!full };
      const payloadHash = 'sha256:' + crypto.createHash('sha256').update(JSON.stringify(payload)).digest('hex').slice(0,16);
      const signature = signCommand(payloadHash);
      created.push({ id: 's_' + Math.random().toString(36).slice(2,6), deviceId: did, status: 'running', startedAt: new Date().toISOString(), full: !!full, payloadHash, signature, finishedAt: null as any, reportHash: null as any });
    }
    scans.push(...created);
    created.forEach((c: any) => { c.status = 'completed'; c.finishedAt = new Date(Date.now()+2000).toISOString(); c.reportHash = 'sha256:'+crypto.createHash('sha256').update(JSON.stringify({ deviceId: c.deviceId, full: c.full })).digest('hex').slice(0,16); });
    return { scans: created, source: 'fallback', message: `Triggered ${created.length} scan(s). Agents will report on next heartbeat.` };
  });
  res.status(201).json(data);
});

scanRouter.get('/:id', async (req, res) => {
  const data = await withDb(async () => {
    const s: any = await prisma.scan.findUnique({ where: { id: req.params.id } });
    if (!s) return null;
    return { scan: { ...s, startedAt: s.startedAt.toISOString(), finishedAt: s.finishedAt?.toISOString() }, source: 'db' };
  }, async () => {
    const s = scans.find(x => x.id === req.params.id);
    if (!s) return null;
    return { scan: s, source: 'fallback' };
  });
  if (!data) return res.status(404).json({ error: 'Not found' });
  res.json(data);
});
