import { Router } from 'express';
export const scanRouter = Router();

let scans: any[] = [
  { id: 's_001', deviceId: 'dev_001', status: 'completed', startedAt: new Date(Date.now()-3600000).toISOString(), finishedAt: new Date().toISOString(), reportHash: 'sha256:aaa' },
  { id: 's_002', deviceId: 'dev_003', status: 'running', startedAt: new Date().toISOString(), reportHash: null },
];

scanRouter.get('/', (req, res) => {
  const deviceId = req.query.deviceId as string | undefined;
  const filtered = deviceId ? scans.filter(s => s.deviceId === deviceId) : scans;
  res.json({ scans: filtered });
});

scanRouter.post('/trigger', (req, res) => {
  const { deviceId, deviceIds, full } = req.body;
  const targets: string[] = deviceIds || (deviceId ? [deviceId] : []);
  if (targets.length === 0) return res.status(400).json({ error: 'deviceId or deviceIds required' });
  const created: any[] = targets.map(did => ({ id: 's_' + Math.random().toString(36).slice(2,6), deviceId: did, status: 'running', startedAt: new Date().toISOString(), full: !!full, finishedAt: null as any, reportHash: null as any }));
  scans.push(...created);
  // Simulate completion after 2s in real worker; immediate for demo
  created.forEach((c: any) => { c.status = 'completed'; c.finishedAt = new Date(Date.now()+2000).toISOString(); c.reportHash = 'sha256:'+Math.random().toString(36).slice(2,10); });
  res.status(201).json({ scans: created, message: `Triggered ${created.length} scan(s). Agents will report on next heartbeat.` });
});

scanRouter.get('/:id', (req, res) => {
  const s = scans.find(x => x.id === req.params.id);
  if (!s) return res.status(404).json({ error: 'Not found' });
  res.json({ scan: s });
});
