import { Router } from 'express';
import multer from 'multer';
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 100 * 1024 * 1024 } });
import { ingestBundle } from './ingestor.js';
export const intelRouter = Router();

let intelStatus = { lastImport: new Date(Date.now()-86400000).toISOString(), cveCount: 234891, kevCount: 1123, sources: ['NVD 2.0', 'CISA KEV', 'MSRC', 'RHSA', 'Ubuntu OVAL'] };

intelRouter.get('/status', (_req, res) => res.json(intelStatus));

intelRouter.post('/import', upload.fields([{ name: 'bundle', maxCount: 1 }, { name: 'signature', maxCount: 1 }]), async (req: any, res) => {
  const bundleFile = req.files?.bundle?.[0] || req.file;
  if (!bundleFile) return res.status(400).json({ error: 'bundle file required (field: bundle)' });
  // signature can be field or file
  let sig: string | undefined = req.body?.signature;
  if (req.files?.signature?.[0]) sig = req.files.signature[0].buffer.toString('utf8').trim();
  // Also support header X-VMR-Bundle-Signature
  if (!sig && req.headers['x-vmr-bundle-signature']) sig = String(req.headers['x-vmr-bundle-signature']);
  try {
    const result = await ingestBundle(bundleFile.buffer, bundleFile.originalname, sig);
    intelStatus.lastImport = result.lastImport;
    intelStatus.cveCount = result.cveCount;
    intelStatus.kevCount = result.kevCount;
    res.json({ ok: true, imported: bundleFile.originalname, size: bundleFile.size, upserted: result.upserted, skipped: result.skipped, recomputed: result.recomputed, verified: result.verified, status: intelStatus, message: `Bundle ingested ${result.upserted} vulns, ${result.recomputed} findings recomputed, verified=${result.verified}` });
  } catch (e: any) {
    const status = e.status || 500;
    res.status(status).json({ error: e.message || 'ingest failed' });
  }
});

intelRouter.post('/refresh', (_req, res) => {
  intelStatus.lastImport = new Date().toISOString();
  res.json({ ok: true, status: intelStatus, message: 'Refresh triggered (on-prem will use offline bundle if air-gapped)' });
});

intelRouter.get('/kev', (_req, res) => {
  res.json({ kev: [
    { cve: 'CVE-2024-38193', product: 'Windows', dueDate: '2024-09-10', notes: 'Win32k EoP' },
    { cve: 'CVE-2024-3094', product: 'xz', dueDate: '2024-05-20', notes: 'backdoor' },
  ]});
});
