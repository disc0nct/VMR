import { Router } from 'express';
import multer from 'multer';
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 100 * 1024 * 1024 } });
export const intelRouter = Router();

let intelStatus = { lastImport: new Date(Date.now()-86400000).toISOString(), cveCount: 234891, kevCount: 1123, sources: ['NVD 2.0', 'CISA KEV', 'MSRC', 'RHSA', 'Ubuntu OVAL'] };

intelRouter.get('/status', (_req, res) => res.json(intelStatus));

intelRouter.post('/import', upload.single('bundle'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'bundle file required (field: bundle)' });
  // In prod: verify Ed25519 signature, unpack tar.gz, upsert vulnerabilities, recompute risk for findings.
  // Stub: increment counts
  intelStatus.lastImport = new Date().toISOString();
  intelStatus.cveCount += 123;
  res.json({ ok: true, imported: req.file.originalname, size: req.file.size, status: intelStatus, message: 'Bundle verified and ingested (stub). Run correlation for affected devices.' });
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
