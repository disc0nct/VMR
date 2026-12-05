// KB .msu mirror: catalog read/write and the download/picker routes.
import { Router } from 'express';
import path from 'node:path';
import fs from 'node:fs';
import { msuDir as storeMsuDir, msuCatalogPath as storeMsuCatalogPath } from '../../lib/agent-mirror.js';

export const msuRouter = Router();

export interface MsuCatalogEntry {
  file: string;
  sha256: string;
}

export function loadMsuCatalog(): Record<string, MsuCatalogEntry> {
  try {
    const raw = fs.readFileSync(storeMsuCatalogPath(), 'utf8');
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' ? parsed : {};
  } catch {
    return {};
  }
}

// Atomic catalog write: tmp + fsync + rename. Readers (loadMsuCatalog,
// GET /msu/:kb) see the old or the new file — never a torn write.
export function saveMsuCatalogAtomic(catalog: Record<string, MsuCatalogEntry>): void {
  const target = storeMsuCatalogPath();
  const tmp = `${target}.tmp-${process.pid}`;
  const fd = fs.openSync(tmp, 'w');
  try {
    fs.writeFileSync(fd, JSON.stringify(catalog, null, 2) + '\n');
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(tmp, target);
}

export function msuSizeForKb(kb: string): { sizeBytes: number | null } {
  const kbNum = String(kb || '').replace(/^kb/i, '').replace(/\D/g, '');
  if (!kbNum) return { sizeBytes: null };
  const entry = loadMsuCatalog()[kbNum];
  if (!entry?.file) return { sizeBytes: null };
  try {
    const st = fs.statSync(path.join(storeMsuDir(), entry.file));
    return { sizeBytes: Number.isFinite(st.size) ? st.size : null };
  } catch {
    return { sizeBytes: null };
  }
}

function serveMsu(req: any, res: any): void {
  const kb = String(req.params.kb || '').replace(/^kb/i, '').replace(/\D/g, '');
  if (!kb) return res.status(400).json({ error: 'KB number required' });
  const catalog = loadMsuCatalog();
  const entry = catalog[kb];
  if (!entry?.file) {
    const known = Object.keys(catalog).map((k) => `KB${k}`);
    return res.status(404).json({ error: `KB ${kb} not in catalog`, known });
  }
  // P3: bare-filename guard — a poisoned catalog entry must not escape the
  // MSU store root (same check as the posture/managers/packages siblings).
  if (entry.file !== path.basename(entry.file)) {
    return res.status(400).json({ error: 'Catalog entry filename invalid', code: 'VALIDATION' });
  }
  const file = path.join(storeMsuDir(), entry.file);
  if (!fs.existsSync(file)) {
    return res.status(404).json({ error: `KB ${kb} catalogued but not cached on disk: ${entry.file}` });
  }
  if (entry.sha256) res.setHeader('X-MSU-SHA256', entry.sha256);
  res.setHeader('Content-Type', 'application/octet-stream');
  res.setHeader('Content-Disposition', `attachment; filename="${entry.file}"`);
  return res.sendFile(file);
}

function listMsuCatalog(_req: any, res: any): void {
  const catalog = loadMsuCatalog();
  res.json({ kbs: Object.keys(catalog).sort() });
}

msuRouter.get('/msu/:kb', serveMsu);
msuRouter.get('/msu-catalog', listMsuCatalog);
