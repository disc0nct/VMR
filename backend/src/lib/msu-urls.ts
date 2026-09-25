import fs from 'node:fs';
import path from 'node:path';
import { msuUrlMapPath } from './msu-store.js';

// Learned MSU download URLs: every VERIFIED ingest (MSRC-direct, operator
// paste, scrape hit) teaches the server the direct .msu link for that KB, so
// the next Fetch for the same KB is one-click. The Update Catalog offers no
// machine-readable file endpoint (dialog is browser-control mediated), which
// is why the mapping must be learned, not scraped.
//
// Stored beside msu-catalog.json, same atomic-write discipline. Entries are
// re-validated (direct-file gate) at USE time and evicted on first failure,
// so hand-edits and rotted links degrade to the normal fall-through.
// The path comes from lib/msu-store.ts (one resolver, VMR_TEST_MSU_ROOT seam)
// so a test's per-run mirror is written instead of the shipped dist file.
const MAX_ENTRIES = 500;

export type MsuUrlSource = 'msrc' | 'override' | 'learned' | 'scrape';
export interface MsuUrlEntry { url: string; source: MsuUrlSource; addedAt: string; }

export function loadMsuUrlMap(): Record<string, MsuUrlEntry> {
  try {
    const parsed = JSON.parse(fs.readFileSync(msuUrlMapPath(), 'utf8'));
    if (!parsed || typeof parsed !== 'object') return {};
    // Tolerate hand-edits: keep only well-formed entries.
    const out: Record<string, MsuUrlEntry> = {};
    for (const [k, v] of Object.entries(parsed)) {
      if (/^\d+$/.test(k) && v && typeof (v as any).url === 'string') out[k] = v as MsuUrlEntry;
    }
    return out;
  } catch {
    return {};
  }
}

export function saveMsuUrlMapAtomic(map: Record<string, MsuUrlEntry>): void {
  const target = msuUrlMapPath();
  const tmp = `${target}.tmp-${process.pid}`;
  fs.mkdirSync(path.dirname(target), { recursive: true });
  const fd = fs.openSync(tmp, 'w');
  try {
    fs.writeFileSync(fd, JSON.stringify(map, null, 2) + '\n');
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(tmp, target);
}

export function recordMsuUrl(kb: string, url: string, source: MsuUrlSource): void {
  const digits = String(kb).replace(/^kb/i, '').replace(/\D/g, '');
  if (!digits) throw new Error('KB number required');
  if (!url || typeof url !== 'string') throw new Error('URL required');
  const map = loadMsuUrlMap();
  map[digits] = { url, source, addedAt: new Date().toISOString() };
  // Bounded: drop oldest beyond the cap so the file cannot grow without limit.
  const keys = Object.keys(map);
  if (keys.length > MAX_ENTRIES) {
    keys
      .map((k) => [k, map[k].addedAt || ''] as const)
      .sort((a, b) => (a[1] < b[1] ? -1 : 1))
      .slice(0, keys.length - MAX_ENTRIES)
      .forEach(([k]) => { delete map[k]; });
  }
  saveMsuUrlMapAtomic(map);
}

export function forgetMsuUrl(kb: string): void {
  const digits = String(kb).replace(/^kb/i, '').replace(/\D/g, '');
  if (!digits) return;
  const map = loadMsuUrlMap();
  if (!(digits in map)) return;
  delete map[digits];
  saveMsuUrlMapAtomic(map);
}
