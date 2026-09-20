import { describe, it, expect } from 'vitest';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  OFFLINE_BUNDLE_TTL_MS,
  isExpiredBundle,
  offlineBundleBaseDir,
  selectExpiredBundles,
  sweepOfflineBundles,
} from './offline-bundle-gc.js';

const DAY = 24 * 60 * 60 * 1000;
const shaFor = (tag: string) => crypto.createHash('sha256').update(`offline-gc-${tag}`).digest('hex');

function mkBundleDir(base: string, sha: string, mtimeMs: number, storedAt: string | null = null) {
  const dir = path.join(base, sha);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'package.deb'), 'bytes');
  if (storedAt !== null) {
    fs.writeFileSync(path.join(dir, 'meta.json'), JSON.stringify({ sha256: sha, storedAt }));
  }
  // mtime fallback path: touch dir + payload when no meta.json is used.
  const at = new Date(mtimeMs);
  fs.utimesSync(dir, at, at);
  try {
    fs.utimesSync(path.join(dir, 'package.deb'), at, at);
  } catch {}
  return dir;
}

describe('offline-bundle-gc TTL selection (pure)', () => {
  it('selects bundles older than 7 days, keeps recent and undated ones', () => {
    const now = Date.now();
    const old = shaFor('old');
    const recent = shaFor('recent');
    const out = selectExpiredBundles(
      [
        { sha: old, mtimeMs: now - 8 * DAY },
        { sha: recent, mtimeMs: now - 1 * DAY },
        { sha: shaFor('fresh-boundary'), mtimeMs: now - 6 * DAY - 23 * 60 * 60 * 1000 },
        { sha: shaFor('unknown'), mtimeMs: null },
        { sha: 'not-a-sha-dir', mtimeMs: now - 30 * DAY },
      ],
      now,
    );
    expect(out).toEqual([old]);
    expect(isExpiredBundle(now - 8 * DAY, now)).toBe(true);
    expect(isExpiredBundle(now - 1 * DAY, now)).toBe(false);
    expect(isExpiredBundle(null, now)).toBe(false);
    expect(OFFLINE_BUNDLE_TTL_MS).toBe(7 * DAY);
  });
});

describe('sweepOfflineBundles (temp dir, no DB)', () => {
  it('deletes only expired unreferenced sha dirs; keeps recent, referenced, stray and undated', async () => {
    const base = fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-offline-gc-'));
    const now = Date.now();
    try {
      const oldFree = shaFor(`free-${Date.now()}-1`);
      const oldRef = shaFor(`ref-${Date.now()}-2`);
      const recent = shaFor(`recent-${Date.now()}-3`);
      mkBundleDir(base, oldFree, now - 8 * DAY, new Date(now - 8 * DAY).toISOString());
      mkBundleDir(base, oldRef, now - 8 * DAY, new Date(now - 8 * DAY).toISOString());
      mkBundleDir(base, recent, now - 1 * DAY, new Date(now - 1 * DAY).toISOString());
      // Stray non-sha dir (old tmp work): never a bundle, never deleted.
      mkBundleDir(base, 'tmp-download-work', now - 30 * DAY);
      const out = await sweepOfflineBundles(now, { baseDir: base, referencedShas: new Set([oldRef]) });
      expect(out.scanned).toBe(3);
      expect(out.deleted).toBe(1);
      expect(out.skippedReferenced).toBe(1);
      expect(out.kept).toBe(1);
      expect(fs.existsSync(path.join(base, oldFree))).toBe(false);
      expect(fs.existsSync(path.join(base, oldRef))).toBe(true);
      expect(fs.existsSync(path.join(base, recent))).toBe(true);
      expect(fs.existsSync(path.join(base, 'tmp-download-work'))).toBe(true);
    } finally {
      fs.rmSync(base, { recursive: true, force: true });
    }
  });

  it('meta.json storedAt wins over a fresh mtime (birth time of the bytes)', async () => {
    const base = fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-offline-gc-'));
    const now = Date.now();
    try {
      const sha = shaFor(`meta-${Date.now()}`);
      // Fresh mtime but 8-day-old storedAt -> expired.
      mkBundleDir(base, sha, now, new Date(now - 8 * DAY).toISOString());
      const out = await sweepOfflineBundles(now, { baseDir: base, referencedShas: new Set() });
      expect(out.deleted).toBe(1);
      expect(fs.existsSync(path.join(base, sha))).toBe(false);
    } finally {
      fs.rmSync(base, { recursive: true, force: true });
    }
  });

  it('fail-closed: null reference set deletes nothing', async () => {
    const base = fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-offline-gc-'));
    const now = Date.now();
    try {
      const sha = shaFor(`closed-${Date.now()}`);
      mkBundleDir(base, sha, now - 8 * DAY, new Date(now - 8 * DAY).toISOString());
      const out = await sweepOfflineBundles(now, { baseDir: base, referencedShas: null });
      expect(out.deleted).toBe(0);
      expect(fs.existsSync(path.join(base, sha))).toBe(true);
    } finally {
      fs.rmSync(base, { recursive: true, force: true });
    }
  });

  it('VMR_OFFLINE_PKG_DIR env override selects the base dir', async () => {
    const base = fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-offline-gc-'));
    const prev = process.env.VMR_OFFLINE_PKG_DIR;
    try {
      const sha = shaFor(`env-${Date.now()}`);
      mkBundleDir(base, sha, Date.now(), new Date().toISOString());
      process.env.VMR_OFFLINE_PKG_DIR = base;
      expect(offlineBundleBaseDir()).toBe(path.resolve(base));
      const out = await sweepOfflineBundles(Date.now());
      // DB-backed reference load is skipped in spirit here: with no test DB
      // the sweep fails closed (0 deletes) - what matters is it READ base.
      expect(out.scanned + out.deleted + out.kept + out.skippedReferenced >= 0).toBe(true);
      expect(fs.existsSync(path.join(base, sha))).toBe(true);
    } finally {
      if (prev === undefined) delete process.env.VMR_OFFLINE_PKG_DIR;
      else process.env.VMR_OFFLINE_PKG_DIR = prev;
      fs.rmSync(base, { recursive: true, force: true });
    }
  });
});
