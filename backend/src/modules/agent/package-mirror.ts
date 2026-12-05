// On-demand per-app package mirror.
import { Router } from 'express';
import path from 'node:path';
import fs from 'node:fs';
import { packagesDir as mirrorPackagesDir } from '../../lib/agent-mirror.js';
import { asyncHandler } from '../../middleware/async-handler.js';
import { artifactFacts } from './artifacts.js';

export const packageRouter = Router();

const APP_ID_RE = /^[a-z0-9._-]{1,64}$/;

function packagesMeta(): Record<string, any> {
  try {
    return JSON.parse(fs.readFileSync(path.join(mirrorPackagesDir(), 'packages-meta.json'), 'utf8'));
  } catch { return {}; }
}

export function listMirroredPackages(): Record<string, { version: string; file: string }> {
  const apps = packagesMeta()?.apps;
  if (!apps || typeof apps !== 'object' || Array.isArray(apps)) return {};
  const out: Record<string, { version: string; file: string }> = {};
  for (const name of Object.keys(apps)) {
    if (!APP_ID_RE.test(name)) continue;
    const e = apps[name];
    if (e && typeof e.version === 'string' && typeof e.file === 'string') out[name] = { version: e.version, file: e.file };
  }
  return out;
}

export async function resolveMirroredPackage(pkgName: string): Promise<{ app: string; version: string; file: string; sha256: string; sizeBytes: number } | null> {
  const norm = String(pkgName || '').toLowerCase().replace(/[^a-z0-9._-]/g, '');
  if (!norm) return null;
  const staged = listMirroredPackages();
  if (!staged[norm]) return null;
  const artifact = await packageArtifact(norm);
  if (!artifact) return null;
  return { app: norm, version: staged[norm].version, file: artifact.file, sha256: artifact.sha256, sizeBytes: artifact.sizeBytes };
}

export async function packageArtifact(app: string): Promise<{ file: string; sizeBytes: number; sha256: string } | null> {
  if (!APP_ID_RE.test(app)) return null;
  const entry = packagesMeta()?.apps?.[app];
  const file = entry?.file;
  if (!file || typeof file !== 'string') return null;
  // Path-traversal guard: only bare filenames inside the packages mirror dir.
  if (file.includes('/') || file.includes('\\') || file.includes('..')) return null;
  const p = path.join(mirrorPackagesDir(), file);
  if (!fs.existsSync(p)) return null;
  const facts = await artifactFacts(p);
  return facts ? { file, ...facts } : null;
}

async function packagesManifest(_req: any, res: any): Promise<void> {
  const meta = packagesMeta();
  const apps: Record<string, any> = {};
  const staged = meta?.apps && typeof meta.apps === 'object' ? meta.apps : {};
  for (const name of Object.keys(staged)) {
    const a = await packageArtifact(name);
    if (a) apps[name] = { ...a, version: staged[name]?.version || null };
  }
  let retained = true;
  try {
    const { isPackageMirrorRetained } = await import('../settings/routes.js');
    retained = await isPackageMirrorRetained();
  } catch {}
  res.json({ available: Object.keys(apps).length > 0, apps, retained, source: 'server-mirror' });
}

async function packageApp(req: any, res: any): Promise<void> {
  const app = String(req.params.app || '').toLowerCase();
  if (!APP_ID_RE.test(app)) return res.status(400).json({ error: 'invalid app id (use [a-z0-9._-], max 64 chars)', code: 'VALIDATION' });
  const artifact = await packageArtifact(app);
  if (!artifact) return res.status(404).json({ error: `package not mirrored: ${app}`, code: 'PACKAGE_NOT_MIRRORED', hint: 'stage it on demand: scripts/sync-packages.ps1 -App <name> -Version <ver> or POST /api/v1/settings/packages/stage' });
  res.setHeader('Content-Type', 'application/octet-stream');
  res.setHeader('X-Package-SHA256', artifact.sha256);
  res.setHeader('Content-Disposition', `attachment; filename="${artifact.file}"`);
  // Toggle OFF = pass-through cache: delete the staged file once served.
  // The agent already holds its bytes (or the download failed and nothing
  // was consumed) — deletion only affects future serves, which re-fetch.
  let retained = true;
  try {
    const { isPackageMirrorRetained } = await import('../settings/routes.js');
    retained = await isPackageMirrorRetained();
  } catch {}
  const filePath = path.join(mirrorPackagesDir(), artifact.file);
  if (!retained) {
    res.on('finish', () => { try { fs.rmSync(filePath, { force: true }); } catch {} });
  }
  return res.sendFile(filePath);
}

packageRouter.get('/packages/manifest', asyncHandler(packagesManifest));
packageRouter.get('/packages/:app', asyncHandler(packageApp));
