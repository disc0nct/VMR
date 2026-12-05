// Posture auditor mirror (Lynis tarball + Apotrope exe): sha-pinned serving.
import { Router } from 'express';
import path from 'node:path';
import fs from 'node:fs';
import { postureDir as mirrorPostureDir } from '../../lib/agent-mirror.js';
import { readPostureMeta } from '../../lib/posture-meta.js';
import { asyncHandler } from '../../middleware/async-handler.js';
import { artifactFacts } from './artifacts.js';

export const postureRouter = Router();

function postureMeta(): Record<string, any> {
  // The reader moved to lib/posture-meta.ts so the posture WORKER and this route
  // share ONE derivation of the contract instead of each parsing the file and
  // drifting. See that file for why a second copy was not acceptable here.
  return readPostureMeta() as Record<string, any>;
}

export async function postureArtifact(kind: 'lynis' | 'apotrope'): Promise<{ file: string; sizeBytes: number; sha256: string } | null> {
  const entry = postureMeta()?.[kind];
  const file = kind === 'lynis' ? entry?.tarball?.file : entry?.exe?.file;
  if (!file || typeof file !== 'string') return null;
  // Path-traversal guard: only bare filenames inside the posture mirror dir.
  if (file.includes('/') || file.includes('\\') || file.includes('..')) return null;
  const p = path.join(mirrorPostureDir(), file);
  if (!fs.existsSync(p)) return null;
  const facts = await artifactFacts(p);
  return facts ? { file, ...facts } : null;
}

async function postureManifest(_req: any, res: any): Promise<void> {
  const meta = postureMeta();
  const lynis = await postureArtifact('lynis');
  const apotrope = await postureArtifact('apotrope');
  res.json({
    available: !!(lynis || apotrope),
    lynis: lynis ? { ...lynis, version: meta?.lynis?.version || null } : null,
    apotrope: apotrope ? { ...apotrope, version: meta?.apotrope?.version || null } : null,
    source: 'server-mirror',
  });
}

async function postureLynis(_req: any, res: any): Promise<void> {
  const artifact = await postureArtifact('lynis');
  if (!artifact) return res.status(404).json({ error: 'lynis tarball not mirrored', hint: 'scripts/sync-posture.ps1' });
  res.setHeader('Content-Type', 'application/gzip');
  res.setHeader('X-Posture-SHA256', artifact.sha256);
  res.setHeader('Content-Disposition', `attachment; filename="${artifact.file}"`);
  return res.sendFile(path.join(mirrorPostureDir(), artifact.file));
}

async function postureApotrope(_req: any, res: any): Promise<void> {
  const artifact = await postureArtifact('apotrope');
  if (!artifact) return res.status(404).json({ error: 'apotrope exe not mirrored', hint: 'scripts/sync-posture.ps1' });
  res.setHeader('Content-Type', 'application/octet-stream');
  res.setHeader('X-Posture-SHA256', artifact.sha256);
  res.setHeader('Content-Disposition', `attachment; filename="${artifact.file}"`);
  return res.sendFile(path.join(mirrorPostureDir(), artifact.file));
}

postureRouter.get('/posture/manifest', asyncHandler(postureManifest));
postureRouter.get('/posture/lynis', asyncHandler(postureLynis));
postureRouter.get('/posture/apotrope', asyncHandler(postureApotrope));
