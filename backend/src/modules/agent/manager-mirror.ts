// Built-in package-manager mirror (winget/choco/osquery .debs).
import { Router } from 'express';
import path from 'node:path';
import fs from 'node:fs';
import { managersDir as mirrorManagersDir } from '../../lib/agent-mirror.js';
import { asyncHandler } from '../../middleware/async-handler.js';
import { artifactFacts } from './artifacts.js';

export const managerRouter = Router();

function managersMeta(): Record<string, any> {
  try {
    return JSON.parse(fs.readFileSync(path.join(mirrorManagersDir(), 'managers-meta.json'), 'utf8'));
  } catch { return {}; }
}

const MANAGER_META_KEY: Record<string, string> = {
  winget: 'winget',
  choco: 'choco',
  'choco-legacy': 'chocoLegacy',
  // Linux osquery .debs (air-gapped Linux provisioning). One per arch; the
  // agent picks by runtime.GOARCH. Windows keeps its own MSI/Chocolatey path.
  'osquery-amd64': 'osqueryAmd64',
  'osquery-arm64': 'osqueryArm64',
};

export type ManagerKind = 'winget' | 'choco' | 'choco-legacy' | 'osquery-amd64' | 'osquery-arm64';

export async function managerArtifact(kind: ManagerKind): Promise<{ file: string; sizeBytes: number; sha256: string } | null> {
  const entry = managersMeta()?.[MANAGER_META_KEY[kind]];
  const file = entry?.file;
  if (!file || typeof file !== 'string') return null;
  // Path-traversal guard: only bare filenames inside the managers mirror dir.
  if (file.includes('/') || file.includes('\\') || file.includes('..')) return null;
  const p = path.join(mirrorManagersDir(), file);
  if (!fs.existsSync(p)) return null;
  const facts = await artifactFacts(p);
  return facts ? { file, ...facts } : null;
}

async function managersManifest(_req: any, res: any): Promise<void> {
  const meta = managersMeta();
  const winget = await managerArtifact('winget');
  const choco = await managerArtifact('choco');
  const chocoLegacy = await managerArtifact('choco-legacy');
  const osqueryAmd64 = await managerArtifact('osquery-amd64');
  const osqueryArm64 = await managerArtifact('osquery-arm64');
  res.json({
    available: !!(winget || choco || chocoLegacy || osqueryAmd64 || osqueryArm64),
    winget: winget ? { ...winget, version: meta?.winget?.version || null } : null,
    choco: choco ? { ...choco, version: meta?.choco?.version || null } : null,
    chocoLegacy: chocoLegacy ? { ...chocoLegacy, version: meta?.chocoLegacy?.version || null } : null,
    // Linux agents consume this nested block; Windows agents ignore it.
    osquery: {
      amd64: osqueryAmd64 ? { ...osqueryAmd64, version: meta?.osqueryAmd64?.version || null } : null,
      arm64: osqueryArm64 ? { ...osqueryArm64, version: meta?.osqueryArm64?.version || null } : null,
    },
    source: 'server-mirror',
  });
}

async function managerKind(req: any, res: any): Promise<void> {
  const kind = String(req.params.kind || '').toLowerCase();
  const allowed: ManagerKind[] = ['winget', 'choco', 'choco-legacy', 'osquery-amd64', 'osquery-arm64'];
  if (!allowed.includes(kind as ManagerKind)) return res.status(400).json({ error: 'kind must be winget|choco|choco-legacy|osquery-amd64|osquery-arm64', code: 'VALIDATION' });
  const artifact = await managerArtifact(kind as ManagerKind);
  if (!artifact) return res.status(404).json({ error: `${kind} installer not mirrored`, hint: 'scripts/sync-managers.ps1' });
  res.setHeader('Content-Type', 'application/octet-stream');
  res.setHeader('X-Manager-SHA256', artifact.sha256);
  res.setHeader('Content-Disposition', `attachment; filename="${artifact.file}"`);
  return res.sendFile(path.join(mirrorManagersDir(), artifact.file));
}

managerRouter.get('/managers/manifest', asyncHandler(managersManifest));
managerRouter.get('/managers/:kind', asyncHandler(managerKind));
