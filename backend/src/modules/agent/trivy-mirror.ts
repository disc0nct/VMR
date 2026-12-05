// Trivy engine + DB mirror: staged-engine validity, manifests and streams.
import { Router } from 'express';
import path from 'node:path';
import fs from 'node:fs';
import { trivyDir as mirrorTrivyDir } from '../../lib/agent-mirror.js';
import { asyncHandler } from '../../middleware/async-handler.js';
import { artifactFacts } from './artifacts.js';

export const trivyRouter = Router();

function trivyFileForPlatform(goos: string, arch: string): string | null {
  const a = arch.includes('arm') || arch.includes('aarch64') ? 'arm64' : 'amd64';
  if (goos === 'windows') return `trivy-windows-${a}.exe`;
  return `trivy-linux-${a}`;
}

export const MIN_USABLE_TRIVY_ENGINE_BYTES = 1024 * 1024;

export interface TrivyEngineArtifact {
  file: string;
  path: string;
  sizeBytes: number;
  sha256: string;
}

function trivyEngineUnavailableReason(goos: string, arch: string): string | null {
  const file = trivyFileForPlatform(goos, arch);
  if (!file) return 'unsupported platform';
  const p = path.join(mirrorTrivyDir(), file);
  let st: fs.Stats;
  try {
    st = fs.statSync(p);
  } catch {
    return 'not-mirrored';
  }
  if (!st.isFile()) return 'not-a-regular-file';
  if (st.size < MIN_USABLE_TRIVY_ENGINE_BYTES) {
    return `staged engine is ${st.size} bytes, below the ${MIN_USABLE_TRIVY_ENGINE_BYTES}-byte floor for a usable scanner`;
  }
  return null;
}

async function mirroredTrivyEngine(goos: string, arch: string): Promise<TrivyEngineArtifact | null> {
  if (trivyEngineUnavailableReason(goos, arch) !== null) return null;
  const file = trivyFileForPlatform(goos, arch)!;
  const p = path.join(mirrorTrivyDir(), file);
  const facts = await artifactFacts(p);
  return facts ? { file, path: p, ...facts } : null;
}

function trivyMeta(): Record<string, any> {
  try {
    return JSON.parse(fs.readFileSync(path.join(mirrorTrivyDir(), 'trivy-meta.json'), 'utf8'));
  } catch { return {}; }
}

async function trivyManifest(req: any, res: any): Promise<void> {
  const goos = String(req.query.os || '').toLowerCase();
  const arch = String(req.query.arch || 'amd64').toLowerCase();
  if (!['windows', 'linux'].includes(goos)) return res.status(400).json({ error: 'os must be windows|linux' });
  const engine = await mirroredTrivyEngine(goos, arch);
  const dbFile = path.join(mirrorTrivyDir(), 'trivy-db.tar.gz');
  const dbFacts = await artifactFacts(dbFile);
  const db = dbFacts ? { file: 'trivy-db.tar.gz', ...dbFacts } : null;
  const meta = trivyMeta();
  res.json({
    available: !!engine,
    binary: engine ? { file: engine.file, sizeBytes: engine.sizeBytes, sha256: engine.sha256 } : null,
    db,
    version: meta.version || null,
    source: 'server-mirror',
    // Why not, in the operator's terms: "not-mirrored" and "the staged engine
    // is a 0-byte partial" are different problems with different fixes, and the
    // agent can only log the reason it is given.
    unavailableReason: engine ? null : trivyEngineUnavailableReason(goos, arch),
  });
}

async function trivyBinary(req: any, res: any): Promise<void> {
  const goos = String(req.query.os || '').toLowerCase();
  const arch = String(req.query.arch || 'amd64').toLowerCase();
  if (!['windows', 'linux'].includes(goos)) return res.status(400).json({ error: 'os must be windows|linux' });
  const engine = await mirroredTrivyEngine(goos, arch);
  if (!engine) {
    return res.status(404).json({
      error: `trivy binary not usable for this platform: ${trivyFileForPlatform(goos, arch)}`,
      code: 'TRIVY_ENGINE_NOT_USABLE',
      reason: trivyEngineUnavailableReason(goos, arch),
      hint: 'scripts/sync-trivy.ps1',
    });
  }
  res.setHeader('Content-Type', 'application/octet-stream');
  res.setHeader('Content-Disposition', `attachment; filename="${engine.file}"`);
  return res.sendFile(engine.path);
}

function trivyDb(_req: any, res: any): void {
  const p = path.join(mirrorTrivyDir(), 'trivy-db.tar.gz');
  if (!fs.existsSync(p)) {
    // The hint names the writer that CAN produce this file. It used to name
    // scripts/sync-trivy.ps1, which cannot: its db.tar.gz URL 404s for every
    // version (the trivy-db repo's newest release is v1-end-of-support, 2023,
    // zero assets), so an operator following it would re-run a failing script
    // and learn nothing. The seed is WORKER-owned: `POST /api/v1/settings/trivy/check`
    // runs syncTrivyDbIfStale(), which drives the staged engine to fetch it,
    // and which needs a staged engine plus trivy_auto_update_db=ON to succeed.
    return res.status(404).json({
      error: 'trivy-db seed not mirrored',
      code: 'TRIVY_DB_SEED_NOT_MIRRORED',
      hint: 'POST /api/v1/settings/trivy/check (SuperAdmin) - the seed is worker-managed; requires a staged trivy-windows-amd64.exe and trivy_auto_update_db=ON',
    });
  }
  res.setHeader('Content-Type', 'application/gzip');
  res.setHeader('Content-Disposition', 'attachment; filename="trivy-db.tar.gz"');
  return res.sendFile(p);
}

trivyRouter.get('/trivy/manifest', asyncHandler(trivyManifest));
trivyRouter.get('/trivy/binary', asyncHandler(trivyBinary));
trivyRouter.get('/trivy/db', trivyDb);
