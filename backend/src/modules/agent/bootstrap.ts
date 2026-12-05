// Bootstrap-facing agent routes: server URLs, the collector, the signed
// install manifest and the binary download listing. Mounted in the original
// order; /health is exported for the aggregator to register at its old spot.
import { Router } from 'express';
import path from 'node:path';
import fs from 'node:fs';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { enrollmentPayload, resolveBootstrapOrigin, backendPort } from '../../lib/net.js';
import { getOrCreateSigningKey, serverKeyId } from '../../lib/pki.js';
import { signArtifactManifest } from '../../lib/artifact-manifest.js';
import { agentBinaryDir } from '../../lib/agent-mirror.js';
import { asyncHandler } from '../../middleware/async-handler.js';
import { artifactPath, manifestError, DIST_FILES, MAX_BOOTSTRAP_ARTIFACT_BYTES } from './artifacts.js';

export const bootstrapRouter = Router();

async function serverUrls(_req: any, res: any): Promise<void> {
  // AG-007: in production this is the same pinned seam the heartbeat
  // advertises, and an unconfigured origin fails closed instead of listing
  // plaintext LAN addresses an agent would persist as its failover pool.
  // OUTSIDE production the console may offer discovered LAN addresses
  // alongside the configured origin (enrollmentServerUrls documents the
  // bounds): a pinned `SERVER_URL` left over from a previous network otherwise
  // strands every install after an Ethernet -> Wi-Fi move.
  // The default-route probe only ORDERS the list: it answers "which of my
  // adapters is the machine actually using right now". `enrollmentPayload`
  // owns that whole decision (and skips the probe in production), so this
  // handler cannot forget to pass the answer through.
  const payload = await enrollmentPayload();
  if (payload.addresses.length === 0) {
    return res.status(503).json({ error: 'server origin is not configured', code: 'BOOTSTRAP_ORIGIN_UNCONFIGURED', urls: [], addresses: [], primary: '', widening: payload.widening, port: backendPort() });
  }
  return res.json({ ...payload, port: backendPort() });
}

function collectorPy(req: any, res: any): void {
  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  try {
    // Try to serve real collector from disk (backend -> ../../agent/collector/collect.py)
    const here = path.dirname(fileURLToPath(import.meta.url));
    const p = path.resolve(here, '../../../../agent/collector/collect.py');
    if (fs.existsSync(p)) {
      const txt = fs.readFileSync(p, 'utf8');
      res.setHeader('Content-Disposition', 'attachment; filename="collect.py"');
      return res.send(txt);
    }
  } catch {}
  // Fallback stub
  res.send(`#!/usr/bin/env python3\n# VMR collector stub — replace with agent/collector/collect.py\nimport json, platform; print(json.dumps({"hostname": platform.node(), "os": platform.system()}))`);
}

function installManifest(req: any, res: any): void {
  const file = typeof req.query.artifact === 'string' ? req.query.artifact.trim() : '';
  if (!file || !DIST_FILES[file] || file !== path.basename(file)) {
    return res.status(400).json({ error: 'artifact must be an allow-listed file', code: 'VALIDATION' });
  }
  const artifact = artifactPath(file);
  if (!artifact || !fs.existsSync(artifact)) {
    return res.status(404).json({ error: 'Artifact not built', code: 'ARTIFACT_NOT_FOUND' });
  }
  let origin: string;
  try {
    origin = resolveBootstrapOrigin(req).origin;
  } catch (e: any) {
    return res.status(503).json({ error: 'bootstrap origin is not configured', code: 'BOOTSTRAP_ORIGIN_UNCONFIGURED' });
  }
  let key: { publicKeyB64: string; privateKeyB64: string };
  try {
    key = getOrCreateSigningKey();
  } catch {
    return res.status(503).json({ error: 'bootstrap trust material is unavailable', code: 'TRUST_MATERIAL_UNAVAILABLE' });
  }
  const bytes = fs.readFileSync(artifact);
  if (bytes.length > MAX_BOOTSTRAP_ARTIFACT_BYTES) return manifestError(res);
  try {
    const manifest = signArtifactManifest({ origin, file, sizeBytes: bytes.length, sha256: crypto.createHash('sha256').update(bytes).digest('hex'), keyId: serverKeyId() }, key.privateKeyB64);
    return res.json(manifest);
  } catch {
    return manifestError(res);
  }
}

function downloadArtifact(req: any, res: any): void {
  const entry = DIST_FILES[req.params.file];
  if (!entry) return res.status(404).json({ error: 'Unknown artifact', available: Object.keys(DIST_FILES) });
  // agentBinaryDir() and NOTHING else. The signed manifest above, this stream
  // and the listing below must all read the SAME directory, or a test that
  // stages a probe root gets a manifest for bytes it can never download.
  //
  // A second candidate used to sit in this array (agent/supervisor/
  // vmr-agent.exe, for local development) behind a `basename === entry.file`
  // guard that could never match: every allow-listed name is
  // `vmr-agent-<os>-<arch>`, so that path was unreachable while still being
  // read as a second answer to "where are the agent binaries" - a restated
  // repo path outside lib/agent-mirror.ts, exactly the shape this file's
  // mirror discipline exists to prevent. Its absolute paths were also echoed
  // in the 404 body, and this route is ANONYMOUS (bootstrap), so an
  // unprivileged caller could read the server's local directory layout out of
  // it. The 404 now names the artifact and the build step, nothing else.
  const p = path.join(agentBinaryDir(), entry.file);
  if (!fs.existsSync(p)) {
    return res.status(404).json({ error: 'Artifact not built. Run: go build (see agent/README.md)', file: entry.file });
  }
  res.setHeader('Content-Type', entry.type);
  res.setHeader('Content-Disposition', `attachment; filename="${entry.file}"`);
  return res.sendFile(p);
}

function listDownloads(_req: any, res: any): void {
  const avail = Object.entries(DIST_FILES).map(([route, e]) => {
    const p = path.join(agentBinaryDir(), e.file);
    return { route: `/api/v1/agent/download/${route}`, file: e.file, sizeBytes: fs.existsSync(p) ? fs.statSync(p).size : null };
  });
  res.json({ downloads: avail, install: { windows: '/api/v1/agent/install.ps1?token=…', linux: '/api/v1/agent/install.sh?token=…' } });
}

bootstrapRouter.get('/server-urls', asyncHandler(serverUrls));
bootstrapRouter.get('/collector.py', collectorPy);
bootstrapRouter.get('/install-manifest', installManifest);
bootstrapRouter.get('/download/:file', downloadArtifact);
bootstrapRouter.get('/downloads', listDownloads);

export function agentHealth(req: any, res: any): void {
  res.json({ status: 'ok', enroll: '/api/v1/enroll', install: { windows: '/api/v1/agent/install.ps1', linux: '/api/v1/agent/install.sh' } });
}
