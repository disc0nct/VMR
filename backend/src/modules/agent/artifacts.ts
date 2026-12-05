// Agent bootstrap artifacts: the allow-list, path guards, the stable error
// shape and the async size+digest facts shared by every mirror.
import path from 'node:path';
import fs from 'node:fs';
import { streamedFileDigest } from '../../lib/file-digest.js';
import { agentBinaryDir } from '../../lib/agent-mirror.js';

export const MAX_MANIFEST_BYTES = 64 * 1024;
export const MAX_BOOTSTRAP_ARTIFACT_BYTES = 512 * 1024 * 1024;

// Real compiled artifacts from agent/dist (or agent/supervisor for local exe).
// The artifact name is an allow-list entry, never a caller-supplied path.
export const DIST_FILES: Record<string, { file: string; type: string }> = {
  'vmr-agent-windows-amd64.exe': { file: 'vmr-agent-windows-amd64.exe', type: 'application/octet-stream' },
  'vmr-agent-windows-amd64-win7.exe': { file: 'vmr-agent-windows-amd64-win7.exe', type: 'application/octet-stream' },
  'vmr-agent-linux-amd64': { file: 'vmr-agent-linux-amd64', type: 'application/octet-stream' },
  'vmr-agent-linux-arm64': { file: 'vmr-agent-linux-arm64', type: 'application/octet-stream' },
  'collect.py': { file: 'collect.py', type: 'text/x-python' },
};

export function artifactPath(file: string): string | null {
  if (!DIST_FILES[file] || file !== path.basename(file)) return null;
  const p = path.join(agentBinaryDir(), file);
  const root = path.resolve(agentBinaryDir());
  if (path.dirname(path.resolve(p)) !== root) return null;
  return p;
}

export function manifestError(res: any): void {
  // Stable P0 response contract: never include the remote URL, attacker
  // origin, key material, or a parser error in the body.
  res.status(422).json({ error: 'artifact verification failed', code: 'ARTIFACT_SIGNATURE_INVALID' });
}

/** size + digest of one mirrored artifact, or null if it is not readable. */
export async function artifactFacts(p: string): Promise<{ sizeBytes: number; sha256: string } | null> {
  try {
    const st = await fs.promises.stat(p);
    if (!st.isFile()) return null;
    const d = await streamedFileDigest(p);
    return { sizeBytes: d.size, sha256: d.sha256 };
  } catch {
    // An unreadable artifact is an ABSENCE, and reporting it as "no size, no
    // digest" would let a manifest describe a file it never read. It is null
    // here, and every call site treats null as "not available" rather than
    // inventing a value.
    return null;
  }
}
