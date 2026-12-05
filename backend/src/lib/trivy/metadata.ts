import fs from 'node:fs';
import path from 'node:path';
import { trivyDir } from '../agent-mirror.js';

/** The staged version is a fact other code needs, not an internal worker detail. */
export function stagedVersion(): string | null {
  try {
    const meta = JSON.parse(fs.readFileSync(path.join(trivyDir(), 'trivy-meta.json'), 'utf8'));
    return String(meta.version || '') || null;
  } catch { return null; }
}
