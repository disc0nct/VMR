/**
 * CI alternative to the in-process watcher: exits 1 when upstream trivy is
 * newer than the staged mirror (agent/dist/trivy/trivy-meta.json).
 * Wire into GitHub Actions / any scheduler; non-zero exit triggers the
 * rebuild pipeline (sync-trivy.ps1 -> build -> deploy).
 * Run: npx tsx scripts/check-trivy-release.ts
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const GITHUB_LATEST = 'https://api.github.com/repos/aquasecurity/trivy/releases/latest';
const TRIVY_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../agent/dist/trivy');

function stagedVersion(): string | null {
  try {
    const meta = JSON.parse(fs.readFileSync(path.join(TRIVY_DIR, 'trivy-meta.json'), 'utf8'));
    return String(meta.version || '') || null;
  } catch { return null; }
}

function compareSemver(a: string, b: string): number {
  const pa = a.replace(/^v/, '').split('.').map((n) => parseInt(n, 10) || 0);
  const pb = b.replace(/^v/, '').split('.').map((n) => parseInt(n, 10) || 0);
  for (let i = 0; i < 3; i++) {
    const d = (pa[i] || 0) - (pb[i] || 0);
    if (d !== 0) return d < 0 ? -1 : 1;
  }
  return 0;
}

async function main(): Promise<void> {
  const staged = stagedVersion();
  const res = await fetch(GITHUB_LATEST, {
    headers: { 'User-Agent': 'VMR-trivy-watcher/0.1', Accept: 'application/vnd.github+json' },
    signal: AbortSignal.timeout(15_000),
  });
  if (!res.ok) {
    console.error(`GitHub API HTTP ${res.status}`);
    process.exit(2); // 2 = infra error, do not treat as "update available"
  }
  const j: any = await res.json();
  const latest = String(j?.tag_name || '').replace(/^v/, '');
  console.log(`staged=${staged ?? 'none'} latest=${latest}`);
  if (!staged || compareSemver(latest, staged) > 0) {
    console.error(`UPDATE AVAILABLE: trivy ${latest} (staged ${staged ?? 'none'}). Run scripts/sync-trivy.ps1 -Version ${latest}, rebuild agent dist, redeploy.`);
    process.exit(1);
  }
  console.log('mirror is up to date');
}

void main();
