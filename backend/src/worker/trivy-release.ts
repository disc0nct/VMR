/**
 * Trivy upstream release watcher.
 *
 * Polls the aquasecurity/trivy GitHub releases API (daily by default) and
 * compares the latest tag with the version mirrored in agent/dist/trivy/
 * (trivy-meta.json, written by scripts/sync-trivy.ps1). When upstream is
 * newer:
 *   - platformSetting `trivy_update_available` = {latest, staged, seenAt}
 *   - audit event `trivy.update_available`
 *   - integration webhook dispatch `trivy.update_available` (existing
 *     webhook fleet — same pipeline as remediation events)
 *
 * Works for air-gapped ops too: if GitHub is unreachable the check is
 * silently skipped until the next tick. A CI alternative lives at
 * scripts/check-trivy-release.ts (exit 1 when upstream is newer).
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { prisma } from '../lib/prisma.js';

const GITHUB_LATEST = 'https://api.github.com/repos/aquasecurity/trivy/releases/latest';
const SETTING_KEY = 'trivy_update_available';

const TRIVY_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../agent/dist/trivy');

function stagedVersion(): string | null {
  try {
    const meta = JSON.parse(fs.readFileSync(path.join(TRIVY_DIR, 'trivy-meta.json'), 'utf8'));
    return String(meta.version || '') || null;
  } catch { return null; }
}

/** Numeric-segment semver compare ("0.74.0" vs "0.75.1"). -1/0/1. */
export function compareSemver(a: string, b: string): number {
  const pa = String(a).replace(/^v/, '').split('.').map((n) => parseInt(n, 10) || 0);
  const pb = String(b).replace(/^v/, '').split('.').map((n) => parseInt(n, 10) || 0);
  for (let i = 0; i < 3; i++) {
    const d = (pa[i] || 0) - (pb[i] || 0);
    if (d !== 0) return d < 0 ? -1 : 1;
  }
  return 0;
}

export interface TrivyCheckResult {
  latest: string | null;
  staged: string | null;
  updateAvailable: boolean;
  error?: string;
}

/** One check. Network errors resolve with error set (never throw). */
export async function checkTrivyRelease(): Promise<TrivyCheckResult> {
  const staged = stagedVersion();
  try {
    const res = await fetch(GITHUB_LATEST, {
      headers: { 'User-Agent': 'VMR-trivy-watcher/0.1', Accept: 'application/vnd.github+json' },
      signal: AbortSignal.timeout(15_000),
    });
    if (!res.ok) return { latest: null, staged, updateAvailable: false, error: `GitHub API HTTP ${res.status}` };
    const j: any = await res.json();
    const latest = String(j?.tag_name || '').replace(/^v/, '') || null;
    if (!latest) return { latest: null, staged, updateAvailable: false, error: 'no tag_name in release payload' };
    const updateAvailable = staged ? compareSemver(latest, staged) > 0 : false;
    if (updateAvailable) {
      const payload = { latest, staged, seenAt: new Date().toISOString() };
      try {
        const existing = await prisma.platformSetting.findUnique({ where: { key: SETTING_KEY } });
        const prev: any = existing ? JSON.parse(String(existing.value)) : null;
        if (prev?.latest !== latest) {
          await prisma.platformSetting.upsert({
            where: { key: SETTING_KEY },
            update: { value: JSON.stringify(payload) },
            create: { key: SETTING_KEY, value: JSON.stringify(payload) },
          });
          try {
            const { appendAudit } = await import('../modules/audit/routes.js');
            await appendAudit({ action: 'trivy.update_available', targetType: 'platform', targetId: 'trivy', afterJson: payload });
          } catch {}
          try {
            const { dispatch } = await import('../modules/integration/dispatcher.js');
            await dispatch('trivy.update_available', payload);
          } catch {}
        }
      } catch { /* DB down: skip persistence, next tick retries */ }
    }
    return { latest, staged, updateAvailable };
  } catch (e: any) {
    return { latest: null, staged, updateAvailable: false, error: String(e?.message || e).slice(0, 120) };
  }
}

let started = false;

/** Start the daily watcher (idempotent; skipped under vitest). */
export function startTrivyReleaseWatcher(intervalMs: number = 12 * 3600 * 1000): void {
  if (started) return;
  started = true;
  const tick = () => { void checkTrivyRelease(); };
  const t = setTimeout(tick, 60_000); // first check 60s after boot
  const iv = setInterval(tick, Math.max(3600_000, intervalMs));
  if (typeof t.unref === 'function') t.unref();
  if (typeof iv.unref === 'function') iv.unref();
}
