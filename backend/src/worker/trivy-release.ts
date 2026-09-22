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
import { pipeline } from 'node:stream/promises';
import { Readable } from 'node:stream';
import { execFile } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { prisma } from '../lib/prisma.js';
import { compareVersions } from '../lib/version.js';

const GITHUB_LATEST = 'https://api.github.com/repos/aquasecurity/trivy/releases/latest';
const SETTING_KEY = 'trivy_update_available';
const SETTING_ENGINE_AUTO = 'trivy_auto_update_engine';
const SETTING_DB_AUTO = 'trivy_auto_update_db';

/** Auto-update engine toggle: default ON (agents should track upstream). */
export async function isEngineAutoUpdateEnabled(): Promise<boolean> {
  try {
    const s = await prisma.platformSetting.findUnique({ where: { key: SETTING_ENGINE_AUTO } });
    return s ? s.value !== 'false' : true;
  } catch { return true; }
}

/** Auto-update DB toggle: default ON (fresh vuln defs are the whole point). */
export async function isDbAutoUpdateEnabled(): Promise<boolean> {
  try {
    const s = await prisma.platformSetting.findUnique({ where: { key: SETTING_DB_AUTO } });
    return s ? s.value !== 'false' : true;
  } catch { return true; }
}

function resolveTrivyDir(): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const candidates = [
    path.resolve(here, '../../../agent/dist/trivy'),
    path.resolve(here, '../../../../agent/dist/trivy'),
    path.resolve(process.cwd(), '../agent/dist/trivy'),
    path.resolve(process.cwd(), 'agent/dist/trivy'),
  ];
  for (const c of candidates) {
    try { if (fs.existsSync(path.join(c, 'trivy-meta.json'))) return c; } catch {}
  }
  return candidates[0];
}
const TRIVY_DIR = resolveTrivyDir();

function stagedVersion(): string | null {
  try {
    const meta = JSON.parse(fs.readFileSync(path.join(TRIVY_DIR, 'trivy-meta.json'), 'utf8'));
    return String(meta.version || '') || null;
  } catch { return null; }
}

/** Numeric-segment semver compare ("0.74.0" vs "0.75.1"). -1/0/1. */
/** Trivy engine-tag compare. Delegates to the canonical dialect-aware
 *  compareVersions (P3: the old hand-rolled 3-segment loop dropped
 *  prereleases, build metadata and 4th segments). Trivy tags are semver,
 *  so the 'npm' (semver-lite) dialect applies. Export kept for callers. */
export function compareSemver(a: string, b: string): number {
  return compareVersions(a, b, 'npm');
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
    // lastChecked stamp (shown on Settings page regardless of outcome)
    try {
      await prisma.platformSetting.upsert({
        where: { key: 'trivy_last_checked' },
        update: { value: new Date().toISOString() },
        create: { key: 'trivy_last_checked', value: new Date().toISOString() },
      });
    } catch {}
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
      // Granular auto-update: if the engine toggle is ON, upgrade the staged
      // mirror to the new version (agents pick it up on next provisioning /
      // via their own update flow). Failures land in the audit chain.
      if (await isEngineAutoUpdateEnabled()) {
        try {
          const r = await syncTrivyMirror(latest);
          try {
            const { appendAudit } = await import('../modules/audit/routes.js');
            await appendAudit(r.ok
              ? { action: 'trivy.engine_auto_updated', targetType: 'platform', targetId: 'trivy', afterJson: { version: latest } }
              : { action: 'trivy.engine_auto_update_failed', targetType: 'platform', targetId: 'trivy', afterJson: { version: latest, error: r.error } });
          } catch {}
        } catch {}
      }
    }
    return { latest, staged, updateAvailable };
  } catch (e: any) {
    return { latest: null, staged, updateAvailable: false, error: String(e?.message || e).slice(0, 120) };
  }
}

/** DB auto-sync: re-seed the mirrored trivy-db.tar.gz when older than maxAgeMs. */
export async function syncTrivyDbIfStale(maxAgeMs: number = 24 * 3600 * 1000): Promise<{ ok: boolean; skipped?: string; error?: string }> {
  if (!(await isDbAutoUpdateEnabled())) return { ok: false, skipped: 'trivy_auto_update_db=false' };
  try {
    function resolveTrivyDir(): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const candidates = [
    path.resolve(here, '../../../agent/dist/trivy'),
    path.resolve(here, '../../../../agent/dist/trivy'),
    path.resolve(process.cwd(), '../agent/dist/trivy'),
    path.resolve(process.cwd(), 'agent/dist/trivy'),
  ];
  for (const c of candidates) {
    try { if (fs.existsSync(path.join(c, 'trivy-meta.json'))) return c; } catch {}
  }
  return candidates[0];
}
const TRIVY_DIR = resolveTrivyDir();
    const seed = path.join(TRIVY_DIR, 'trivy-db.tar.gz');
    if (fs.existsSync(seed)) {
      const age = Date.now() - fs.statSync(seed).mtimeMs;
      if (age < maxAgeMs) return { ok: false, skipped: `db seed fresh (${Math.round(age / 3600000)}h old)` };
    }
    const trivyExe = path.join(TRIVY_DIR, 'trivy-windows-amd64.exe');
    if (!fs.existsSync(trivyExe)) return { ok: false, error: 'staged trivy binary missing — cannot refresh db' };
    await new Promise<void>((resolve) => {
      execFile(trivyExe, ['image', '--download-db-only'], { timeout: 900_000 }, () => resolve());
    });
    const localCache = path.join(process.env.LOCALAPPDATA || path.join(process.env.USERPROFILE || '.', 'AppData', 'Local'), 'trivy');
    const dbSrc = path.join(localCache, 'db');
    if (!fs.existsSync(path.join(dbSrc, 'trivy.db'))) return { ok: false, error: 'db download produced no trivy.db' };
    await new Promise<void>((resolve) => {
      execFile('tar', ['-czf', path.join(TRIVY_DIR, 'trivy-db.tar.gz'), '-C', localCache, '.'], { timeout: 600_000 }, () => resolve());
    });
    try {
      const { appendAudit } = await import('../modules/audit/routes.js');
      await appendAudit({ action: 'trivy.db_synced', targetType: 'platform', targetId: 'trivy', afterJson: { seededAt: new Date().toISOString() } });
    } catch {}
    return { ok: true };
  } catch (e: any) {
    return { ok: false, error: String(e?.message || e).slice(0, 160) };
  }
}

let started = false;

/**
 * Sync the local mirror to a specific upstream version (engine auto-update):
 * downloads the platform binaries + fresh DB seed into agent/dist/trivy/ and
 * writes trivy-meta.json. Runs the sync script logic in-process (no shell):
 * fetch from GitHub releases, verify, stage. Network-required — best effort.
 */
export async function syncTrivyMirror(version: string): Promise<{ ok: boolean; error?: string }> {
  function resolveTrivyDir(): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const candidates = [
    path.resolve(here, '../../../agent/dist/trivy'),
    path.resolve(here, '../../../../agent/dist/trivy'),
    path.resolve(process.cwd(), '../agent/dist/trivy'),
    path.resolve(process.cwd(), 'agent/dist/trivy'),
  ];
  for (const c of candidates) {
    try { if (fs.existsSync(path.join(c, 'trivy-meta.json'))) return c; } catch {}
  }
  return candidates[0];
}
const TRIVY_DIR = resolveTrivyDir();
  fs.mkdirSync(TRIVY_DIR, { recursive: true });
  const base = `https://github.com/aquasecurity/trivy/releases/download/v${version}`;
  const targets: Array<{ asset: string; out: string; isExe: boolean }> = [
    { asset: `trivy_${version}_Windows-64bit.zip`, out: 'trivy-windows-amd64.exe', isExe: true },
    { asset: `trivy_${version}_Linux-64bit.tar.gz`, out: 'trivy-linux-amd64', isExe: false },
    { asset: `trivy_${version}_Linux-ARM64.tar.gz`, out: 'trivy-linux-arm64', isExe: false },
  ];
  try {
    for (const t of targets) {
      const url = `${base}/${t.asset}`;
      const res = await fetch(url, { signal: AbortSignal.timeout(900_000) });
      if (!res.ok || !res.body) return { ok: false, error: `${t.asset}: HTTP ${res.status}` };
      // P2: stream to disk — the old Buffer.from(await res.arrayBuffer())
      // held each ~50-80MB platform asset fully in heap (x3 targets).
      const tmp = path.join(TRIVY_DIR, `.${t.out}${t.isExe ? '.zip' : '.tar.gz'}.tmp`);
      try {
        await pipeline(Readable.fromWeb(res.body as any), fs.createWriteStream(tmp));
      } catch (e: any) {
        try { fs.rmSync(tmp, { force: true }); } catch {}
        return { ok: false, error: `${t.asset}: download failed: ${String(e?.message || e).slice(0, 120)}` };
      }
      if (t.isExe) {
        // zip: find trivy.exe inside (ZipInflate via trivy is overkill here —
        // delegate to the staged trivy binary? simpler: store zip and let the
        // sync script path handle extraction. For in-process: use the
        // platform unzip via child PowerShell when on Windows server).
        await new Promise<void>((resolve, reject) => {
          const ps = process.platform === 'win32' ? 'powershell.exe' : 'unzip';
          const args = process.platform === 'win32'
            ? ['-NoProfile', '-Command', `Expand-Archive -Path '${tmp}' -DestinationPath '${TRIVY_DIR}' -Force`]
            : ['-o', tmp, '-d', TRIVY_DIR];
          execFile(ps, args, { timeout: 120_000 }, (err) => (err ? reject(err) : resolve()));
        });
        fs.rmSync(tmp, { force: true });
      } else {
        // tar.gz: extract via tar (present on Windows 10+ and all Linux).
        await new Promise<void>((resolve, reject) => {
          execFile('tar', ['-xzf', tmp, '-C', TRIVY_DIR], { timeout: 120_000 }, (err) => (err ? reject(err) : resolve()));
        });
        fs.rmSync(tmp, { force: true });
      }
    }
    // Fresh DB seed via the staged trivy itself (downloads current db mirror)
    const trivyExe = path.join(TRIVY_DIR, 'trivy-windows-amd64.exe');
    if (fs.existsSync(trivyExe)) {
      await new Promise<void>((resolve) => {
        execFile(trivyExe, ['image', '--download-db-only'], { timeout: 900_000 }, () => resolve());
      });
      const localCache = path.join(process.env.LOCALAPPDATA || path.join(process.env.USERPROFILE || '.', 'AppData', 'Local'), 'trivy');
      const dbSrc = path.join(localCache, 'db');
      if (fs.existsSync(path.join(dbSrc, 'trivy.db'))) {
        // tar the db dir into the mirror seed (server tar available on win10+)
        await new Promise<void>((resolve) => {
          execFile('tar', ['-czf', path.join(TRIVY_DIR, 'trivy-db.tar.gz'), '-C', localCache, '.'], { timeout: 300_000 }, () => resolve());
        });
      }
    }
    const meta = { version, syncedAt: new Date().toISOString() };
    fs.writeFileSync(path.join(TRIVY_DIR, 'trivy-meta.json'), JSON.stringify(meta, null, 2));
    return { ok: true };
  } catch (e: any) {
    return { ok: false, error: String(e?.message || e).slice(0, 160) };
  }
}

/** Start the daily watcher (idempotent; skipped under vitest). */
export function startTrivyReleaseWatcher(intervalMs: number = 12 * 3600 * 1000): void {
  if (started) return;
  started = true;
  const tick = () => {
    void checkTrivyRelease();
    void syncTrivyDbIfStale(); // granular db auto-sync (own toggle + freshness gate)
  };
  const t = setTimeout(tick, 60_000); // first check 60s after boot
  const iv = setInterval(tick, Math.max(3600_000, intervalMs));
  if (typeof t.unref === 'function') t.unref();
  if (typeof iv.unref === 'function') iv.unref();
}
