import fs from 'node:fs';
import path from 'node:path';
import { runChecked, type ChildOutcome, type TrivyExecFile } from './child-process.js';
import type { TrivyMirrorWrite } from './contracts.js';

const STAGING_DIR = '.staging';
const EXTRACT_TIMEOUT_MS = 120 * 1000;

export type MirrorWriteRecorder = (kind: TrivyMirrorWrite['kind'], path: string) => void;

/** A fresh, same-volume staging directory. Publication is a single rename. */
export function makeStagingDir(dir: string, run: string, recordWrite: MirrorWriteRecorder): string {
  const stage = path.join(dir, `${STAGING_DIR}-${run}`);
  fs.rmSync(stage, { recursive: true, force: true });
  fs.mkdirSync(stage, { recursive: true });
  // Recorded AFTER the removal, because the removal is the destructive act.
  recordWrite('stage', stage);
  return stage;
}

export function removeStagingDir(stage: string): void {
  try { fs.rmSync(stage, { recursive: true, force: true }); } catch { /* nothing to clean up */ }
}

/** Non-empty check. A zero-byte artifact is a truncated one. */
export function artifactSize(p: string): number | null {
  try { return fs.statSync(p).size; } catch { return null; }
}

/** Move a staged artifact into the mirror with one atomic rename. */
export function publish(staged: string, published: string, recordWrite: MirrorWriteRecorder): void {
  recordWrite('publish', published);
  fs.renameSync(staged, published);
}

/** meta.json is staged and renamed like every other published artifact. */
export function writeMetaAtomically(stage: string, published: string, meta: unknown, recordWrite: MirrorWriteRecorder): void {
  const staged = path.join(stage, 'trivy-meta.json');
  recordWrite('stage-entry', staged);
  fs.writeFileSync(staged, JSON.stringify(meta, null, 2));
  publish(staged, published, recordWrite);
}

/** Pure shared-surface detector over two observed write logs. */
export function trivyMirrorWritesCollide(a: TrivyMirrorWrite[], b: TrivyMirrorWrite[]): string[] {
  const seen = new Set(a.map((w) => w.path));
  const shared: string[] = [];
  for (const w of b) if (seen.has(w.path) && !shared.includes(w.path)) shared.push(w.path);
  return shared;
}

/**
 * Unpack a downloaded zip into `destDir`.
 *
 * Windows paths cross the child boundary as environment values, never command
 * text, so a quote in a mirror path is neither injection nor a parse error.
 */
export async function extractZip(
  exec: TrivyExecFile,
  archive: string,
  destDir: string,
  platform: NodeJS.Platform = process.platform,
): Promise<ChildOutcome> {
  if (platform === 'win32') {
    return runChecked(
      exec,
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-Command', 'Expand-Archive -LiteralPath $env:VMR_TRIVY_ARCHIVE -DestinationPath $env:VMR_TRIVY_DEST -Force'],
      {
        timeout: EXTRACT_TIMEOUT_MS,
        env: { ...process.env, VMR_TRIVY_ARCHIVE: archive, VMR_TRIVY_DEST: destDir },
      },
    );
  }
  return runChecked(exec, 'unzip', ['-o', archive, '-d', destDir], { timeout: EXTRACT_TIMEOUT_MS });
}

/** Tarball branch of the extractor: `tar -xzf`, used for the Linux assets. */
export async function extractTarball(exec: TrivyExecFile, archive: string, destDir: string): Promise<ChildOutcome> {
  return runChecked(exec, 'tar', ['-xzf', archive, '-C', destDir], { timeout: EXTRACT_TIMEOUT_MS });
}
