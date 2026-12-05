import type { TrivyInstallProgress, TrivySyncEnv } from './contracts.js';

/** Report progress without ever being able to break the run it is watching. */
export function reportProgress(env: TrivySyncEnv | undefined, p: TrivyInstallProgress): void {
  const cb = env?.onProgress;
  if (!cb) return;
  try { cb(p); } catch { /* a reporter must never fail the install */ }
}
