import path from 'node:path';
import { fileURLToPath } from 'node:url';

// ONE resolver for the on-disk MSU store (agent/dist/msu + msu-catalog.json +
// msu-urls.json). Three modules used to restate `../../../agent/dist` inline
// (lib/msu-fetch.ts, lib/msu-urls.ts, modules/agent/routes.ts); a test-only
// redirect therefore had to be re-implemented in all three or the app would
// read live dist bytes while the suite wrote its mirror.
//
// VMR_TEST_MSU_ROOT is a TEST-ONLY seam, identical in spirit to
// VMR_P0_PROBE_ROOT in modules/agent/routes.ts: it is honored only under
// NODE_ENV=test, and even then it may only redirect the MSU store — never the
// agent binaries, trivy/posture/manager bundles, or anything else under
// agent/dist. Setting it in a production environment is a no-op, not a
// redirection.
const REPO_DIST_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../agent/dist');

function isTestProcess(): boolean {
  return process.env.NODE_ENV === 'test' || !!process.env.VITEST;
}

/** Root of the MSU store: agent/dist in production, a per-run mirror in tests. */
export function msuStoreRoot(): string {
  const seam = process.env.VMR_TEST_MSU_ROOT?.trim();
  if (isTestProcess() && seam) return path.resolve(seam);
  return REPO_DIST_DIR;
}

/** Directory holding the cached .msu bytes. */
export function msuDir(): string {
  return path.join(msuStoreRoot(), 'msu');
}

/** Path of the { "<kb>": { file, sha256 } } catalog beside the .msu bytes. */
export function msuCatalogPath(): string {
  return path.join(msuStoreRoot(), 'msu-catalog.json');
}

/** Path of the learned-download-URL map beside the .msu bytes. */
export function msuUrlMapPath(): string {
  return path.join(msuStoreRoot(), 'msu-urls.json');
}

export function agentDistDir(): string {
  return REPO_DIST_DIR;
}
