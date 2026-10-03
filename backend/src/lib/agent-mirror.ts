import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { msuStoreRoot, msuDir, msuCatalogPath, msuUrlMapPath } from './msu-store.js';

// ONE owner of every directory under the operator's staged agent mirror
// (agent/dist): managers, packages, posture, trivy, the MSU store and the
// bootstrap binaries.
//
// This module exists because the same expression was written down four times.
//   - modules/agent/routes.ts held a bare `DIST_DIR` constant and derived
//     TRIVY_DIR/POSTURE_DIR/MANAGERS_DIR/PACKAGES_DIR from it,
//   - worker/trivy-release.ts carried a 13-line filesystem PROBE
//     (resolveTrivyDir: four candidate paths, first one holding
//     trivy-meta.json wins),
//   - modules/settings/routes.ts carried that same probe VERBATIM, plus a
//     third variant (packagesDir) probing for an existing directory.
// Three notions of the trivy directory in one codebase is not a style nit: a
// probe is a *silent* second answer, so a server started from a different cwd
// with a partially staged mirror reads and writes a different directory than
// the one the settings page reports. AGENTS.md is explicit — ONE derivation,
// never restate.
//
// VMR_TEST_AGENT_MIRROR is the ONE test-only seam. It is honored only under
// NODE_ENV=test / VITEST, and even then it may only redirect the MIRROR
// CONTENT (managers, packages, posture, trivy). Setting it in a production
// environment is a no-op, not a redirection.
//
// What deliberately stays PINNED to the real agent/dist:
//
//   1. The agent BINARIES (vmr-agent-*, collect.py). The mirror seam is a
//      CONTENT seam — it exists so a suite can stage a fake winget bundle
//      without touching an operator's disk. Widening it to the bootstrap
//      artifacts would let any content fixture silently change what
//      /agent/download serves and what /agent/install-manifest SIGNS, which
//      is a much larger blast radius for a variable ordinary suites set.
//      Those artifacts already have their own narrower seam,
//      VMR_P0_PROBE_ROOT, which exists precisely to stage a fake agent binary
//      for the hostile-probe and bootstrap-integrity suites. Two seams, one
//      module, one documented purpose each.
//   2. The MSU STORE keeps VMR_TEST_MSU_ROOT (msu-store.ts) rather than
//      inheriting this one. That is not a second opinion about the same
//      directory — it is a second, independent root: the provisioner stages
//      hash-verified KB fixtures into a per-run mirror and publishes THAT
//      root, while a suite's ad-hoc managers/packages fixtures go to
//      VMR_TEST_AGENT_MIRROR. Both seams are test-only and both resolve
//      through this module, so there is still exactly one place that knows
//      where agent/dist lives. The functions are re-exported here so callers
//      have one import site for the whole mirror.

/** The real mirror, resolved from THIS file so src/lib and dist/lib agree. */
export const REPO_AGENT_DIST_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../agent/dist');

/** The one test-only mirror seam. */
export const AGENT_MIRROR_TEST_ROOT_ENV = 'VMR_TEST_AGENT_MIRROR';

function isTestProcess(): boolean {
  return process.env.NODE_ENV === 'test' || !!process.env.VITEST;
}

/**
 * Root of the mirror: the operator's agent/dist in production, a per-run
 * mirror in a test process. Resolved on every call, never cached in a module
 * constant, so a suite can point it at a fresh temp directory after import.
 */
export function agentMirrorRoot(): string {
  const seam = process.env[AGENT_MIRROR_TEST_ROOT_ENV]?.trim();
  if (isTestProcess() && seam) return path.resolve(seam);
  return REPO_AGENT_DIST_DIR;
}

/** agent/dist/managers — winget + chocolatey bundles + managers-meta.json. */
export function managersDir(): string {
  return path.join(agentMirrorRoot(), 'managers');
}

/** agent/dist/packages — per-app installers + packages-meta.json. */
export function packagesDir(): string {
  return path.join(agentMirrorRoot(), 'packages');
}

/** agent/dist/posture — lynis + apotrope + posture-meta.json. */
export function postureDir(): string {
  return path.join(agentMirrorRoot(), 'posture');
}

/**
 * agent/dist/trivy — the engine, the db seed and trivy-meta.json.
 *
 * This is the derivation that used to exist twice as a filesystem probe. It is
 * now a plain join off the one root: which candidate happened to contain
 * trivy-meta.json is no longer a (silent) input to where the server reads.
 */
export function trivyDir(): string {
  return path.join(agentMirrorRoot(), 'trivy');
}

/**
 * The bootstrap artifacts. NOT redirectable by the mirror seam — see the
 * module comment. VMR_P0_PROBE_ROOT remains the one test-only way to stage a
 * fake agent binary, and it is honored here (and only here) so the signed
 * manifest, the download route and the downloads listing can never disagree
 * about which directory they are looking in.
 */
export function agentBinaryDir(): string {
  const probe = process.env.VMR_P0_PROBE_ROOT?.trim();
  if (isTestProcess() && probe) return path.resolve(probe);
  return REPO_AGENT_DIST_DIR;
}

export { msuStoreRoot, msuDir, msuCatalogPath, msuUrlMapPath };
