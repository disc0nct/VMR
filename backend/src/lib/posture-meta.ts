/**
 * ONE reader for the posture mirror's meta file, and ONE description of each
 * mirrored posture tool.
 *
 * WHY THIS FILE EXISTS. `agent/dist/posture/posture-meta.json` was read by a
 * private helper inside `modules/agent/routes.ts`. A worker that manages the same
 * mirror needs the same three fields, and copying that reader would be a SECOND
 * derivation of the same contract - the shape this repository has been closing
 * repeatedly (three copies of the trivy dir resolver, two of `sha256File`). The
 * contract is stated once here and both callers import it.
 *
 * The sha256/sizeBytes served to agents are deliberately NOT in here: they are
 * computed server-side over the exact mirrored bytes and never trusted from this
 * file, which is the same fail-closed model the trivy mirror uses. A meta file an
 * operator can hand-edit must not be able to assert what an agent downloads.
 */
import fs from 'node:fs';
import path from 'node:path';
import { postureDir } from './agent-mirror.js';

/** The two mirrored posture auditors. Nothing else is served from this mirror. */
export type PostureToolKind = 'lynis' | 'apotrope';

export interface PostureArtifactRef {
  file?: string;
}

export interface PostureMeta {
  lynis?: { version?: string; tarball?: PostureArtifactRef };
  apotrope?: { version?: string; exe?: PostureArtifactRef };
  syncedAt?: string;
}

/** Read the meta, or `{}` when it is absent or unparseable. Never throws. */
export function readPostureMeta(): PostureMeta {
  try {
    return JSON.parse(fs.readFileSync(path.join(postureDir(), 'posture-meta.json'), 'utf8'));
  } catch {
    return {};
  }
}

/**
 * Write the meta by staging and renaming, like every other published artifact.
 *
 * `posture-meta.json` is what makes the next check believe the mirror is
 * current, so a torn write here is the same class of defect as a torn archive:
 * an in-place write can leave a 0-byte file, which reads as "no tools mirrored"
 * and makes the console offer to install tools that are already there.
 */
export function writePostureMetaAtomically(meta: PostureMeta): void {
  const dir = postureDir();
  fs.mkdirSync(dir, { recursive: true });
  const published = path.join(dir, 'posture-meta.json');
  const staged = path.join(dir, '.posture-meta.json.tmp');
  fs.writeFileSync(staged, JSON.stringify(meta, null, 2));
  fs.renameSync(staged, published);
}

/** The staged version of a tool, or null when it is not mirrored at all. */
export function stagedPostureVersion(kind: PostureToolKind): string | null {
  const v = readPostureMeta()[kind]?.version;
  return v && String(v).trim() ? String(v).trim() : null;
}

/**
 * How each tool is fetched, in ONE place.
 *
 * The two are NOT the same shape and pretending otherwise is how a mirror ends up
 * fetching an asset that does not exist:
 *
 *  - Lynis publishes a SOURCE tarball at a `tags` archive URL with NO `v`
 *    prefix, and it is not accompanied by a checksum manifest, so it is fetched
 *    and staged but not digest-verified. Its artifact name carries the version
 *    (`lynis-<version>.tar.gz`), so a new version is a new FILE.
 *  - Apotrope publishes release ASSETS, one of which is its own SHA256SUMS, so
 *    it is digest-verified BEFORE staging. Its artifact name is fixed
 *    (`apotrope.exe`), so a new version replaces the same file.
 *
 * Both URLs are the ones scripts/sync-posture.ps1 already uses; a worker that
 * resolved them differently would stage different bytes under the same name.
 */
export interface PostureToolSpec {
  kind: PostureToolKind;
  label: string;
  /** `owner/repo` for the GitHub releases API. */
  repo: string;
  /** The release API path that answers "what is newest". */
  latestUrl: string;
  /** Whether a release ships a SHA256SUMS this server verifies against. */
  verifiesDigest: boolean;
  /** Whether the staged filename changes with the version. */
  versionedFileName: boolean;
  /** Builds the downloadable URL for a version. */
  assetUrl(version: string): string;
  /** The filename this version stages as, relative to the posture mirror. */
  fileFor(version: string): string;
}

const GH = 'https://github.com';

export const POSTURE_TOOLS: Record<PostureToolKind, PostureToolSpec> = {
  lynis: {
    kind: 'lynis',
    label: 'Lynis',
    repo: 'CISOfy/lynis',
    latestUrl: 'https://api.github.com/repos/CISOfy/lynis/releases/latest',
    verifiesDigest: false,
    versionedFileName: true,
    // NOTE: no `v` prefix, and `archive/refs/tags` rather than
    // `releases/download` - the same URL sync-posture.ps1 uses.
    assetUrl: (version) => `${GH}/CISOfy/lynis/archive/refs/tags/${version}.tar.gz`,
    fileFor: (version) => `lynis-${version}.tar.gz`,
  },
  apotrope: {
    kind: 'apotrope',
    label: 'Apotrope',
    repo: 'hexorcist404/apotrope',
    latestUrl: 'https://api.github.com/repos/hexorcist404/apotrope/releases/latest',
    verifiesDigest: true,
    versionedFileName: false,
    assetUrl: (version) => `${GH}/hexorcist404/apotrope/releases/download/v${version}/apotrope.exe`,
    fileFor: () => 'apotrope.exe',
  },
};

/** The URL of a tool's checksum manifest, or null when it publishes none. */
export function checksumUrlFor(kind: PostureToolKind, version: string): string | null {
  if (!POSTURE_TOOLS[kind].verifiesDigest) return null;
  return `${GH}/hexorcist404/apotrope/releases/download/v${version}/SHA256SUMS`;
}

export const POSTURE_KINDS: PostureToolKind[] = ['lynis', 'apotrope'];