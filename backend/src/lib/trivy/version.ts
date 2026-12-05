import { compareVersions } from '../version.js';

/** Trivy engine-tag compare through the canonical dialect-aware comparator. */
export function compareSemver(a: string, b: string): number {
  return compareVersions(a, b, 'npm');
}

/** `v`-prefixed or bare, digits and dots only, no path characters. */
export function isPlausibleVersion(v: unknown): v is string {
  return typeof v === 'string' && /^\d+\.\d+\.\d+$/.test(v.trim());
}
