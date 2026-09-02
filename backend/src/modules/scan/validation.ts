/**
 * Scan validation & evidence diff — F08
 * Pure helpers for targeted rescan, software before/after compare,
 * and verification that a vulnerability is fixed via semantic version compare.
 */
import crypto from "node:crypto";
import { isVersionLess, compareVersions } from "../../lib/version.js";

export type Software = { name: string; version: string; cpe?: string; vendor?: string };

function sha256Json(obj: any): string {
  return "sha256:" + crypto.createHash("sha256").update(JSON.stringify(obj)).digest("hex");
}

export function diffSoftware(before: Software[], after: Software[]): { added: Software[]; removed: Software[]; updated: { before: Software; after: Software }[]; changed: boolean } {
  const beforeMap = new Map(before.map(s => [s.name.toLowerCase(), s]));
  const afterMap = new Map(after.map(s => [s.name.toLowerCase(), s]));
  const added: Software[] = [];
  const removed: Software[] = [];
  const updated: { before: Software; after: Software }[] = [];
  for (const [k, v] of beforeMap) {
    const a = afterMap.get(k);
    if (!a) removed.push(v);
    else if (a.version !== v.version) updated.push({ before: v, after: a });
  }
  for (const [k, v] of afterMap) {
    if (!beforeMap.has(k)) added.push(v);
  }
  const changed = added.length > 0 || removed.length > 0 || updated.length > 0;
  return { added, removed, updated, changed };
}

export function compareSoftware(before: any[], after: any[], targetName?: string): { changed: boolean; beforeVersion?: string; afterVersion?: string; removed?: boolean } {
  if (!targetName) return { changed: JSON.stringify(before) !== JSON.stringify(after) };
  const b = before.find((s: any) => (s.name || s.pkg || "").toLowerCase() === targetName.toLowerCase());
  const a = after.find((s: any) => (s.name || s.pkg || "").toLowerCase() === targetName.toLowerCase());
  if (!b && !a) return { changed: false };
  if (b && !a) return { changed: true, beforeVersion: b.version, removed: true };
  if (!b && a) return { changed: true, afterVersion: a.version };
  return { changed: b.version !== a.version, beforeVersion: b.version, afterVersion: a.version };
}

/**
 * Semantic version check: installed >= fixed ?
 * Uses isVersionLess for correct tokenized compare (handles 3.0.2 vs 3.0.12, ubuntu suffixes, etc.)
 */
export function isVersionFixed(installed: string, fixed: string): boolean {
  if (!installed || !fixed) return false;
  if (installed === fixed) return true;
  // installed >= fixed  <=>  !(installed < fixed)
  return !isVersionLess(installed, fixed);
}

export async function validateRescan(opts: {
  beforeSoftware: Software[];
  afterSoftware: Software[];
  pkg?: string;
  targetVersion?: string;
  evidenceSoftwareName?: string;
}): Promise<{ verified: boolean; method: string; evidence: any; changed: boolean }> {
  const { beforeSoftware, afterSoftware, pkg, targetVersion, evidenceSoftwareName } = opts;
  const name = pkg || evidenceSoftwareName || "";
  const cmp = compareSoftware(beforeSoftware, afterSoftware, name || undefined);
  const diff = diffSoftware(beforeSoftware, afterSoftware);
  // Software removed case: only verified if evidence matches
  if (cmp.removed) {
    // if evidenceSoftwareName matches target, removal is verified
    const evidenceMatches = !evidenceSoftwareName || !name || evidenceSoftwareName.toLowerCase() === name.toLowerCase();
    return { verified: evidenceMatches, method: "software-removed", evidence: { ...cmp, diff }, changed: true };
  }
  // No software but evidence indicates removal? fallback to diff
  if (!cmp.afterVersion && !cmp.beforeVersion && diff.removed.length > 0) {
    const removedNames = diff.removed.map(s => s.name.toLowerCase());
    if (name && removedNames.includes(name.toLowerCase())) {
      return { verified: true, method: "software-removed", evidence: diff, changed: true };
    }
  }
  if (targetVersion && targetVersion !== "latest" && cmp.afterVersion) {
    const ok = isVersionFixed(cmp.afterVersion, targetVersion);
    return { verified: ok, method: "version-compare", evidence: { ...cmp, targetVersion, diff }, changed: cmp.changed };
  }
  // fallback: changed indicates fix
  return { verified: cmp.changed || diff.changed, method: "agent-attestation", evidence: { ...cmp, diff }, changed: cmp.changed || diff.changed };
}

export function computeHashes(pre: any, post: any): { preHash: string; postHash: string; changed: boolean } {
  const preHash = sha256Json(pre);
  const postHash = sha256Json(post);
  return { preHash, postHash, changed: preHash !== postHash };
}

export function buildEvidenceDiff(rec: { preJson: any; postJson: any; preHash: string; postHash: string; verified: boolean; attestationSig?: string; deviceId: string; findingId: string; taskId?: string; createdAt: string }) {
  const changed = JSON.stringify(rec.preJson) !== JSON.stringify(rec.postJson) || rec.preHash !== rec.postHash;
  return {
    deviceId: rec.deviceId,
    findingId: rec.findingId,
    taskId: rec.taskId,
    preHash: rec.preHash,
    postHash: rec.postHash,
    changed,
    verified: rec.verified,
    attestationSig: rec.attestationSig || "stub_sig_" + sha256Json(rec.postJson).slice(7, 11),
    createdAt: rec.createdAt,
    preJson: rec.preJson,
    postJson: rec.postJson,
  };
}
