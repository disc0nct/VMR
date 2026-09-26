import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";

/**
 * agent/dist is OPERATOR-OWNED, gitignored, and holds the staged mirror the
 * console serves: the agent binaries, the MSU catalog, the manager/package
 * bundles, the posture catalog and the trivy bundle. A developer's real
 * mirror is the thing you cannot regenerate from a clean checkout.
 *
 * 127 test files guarded on `isDbAvailable()`; four of them also resolved
 * `../../../agent/dist` and staged FIXTURES INTO IT, because
 * MANAGERS_DIR/PACKAGES_DIR were bare module constants with no seam. Nothing
 * failed. The suite went green having overwritten the operator's mirror, and one
 * file's leftovers were another file's input.
 *
 * `lib/agent-mirror.ts` fixed that with a test-only redirect. This guard is the
 * part that stops it coming back: it snapshots the tree before the run and
 * compares after, mirroring what the provisioner already does for the live
 * dev.db. A seam is a promise; this is the thing that notices when it is broken.
 *
 * Deliberately compares CONTENT (sha256 per file) and the directory list, not
 * mtimes: a rewrite with identical bytes is still a write, and a restore that
 * leaves a new empty directory is still a change.
 */
export function agentDistPath(repoRoot) {
  return path.join(repoRoot, "agent", "dist");
}

/** @returns {{root: string, present: boolean, files: Record<string, string>, dirs: string[], bytes: number}} */
export function snapshotAgentDist(repoRoot) {
  const root = agentDistPath(repoRoot);
  if (!existsSync(root)) return { root, present: false, files: {}, dirs: [], bytes: 0 };

  const files = Object.create(null);
  const dirs = [];
  let bytes = 0;

  const walk = (dir) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        dirs.push(path.relative(root, full).replace(/\\/g, "/"));
        walk(full);
      } else if (entry.isFile()) {
        const rel = path.relative(root, full).replace(/\\/g, "/");
        const buf = readFileSync(full);
        bytes += buf.length;
        files[rel] = createHash("sha256").update(buf).digest("hex");
      }
    }
  };
  walk(root);
  dirs.sort();
  return { root, present: true, files, dirs, bytes };
}

/**
 * Compare two snapshots and return a human-readable diff, or null when equal.
 * Exported separately so a test can assert the COMPARISON detects a planted
 * change, rather than only that a real run happens to be clean — a guard that
 * cannot fail is the failure it exists to prevent.
 */
export function diffAgentDist(before, after) {
  if (before.present !== after.present) {
    return `agent/dist went from ${before.present ? "present" : "absent"} to ${
      after.present ? "present" : "absent"
    }`;
  }
  if (!before.present) return null;

  const problems = [];

  const addedDirs = after.dirs.filter((d) => !before.dirs.includes(d));
  const removedDirs = before.dirs.filter((d) => !after.dirs.includes(d));
  if (addedDirs.length) problems.push(`  new directories: ${addedDirs.join(", ")}`);
  if (removedDirs.length) problems.push(`  removed directories: ${removedDirs.join(", ")}`);

  const added = Object.keys(after.files).filter((f) => !(f in before.files));
  const removed = Object.keys(before.files).filter((f) => !(f in after.files));
  const changed = Object.keys(after.files).filter(
    (f) => f in before.files && before.files[f] !== after.files[f]
  );

  if (added.length) problems.push(`  new files: ${added.join(", ")}`);
  if (removed.length) problems.push(`  deleted files: ${removed.join(", ")}`);
  for (const f of changed.slice(0, 10)) {
    problems.push(`  modified: ${f} (${before.files[f].slice(0, 12)} -> ${after.files[f].slice(0, 12)})`);
  }
  if (changed.length > 10) problems.push(`  ... and ${changed.length - 10} more modified`);

  if (!problems.length) return null;
  return [
    `agent/dist CHANGED during the test run: ${before.bytes} -> ${after.bytes} bytes`,
    ...problems,
    "",
    "agent/dist is operator-owned and gitignored; a test run must not write to it.",
    "Use the test-only seams instead:",
    "  VMR_TEST_AGENT_MIRROR  managers / packages / posture / trivy  (lib/agent-mirror.ts)",
    "  VMR_TEST_MSU_ROOT      the MSU store                        (lib/msu-store.ts)",
    "  VMR_P0_PROBE_ROOT      the agent bootstrap binaries          (lib/agent-mirror.ts)",
    "Each is honored only under NODE_ENV=test / VITEST and is a no-op otherwise.",
  ].join("\n");
}

export function assertAgentDistUnchanged(before, repoRoot) {
  const after = snapshotAgentDist(repoRoot);
  const diff = diffAgentDist(before, after);
  if (diff) throw new Error(diff);
  return after;
}

/** Compact one-line summary for logs. */
export function describeSnapshot(s) {
  if (!s.present) return "absent";
  return `${Object.keys(s.files).length} files, ${s.dirs.length} dirs, ${s.bytes} bytes`;
}
