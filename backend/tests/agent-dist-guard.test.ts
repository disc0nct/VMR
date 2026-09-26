/**
 * The agent/dist guard is a guard, so it gets the treatment this campaign applies
 * to every guard: it must be shown to FAIL on a planted change, not merely
 * observed passing on a real run.
 *
 * Six vacuous tests have shipped in this campaign, and the recurring root cause
 * was a check that could not fail. A snapshot guard that only ever runs against
 * a clean tree is exactly that shape: it would stay green forever, including
 * while the violation it exists to catch was reintroduced.
 */
import { describe, it, expect } from "vitest";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { snapshotAgentDist, diffAgentDist, describeSnapshot } from "./agent-dist-guard.mjs";

/** A throwaway repo root with an operator-owned agent/dist. */
function fakeRepo() {
  const root = mkdtempSync(path.join(tmpdir(), "vmr-distguard-"));
  mkdirSync(path.join(root, "agent", "dist", "posture"), { recursive: true });
  writeFileSync(path.join(root, "agent", "dist", "posture", "posture-meta.json"), '{"v":1}');
  writeFileSync(path.join(root, "agent", "dist", "vmr-agent-linux-amd64"), "binary-bytes");
  return root;
}

describe("agent/dist guard", () => {
  it("reports no change when nothing is touched", () => {
    const root = fakeRepo();
    try {
      const before = snapshotAgentDist(root);
      expect(diffAgentDist(before, snapshotAgentDist(root))).toBeNull();
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("detects a NEW fixture directory, which is the exact violation", () => {
    const root = fakeRepo();
    try {
      const before = snapshotAgentDist(root);
      mkdirSync(path.join(root, "agent", "dist", "packages"), { recursive: true });
      writeFileSync(path.join(root, "agent", "dist", "packages", "packages-meta.json"), "{}");
      const diff = diffAgentDist(before, snapshotAgentDist(root));
      expect(diff).toBeTruthy();
      expect(diff).toContain("packages");
      expect(diff).toContain("new directories");
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("detects a MODIFIED operator file even when the byte count is identical", () => {
    // Byte-count comparison would miss this; the guard hashes content, because a
    // rewrite with the same length is still a write to a file you do not own.
    const root = fakeRepo();
    try {
      const before = snapshotAgentDist(root);
      const p = path.join(root, "agent", "dist", "posture", "posture-meta.json");
      writeFileSync(p, '{"v":2}'); // same length as {"v":1}
      const diff = diffAgentDist(before, snapshotAgentDist(root));
      expect(diff).toBeTruthy();
      expect(diff).toContain("modified");
      expect(diff).toContain("posture-meta.json");
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("detects a DELETED operator file", () => {
    const root = fakeRepo();
    try {
      const before = snapshotAgentDist(root);
      rmSync(path.join(root, "agent", "dist", "vmr-agent-linux-amd64"));
      const diff = diffAgentDist(before, snapshotAgentDist(root));
      expect(diff).toBeTruthy();
      expect(diff).toContain("deleted files");
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("detects the mirror appearing from nothing", () => {
    const root = mkdtempSync(path.join(tmpdir(), "vmr-distguard-"));
    try {
      const before = snapshotAgentDist(root); // absent
      mkdirSync(path.join(root, "agent", "dist"), { recursive: true });
      const diff = diffAgentDist(before, snapshotAgentDist(root));
      expect(diff).toBeTruthy();
      expect(diff).toContain("absent to present");
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("names every seam in its failure message, so the fix is actionable", () => {
    // A guard that says "something changed" sends the reader hunting. The point
    // of the message is that it names the three seams and their modules.
    const root = fakeRepo();
    try {
      const before = snapshotAgentDist(root);
      mkdirSync(path.join(root, "agent", "dist", "trivy"), { recursive: true });
      const diff = diffAgentDist(before, snapshotAgentDist(root));
      expect(diff).toContain("VMR_TEST_AGENT_MIRROR");
      expect(diff).toContain("VMR_TEST_MSU_ROOT");
      expect(diff).toContain("VMR_P0_PROBE_ROOT");
      expect(diff).toContain("lib/agent-mirror.ts");
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("summarises a snapshot for logs", () => {
    const root = fakeRepo();
    try {
      const s = snapshotAgentDist(root);
      expect(describeSnapshot(s)).toMatch(/\d+ files, \d+ dirs, \d+ bytes/);
      expect(describeSnapshot({ present: false })).toBe("absent");
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
