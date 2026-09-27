/**
 * The MSU mirror reaper, as a BEHAVIOURAL contract.
 *
 * WHY THIS FILE EXISTS IN THIS SHAPE. The defect is measured, not theoretical:
 * the per-run MSU mirrors under %TEMP% reached 179 directories / 1.57 GB on
 * this box and a full backend suite died with ENOSPC at 905 MB free. The fix is
 * a reaper, and a reaper has exactly one unforgivable failure mode - deleting
 * a LIVE run's fixtures, which turns a passing suite red for no reason and
 * reports it as a missing .msu file rather than as "a reaper ate my directory".
 *
 * So the tests below are built around the OTHER half of that sentence. Every
 * claim that something SURVIVED is paired, in the same test, with a claim that
 * something else was REMOVED, because a "the live mirror is still there"
 * assertion passes trivially when the reaper never ran or the mirror was never
 * created. That trap is not hypothetical in this repo: a guard wired to a
 * Vitest hook that no longer exists stayed green for a full suite and never
 * executed once, and `expect(fs.existsSync(p)).toBe(true)` is named in
 * AGENTS.md as not being evidence on its own.
 *
 * NO MOCKS OF THE THINGS THAT MATTER. The mirrors are made by the real
 * `stageMsuFixtures()` from the real tracked fixtures, the claims are written
 * by the real `writeMirrorOwner()`, and the removals are performed by the real
 * `rmSync` path. The only injected function is the removal step in the
 * "a removal failed" test, which cannot be provoked portably (Windows deletes
 * read-only files happily; it takes a separate process holding a handle, which
 * is a flake waiting to happen).
 *
 * A mirror is ABANDONED iff the pid recorded in its owner marker is provably
 * gone - `process.kill(pid, 0)` answering ESRCH, and nothing else. That is the
 * whole rule, and it is deliberately not an age rule: age-gating at six hours
 * was measured on the real backlog and removed 4 of 179, because 175 of them
 * had been created in the last six hours by ordinary lane runs.
 */
import { describe, it, expect } from "vitest";
import { spawnSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { createHash } from "node:crypto";
import { stageMsuFixtures, readMsuManifest } from "./provision-isolated-db.mjs";
import {
  OWNER_FILE,
  describeMirrorReap,
  isMsuMirrorName,
  processState,
  readMirrorOwner,
  reapMsuMirrors,
  writeMirrorOwner,
} from "./msu-mirror-reaper.mjs";
import { snapshotAgentDist } from "./agent-dist-guard.mjs";
import { teardownIsolatedRun } from "./global-setup-isolated-db.mjs";

/**
 * A pid that is provably gone, and the PROOF that it is.
 *
 * A helper that returned "some pid that is probably dead" would make every test
 * below pass for the wrong reason: the reaper would retain the mirror, the test
 * would then assert it was removed, and the failure would look like a reaper
 * bug rather than a broken oracle. So the oracle is asserted, not assumed.
 */
function deadPid(): number {
  const child = spawnSync(process.execPath, ["-e", "0"], { encoding: "utf8" });
  expect(child.status, "the throwaway child process must have exited cleanly").toBe(0);
  expect(typeof child.pid).toBe("number");
  const pid = child.pid as number;
  // The positive control on the oracle itself.
  expect(processState(pid), `pid ${pid} has exited, so the liveness oracle must report 'dead'`).toBe("dead");
  return pid;
}

/** An isolated mirror root, so a run never touches the operator's real %TEMP%. */
function mirrorRoot(): string {
  return mkdtempSync(path.join(tmpdir(), "vmr-reaproot-"));
}

/** Bytes actually on disk under `dir` - measured by this test, not reported. */
function bytesOnDisk(dir: string): number {
  let bytes = 0;
  const walk = (d: string) => {
    for (const entry of readdirSync(d, { withFileTypes: true })) {
      const full = path.join(d, entry.name);
      if (entry.isDirectory()) walk(full);
      else bytes += readFileSync(full).length;
    }
  };
  if (existsSync(dir)) walk(dir);
  return bytes;
}

/**
 * Fingerprint a mirror's real MSU bytes. "Still there" is not "still intact":
 * a reaper that emptied a mirror but left the directory would satisfy an
 * existence check and break the lane that owns it.
 */
function fingerprint(dir: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const f of readMsuManifest().files) {
    const file = path.join(dir, "msu", f.name);
    out[f.name] = createHash("sha256").update(readFileSync(file)).digest("hex");
  }
  return out;
}

/** The bytes every real mirror must hold, straight from the tracked manifest. */
function expectedFingerprint(): Record<string, string> {
  const out: Record<string, string> = {};
  for (const f of readMsuManifest().files) out[f.name] = f.sha256;
  return out;
}

/**
 * A real mirror, staged by the production path, then abandoned by rewriting its
 * claim with a dead pid through the production writer. Nothing here fabricates
 * a directory: the reaper is only ever shown mirrors the harness really makes.
 */
function abandonedMirror(root: string, dead: number) {
  const staged = stageMsuFixtures({ tempRoot: root });
  expect(writeMirrorOwner(staged.dir, { pid: dead }).claimed).toBe(true);
  return staged;
}

describe("MSU mirror reaper", () => {
  // Measured 2026-09-27: one stageMsuFixtures() of the real 12.5 MB fixture set
  // (2 files copied + re-hashed) runs in 40-90 ms on this box, so the heaviest
  // test below stages four and still sits far inside the 5 s per-test default.
  // The budget is declared rather than assumed so a lane-loaded machine reports
  // a failure on its own terms instead of a coincidence of load.

  it("removes an ABANDONED mirror and leaves an IN-USE one untouched, byte for byte", () => {
    const root = mirrorRoot();
    try {
      // The fixture that is IN USE: staged by this very process, so its claim
      // names a pid that is alive right now. This is the state a concurrent
      // lane is in, and deleting it is the failure mode this reaper exists to
      // avoid.
      const live = stageMsuFixtures({ tempRoot: root });

      // PROVE THE CLAIM EXISTS before any survival is claimed. An unmarked
      // mirror is one the reaper refuses to delete, so "it survived" would be
      // true for a reason that has nothing to do with liveness.
      const claim = readMirrorOwner(live.dir);
      expect(claim.ok, `the production staging path must claim the mirror it creates: ${JSON.stringify(claim)}`).toBe(true);
      expect(claim.ok && claim.owner.pid).toBe(process.pid);
      expect(live.dir).toMatch(/vmr-msu-mirror-[A-Za-z0-9]{6,}$/);
      const before = fingerprint(live.dir);
      expect(Object.values(before)).toEqual(Object.values(expectedFingerprint()));

      // THE POSITIVE CONTROL, in the same test and the same reaper invocation:
      // a mirror whose owner is provably gone. If the reaper did not run, this
      // one survives and the assertion below fails - so "the live mirror
      // survived" can never be reported by a reaper that never executed.
      const dead = deadPid();
      const gone = abandonedMirror(root, dead);
      expect(bytesOnDisk(gone.dir)).toBeGreaterThan(0);

      const result = reapMsuMirrors({ root });

      expect(result.removed, "the abandoned mirror must be removed").toContain(gone.dir);
      expect(existsSync(gone.dir)).toBe(false);

      // The claim of the negative. Strengthened past existence: the bytes are
      // still the manifest's bytes, and the claim is still readable.
      expect(existsSync(live.dir), "a mirror owned by a live pid must never be removed").toBe(true);
      expect(fingerprint(live.dir)).toEqual(before);
      expect(readMirrorOwner(live.dir).ok).toBe(true);

      // ...and the retention is a DECISION with a stated reason, not an
      // accident of ordering. A decline that is not reported is the
      // invisibility class this repo keeps paying to fix afterwards.
      const held = result.retained.find((r) => r.path === live.dir);
      expect(held, "the in-use mirror must appear in `retained`, not vanish from the report").toBeTruthy();
      expect(held?.reason).toMatch(/in use - owner pid \d+ is alive/);
      expect(result.bytesReclaimed).toBeGreaterThan(0);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  }, 30000);

  it("removes every abandoned mirror under its root and reports the bytes it reclaimed", () => {
    const root = mirrorRoot();
    try {
      const dead = deadPid();
      const mirrors = [abandonedMirror(root, dead), abandonedMirror(root, dead), abandonedMirror(root, dead)];

      // The positive control, before the claim: every mirror exists and holds
      // real bytes. Without this, "removed 3" and "there were 3" are two
      // separate unverified statements.
      for (const m of mirrors) {
        expect(isMsuMirrorName(path.basename(m.dir))).toBe(true);
        expect(existsSync(path.join(m.dir, OWNER_FILE))).toBe(true);
        expect(bytesOnDisk(m.dir)).toBeGreaterThan(0);
      }
      const expectedBytes = mirrors.reduce((n, m) => n + bytesOnDisk(m.dir), 0);
      expect(expectedBytes).toBeGreaterThan(0);

      const result = reapMsuMirrors({ root });

      expect(result.scanned).toBe(3);
      expect(result.removed.sort()).toEqual(mirrors.map((m) => m.dir).sort());
      expect(result.retained).toHaveLength(0);
      // The bytes are reported from the disk, measured before the delete: a
      // cleanup that cannot say how much it recovered is one nobody trusts.
      expect(result.bytesReclaimed).toBe(expectedBytes);
      for (const m of mirrors) expect(existsSync(m.dir)).toBe(false);
      expect(existsSync(root)).toBe(true);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  }, 30000);

  it("is idempotent: a second reap over the same root removes nothing and does not throw", () => {
    const root = mirrorRoot();
    try {
      const dead = deadPid();
      const first = abandonedMirror(root, dead);
      const second = abandonedMirror(root, dead);

      // The positive control. Without a first pass that provably removed
      // something, "the second pass removed nothing" is indistinguishable from
      // "the reaper never runs" - the exact shape of a green run that skipped
      // its own work.
      const run1 = reapMsuMirrors({ root });
      expect(run1.removed.sort()).toEqual([first.dir, second.dir].sort());
      expect(existsSync(first.dir)).toBe(false);
      expect(existsSync(second.dir)).toBe(false);

      const run2 = reapMsuMirrors({ root });
      expect(run2.removed).toHaveLength(0);
      expect(run2.retained).toHaveLength(0);
      expect(run2.scanned).toBe(0);
      expect(run2.bytesReclaimed).toBe(0);
      expect(run2.refused).toBeNull();
      expect(describeMirrorReap(run2)).toMatch(/nothing to do/);

      // And a third, because idempotence is a property of the operation, not
      // of one lucky second call.
      expect(() => reapMsuMirrors({ root })).not.toThrow();
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  }, 30000);

  it("RETAINS and REPORTS every mirror it cannot prove is abandoned, while still removing the one it can", () => {
    const root = mirrorRoot();
    try {
      const dead = deadPid();

      // The pre-marker backlog on a machine that ran before this fix: a real
      // mirror-shaped directory with no claim in it. It is not this reaper's
      // to delete, and the whole point of the "refuse rather than guess" rule
      // is that it survives the reaper.
      const unclaimed = abandonedMirror(root, dead);
      rmSync(path.join(unclaimed.dir, OWNER_FILE));

      // A claim this module cannot read. Three ways that happens in the wild: a
      // writer killed mid-write, a marker from a future format, and a claim
      // with no pid. All three fail CLOSED.
      const truncated = abandonedMirror(root, dead);
      writeFileSync(path.join(truncated.dir, OWNER_FILE), '{"v":1,"pid":');
      const futureFormat = abandonedMirror(root, dead);
      writeFileSync(path.join(futureFormat.dir, OWNER_FILE), JSON.stringify({ v: 99, pid: 1 }));
      const noPid = abandonedMirror(root, dead);
      writeFileSync(path.join(noPid.dir, OWNER_FILE), JSON.stringify({ v: 1, pid: "not-a-pid" }));

      // Not a directory at all, under an eligible name. A symlink is never
      // followed and never unlinked through to its target.
      const linkName = `vmr-msu-mirror-link${Math.random().toString(36).slice(2, 8)}`;
      const linkPath = path.join(root, linkName);
      const target = path.join(root, "operator-target");
      rmSync(target, { recursive: true, force: true });
      writeFileSync(target, "not ours");
      symlinkSync(target, linkPath);
      const targetBytes = readFileSync(target).length;

      // THE POSITIVE CONTROL, in the same root and the same invocation: one
      // mirror that IS provably abandoned. If the reaper had not run, the four
      // retentions above would be indistinguishable from a reaper that does
      // nothing at all.
      const genuinely = abandonedMirror(root, dead);

      const result = reapMsuMirrors({ root });

      expect(result.removed).toEqual([genuinely.dir]);
      expect(existsSync(genuinely.dir)).toBe(false);

      for (const dir of [unclaimed.dir, truncated.dir, futureFormat.dir, noPid.dir]) {
        expect(existsSync(dir), `${dir} must survive: the reaper cannot prove it is abandoned`).toBe(true);
        const held = result.retained.find((r) => r.path === dir);
        expect(held, `${dir} must be REPORTED as retained`).toBeTruthy();
        expect(held?.reason).toBeTruthy();
      }
      // Never silently skipped: the reasons are distinct and specific, and a
      // caller can see which of the four conditions failed.
      const reasons = result.retained.filter((r) => r.path.endsWith(path.basename(unclaimed.dir))).map((r) => r.reason);
      expect(reasons[0]).toMatch(/no owner marker/);
      expect(result.retained.find((r) => r.path === truncated.dir)?.reason).toMatch(/not valid JSON/);
      expect(result.retained.find((r) => r.path === futureFormat.dir)?.reason).toMatch(/refusing to guess/);
      expect(result.retained.find((r) => r.path === noPid.dir)?.reason).toMatch(/no usable pid/);

      // The link is reported, not followed, and its target is untouched.
      const linkHeld = result.retained.find((r) => r.path === linkPath);
      expect(linkHeld?.reason).toMatch(/not a real directory \(symlink\) - never followed/);
      expect(existsSync(target)).toBe(true);
      expect(bytesOnDisk(target)).toBe(targetBytes);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  }, 30000);

  it("RETAINS a mirror whose removal failed, and reports it, rather than throwing", () => {
    const root = mirrorRoot();
    try {
      const dead = deadPid();
      const held = abandonedMirror(root, dead);
      const before = bytesOnDisk(held.dir);

      // A removal that fails - held open by another process, or a race - is
      // retained and REPORTED. It is never thrown: making a cleanup fatal turns
      // garbage into a red gate, which is how a green run starts hiding real
      // failures. (Injected because this is not reachable portably; it is a
      // seam on the RESPONSE, not a mock of the removal.)
      const result = reapMsuMirrors({
        root,
        remove: () => {
          throw new Error("EPERM: held by another process");
        },
      });

      expect(result.removed).toHaveLength(0);
      expect(result.bytesReclaimed).toBe(0);
      expect(result.bytesPending).toBe(before);
      const note = result.retained.find((r) => r.path === held.dir);
      expect(note?.reason).toMatch(/removal failed - retained/);
      expect(existsSync(held.dir)).toBe(true);
      // Still a usable mirror, not a half-deleted one.
      expect(fingerprint(held.dir)).toEqual(expectedFingerprint());
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  }, 30000);

  it("the run teardown reaps what this run abandoned AND still fails on a drifted agent/dist", () => {
    // The teardown is the hook Vitest 4 actually calls (the function RETURNED
    // from the globalSetup default export - the named `teardown` export it used
    // to be is inert, and this repo shipped that mistake already). Driving the
    // hook directly is what stops it being a comment: this asserts the reap
    // happens, and asserts that adding it did not swallow the guard that can
    // fail the run.
    const root = mirrorRoot();
    const fakeRepo = mirrorRoot();
    try {
      const dead = deadPid();
      const abandoned = abandonedMirror(root, dead);
      const live = stageMsuFixtures({ tempRoot: root });

      // A real snapshot of a real (empty) agent/dist, then a planted write: the
      // exact violation agent-dist-guard exists to catch.
      const repoWithDist = path.join(fakeRepo, "agent", "dist");
      mkdirSync(repoWithDist, { recursive: true });
      const before = snapshotAgentDist(fakeRepo);
      writeFileSync(path.join(repoWithDist, "vmr-agent-linux-amd64"), "planted-by-a-test");

      let reap: ReturnType<typeof reapMsuMirrors> | null = null;
      expect(() => {
        reap = teardownIsolatedRun({ agentDistBefore: before, agentDistRoot: fakeRepo, protect: [live.dir] });
      }).toThrow(/agent\/dist CHANGED/);

      // The reap ran FIRST, so the guard's throw could not have skipped it - and
      // the reaper could not eat the guard's verdict, or the run would have
      // passed over a mutated operator tree.
      expect(reap, "the teardown must have run the reaper").toBeTruthy();
      expect(reap!.removed).toEqual([abandoned.dir]);
      expect(existsSync(abandoned.dir)).toBe(false);
      expect(existsSync(live.dir)).toBe(true);
      expect(fingerprint(live.dir)).toEqual(expectedFingerprint());
    } finally {
      rmSync(root, { recursive: true, force: true });
      rmSync(fakeRepo, { recursive: true, force: true });
    }
  }, 30000);
});
