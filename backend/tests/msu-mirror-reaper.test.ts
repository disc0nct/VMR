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
 *
 * WHAT THE FOUR FAILURES IN THE FIRST DRAFT OF THIS FILE ACTUALLY WERE, since
 * three of them are the kind of thing that gets "fixed" by deleting the
 * assertion:
 *
 *   1. "removes every abandoned mirror" - the helper staged a mirror, rewrote
 *      its claim to a dead pid, and then staged ANOTHER one; the second staging
 *      reaps the root, so it deleted the first. The error pointed at a missing
 *      owner marker. The REAPER WAS RIGHT. Fixed in `abandonAll`: stage them all
 *      while each is still live-claimed, then abandon them all.
 *   2. "is idempotent" - the same cause, surfacing as `1 removed` where 2 were
 *      staged.
 *   3. "RETAINS and REPORTS" - `symlinkSync` answers EPERM on this box (no
 *      SeCreateSymbolicLinkPrivilege), so the link case could not be staged at
 *      all. A directory JUNCTION needs no privilege, lstats as a link, and is
 *      the more dangerous shape on Windows anyway.
 *   4. "the run teardown reaps" - the test captured a return value from inside
 *      a closure whose call THREW, so the assignment never ran; and the fixtures
 *      were in a private root while the teardown reaped the real %TEMP%. Fixed
 *      by asserting the reap's effect ON THE DISK, which survives the throw.
 *
 * A fifth defect was found while fixing them and was NOT in the tests: the
 * `protect` list is compared with `path.resolve`, which does not expand a
 * Windows 8.3 short name, so on a box where `os.tmpdir()` returns
 * `C:\Users\DISC0N~1\...` the protection silently missed. The reaper would then
 * delete the live run's own mirror — the exact failure it exists to prevent, and
 * silent. See canonicalPath and the test named for it.
 */
import { describe, it, expect } from "vitest";
import { spawnSync } from "node:child_process";
import {
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { createHash, randomBytes } from "node:crypto";
import { createRequire } from "node:module";
import { stageMsuFixtures, readMsuManifest } from "./provision-isolated-db.mjs";
import {
  OWNER_FILE,
  canonicalPath,
  describeMirrorReap,
  isMsuMirrorName,
  processState,
  readMirrorOwner,
  reapMsuMirrors,
  writeMirrorOwner,
} from "./msu-mirror-reaper.mjs";
import { diffAgentDist, snapshotAgentDist } from "./agent-dist-guard.mjs";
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

/**
 * A suffix that is GUARANTEED to satisfy the reaper's own name convention.
 * `Math.random().toString(36).slice(2, 8)` is the obvious thing and it is a
 * latent flake: a double with few significant digits stringifies short, so the
 * suffix can come out one character long, the name stops matching, and the
 * directory silently stops being a candidate for anything. Hex of 4 bytes is
 * always exactly 8 characters of [0-9a-f].
 */
function mirrorSuffix(): string {
  return randomBytes(4).toString("hex");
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
 *
 * ONE AT A TIME, AND THAT IS LOAD-BEARING — see `abandonAll` for why the batch
 * form exists instead.
 */
function abandonedMirror(root: string, dead: number) {
  const staged = stageMsuFixtures({ tempRoot: root });
  expect(writeMirrorOwner(staged.dir, { pid: dead }).claimed, `the abandoned mirror ${staged.dir} must be re-claimable`).toBe(true);
  return staged;
}

/**
 * N real mirrors, all abandoned, staged in TWO PASSES.
 *
 * Pass 1 stages them all while each is still claimed by a LIVE pid, so no staging
 * call can reap another one. Pass 2 rewrites every claim to a dead pid at once,
 * which is the state a killed run leaves behind — and the state the reaper exists
 * to reclaim. Interleaving the two passes would test nothing, because the second
 * staging would remove the first mirror before it was ever abandoned. That is not
 * a hypothetical: it is how the first three versions of this file failed, with the
 * error pointing at a marker file the previous helper's own second call had just
 * deleted, and at a reap that reported 1 removal where 2 were staged.
 */
function abandonAll(root: string, dead: number, count: number) {
  const staged = [];
  for (let i = 0; i < count; i += 1) {
    const one = stageMsuFixtures({ tempRoot: root });
    // Each is live-claimed right now, which is what makes it survive the NEXT
    // staging call's reap. Asserted, because this is the load-bearing premise of
    // the batching and "it happened to work" is not an answer.
    const claim = readMirrorOwner(one.dir);
    expect(claim.ok && claim.owner.pid, `${one.dir} must be claimed by a live pid while it is being staged`).toBe(process.pid);
    staged.push(one);
  }
  for (const one of staged) {
    expect(writeMirrorOwner(one.dir, { pid: dead }).claimed, `abandoning ${one.dir} must rewrite its claim`).toBe(true);
  }
  return staged;
}

/**
 * A link planted under an eligible mirror name, pointing at a directory the test
 * owns. A JUNCTION on Windows, a directory symlink elsewhere.
 *
 * The junction is not a consolation prize; it is the more dangerous of the two on
 * this platform. A directory symlink needs SeCreateSymbolicLinkPrivilege, which
 * this box does not grant — `symlinkSync` answers EPERM, which is how the first
 * version of the RETAINS test failed — while a junction needs nothing, and a
 * recursive delete reached through a junction is a plausible way to destroy an
 * operator's directory instead of a link. Either way `lstat` reports
 * `isSymbolicLink() === true, isDirectory() === false`, which is exactly the shape
 * the reaper has to refuse.
 */
function plantLink(root: string, linkName: string, target: string): void {
  symlinkSync(target, path.join(root, linkName), process.platform === "win32" ? "junction" : "dir");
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
      const mirrors = abandonAll(root, dead, 3);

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
      const [first, second] = abandonAll(root, dead, 2);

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

      // All FIVE mirrors are staged first, then made unprovable, then a sixth
      // (or rather, one of the five) is left plainly abandoned. Staging and
      // damaging interleaved would not work: a later `stageMsuFixtures()` reaps
      // the root, and a mirror whose claim has already been rewritten to a dead
      // pid is exactly what that reap removes.
      const [unclaimed, truncated, futureFormat, noPid, genuinely] = abandonAll(root, dead, 5);

      // The pre-marker backlog on a machine that ran before this fix: a real
      // mirror-shaped directory with no claim in it. It is not this reaper's
      // to delete, and the whole point of the "refuse rather than guess" rule
      // is that it survives the reaper. This is not hypothetical — the 17
      // directories that were sitting in %TEMP% on this box when this test was
      // written are all of exactly this shape, 202.75 MB, and the reaper
      // correctly declines every one of them.
      rmSync(path.join(unclaimed.dir, OWNER_FILE));

      // A claim this module cannot read. Three ways that happens in the wild: a
      // writer killed mid-write, a marker from a future format, and a claim
      // with no pid. All three fail CLOSED.
      writeFileSync(path.join(truncated.dir, OWNER_FILE), '{"v":1,"pid":');
      writeFileSync(path.join(futureFormat.dir, OWNER_FILE), JSON.stringify({ v: 99, pid: 1 }));
      writeFileSync(path.join(noPid.dir, OWNER_FILE), JSON.stringify({ v: 1, pid: "not-a-pid" }));

      // Not a directory at all, under an eligible name. A link is never
      // followed and never unlinked through to its target — see plantLink for
      // why this is a junction on Windows and not a symlink.
      const linkName = `vmr-msu-mirror-link${mirrorSuffix()}`;
      const linkPath = path.join(root, linkName);
      const target = path.join(root, "operator-target");
      rmSync(target, { recursive: true, force: true });
      mkdirSync(target, { recursive: true });
      writeFileSync(path.join(target, "operator-bytes"), "not ours");
      plantLink(root, linkName, target);
      // PROVE the link is a link before claiming the reaper refused one: on
      // Windows a junction lstats as isSymbolicLink() === true and
      // isDirectory() === false, which is the branch under test.
      const linkStat = lstatSync(linkPath);
      expect(linkStat.isSymbolicLink(), `${linkPath} must be a link, or this test proves nothing`).toBe(true);
      const targetBytes = bytesOnDisk(target);
      expect(targetBytes, "the link's target must hold bytes for 'untouched' to mean anything").toBeGreaterThan(0);

      // Every fixture above EXISTS and HOLDS BYTES before the reaper is asked to
      // do anything. Without this, the four retentions below are consistent with
      // a reaper that never ran over a root that never had anything in it.
      for (const m of [unclaimed, truncated, futureFormat, noPid, genuinely]) {
        expect(isMsuMirrorName(path.basename(m.dir))).toBe(true);
        expect(existsSync(m.dir), `${m.dir} must exist before the reap`).toBe(true);
        expect(bytesOnDisk(m.dir), `${m.dir} must hold bytes before the reap`).toBeGreaterThan(0);
      }

      // THE POSITIVE CONTROL, in the same root and the same invocation: `genuinely`
      // is the one mirror that IS provably abandoned. If the reaper had not run,
      // the four retentions above would be indistinguishable from a reaper that
      // does nothing at all.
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
    // The ordering, proved on the FILESYSTEM and not on the return value.
    //
    // The first version of this test tried to capture `teardownIsolatedRun`'s
    // return value from inside an `expect(...).toThrow(...)` closure. That cannot
    // work: the guard is SUPPOSED to throw, the throw propagates out of the call
    // before any assignment runs, and the captured value stays null. The failure
    // read "the teardown must have run the reaper: expected null to be truthy" on
    // a teardown that had reaped correctly. Asserting on the disk is not a
    // weakening: the abandoned mirror being GONE after a call that threw is a
    // strictly stronger statement about the order than a returned object is,
    // because the object is produced by the last statement while the disk is
    // produced by the first.
    //
    // A second bug in the same test: the fixtures lived in a private mkdtemp
    // root while `teardownIsolatedRun` reaps `os.tmpdir()` by default, so the
    // reaper would never have seen them even if it had returned. Hence `root`.
    const root = mirrorRoot();
    const fakeRepo = mirrorRoot();
    try {
      const dead = deadPid();
      // Staged together, then abandoned in a second pass — staging the abandoned
      // one first and the live one second would have the second staging reap the
      // first away, which is the whole subject of this file.
      const [abandoned, live] = abandonAll(root, dead, 2);
      expect(writeMirrorOwner(live.dir, { pid: process.pid }).claimed).toBe(true);
      // Positive controls, before any claim is made about either of them: both
      // directories exist, hold real bytes, and carry a readable claim.
      for (const m of [abandoned, live]) {
        expect(existsSync(m.dir), `${m.dir} must exist before the teardown runs`).toBe(true);
        expect(bytesOnDisk(m.dir)).toBeGreaterThan(0);
      }
      const deadClaim = readMirrorOwner(abandoned.dir);
      const liveClaim = readMirrorOwner(live.dir);
      expect(deadClaim.ok && deadClaim.owner.pid).toBe(dead);
      expect(liveClaim.ok && liveClaim.owner.pid).toBe(process.pid);

      // A real snapshot of a real (empty) agent/dist, then a planted write: the
      // exact violation agent-dist-guard exists to catch.
      const repoWithDist = path.join(fakeRepo, "agent", "dist");
      mkdirSync(repoWithDist, { recursive: true });
      const before = snapshotAgentDist(fakeRepo);
      writeFileSync(path.join(repoWithDist, "vmr-agent-linux-amd64"), "planted-by-a-test");
      expect(diffAgentDist(before, snapshotAgentDist(fakeRepo)), "the planted write must be visible to the guard").toBeTruthy();

      // The guard's verdict survives the reap: the call still throws.
      expect(() =>
        teardownIsolatedRun({ agentDistBefore: before, agentDistRoot: fakeRepo, protect: [live.dir], root }),
      ).toThrow(/agent\/dist CHANGED/);

      // ...and the reap ran FIRST, so the throw could not have skipped it.
      expect(existsSync(abandoned.dir), "the reap must have run BEFORE the guard threw").toBe(false);
      // ...and it never ate the mirror this run is still reading.
      expect(existsSync(live.dir), "a protected mirror must survive the teardown that reaps").toBe(true);
      expect(fingerprint(live.dir), "the surviving mirror must still hold the manifest's bytes").toEqual(expectedFingerprint());
      expect(readMirrorOwner(live.dir).ok).toBe(true);
    } finally {
      rmSync(root, { recursive: true, force: true });
      rmSync(fakeRepo, { recursive: true, force: true });
    }
  }, 30000);

  it("honours a `protect` entry spelled differently from the one it scans under", () => {
    // The protect list is the single check standing between this reaper and the
    // failure it exists to prevent. So it has to survive the one way two strings
    // for the same directory differ on this platform: `os.tmpdir()` hands back
    // `C:\Users\DISC0N~1\AppData\Local\Temp` here, while the same directory
    // reached any other way is `C:\Users\disc0nect\AppData\Local\Temp`.
    // `path.resolve` does not expand an 8.3 short name, so a protect list built
    // from one spelling silently missed the other — and "silently" is the
    // operative word, because a missed protection removes the live run's own
    // fixtures and reports nothing.
    const root = mirrorRoot();
    try {
      const dead = deadPid();
      // Two identical abandoned mirrors, staged together: the abandoned CONTROL
      // that is not protected, and the one that is. If the protect check were
      // vacuous both would survive and the test would pass for the wrong reason.
      const [gone, kept] = abandonAll(root, dead, 2);

      const longForm = realpathSync.native(root);
      expect(longForm, "this test needs a spelling of the root that differs from the one used to scan").not.toBe(root);
      // A differently-spelled AND differently-cased path to the same directory:
      // the long form (no 8.3 short name) and upper-cased, because NTFS is
      // case-insensitive and a real caller can easily hand back either.
      const recased = path.join(longForm, path.basename(kept.dir)).toUpperCase();
      expect(recased, "the protect entry must not be the same string the scan finds").not.toBe(kept.dir);
      expect(canonicalPath(recased), "the two spellings must canonicalise together").toBe(canonicalPath(kept.dir));

      const result = reapMsuMirrors({ root, protect: [recased] });

      expect(result.removed).toEqual([gone.dir]);
      expect(existsSync(gone.dir), "the unprotected abandoned mirror must be removed").toBe(false);
      expect(existsSync(kept.dir), "the mirror protected by a differently-spelled path must SURVIVE").toBe(true);
      expect(result.retained.find((r) => r.path === kept.dir)?.reason).toMatch(/explicitly protected/);
      expect(fingerprint(kept.dir)).toEqual(expectedFingerprint());
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  }, 30000);

  it("claims a caller-supplied destDir that carries the mirror convention, so it is not a permanent leak", () => {
    // A directory under the temp root that looks like a mirror but carries no
    // claim is one the reaper declines for ever, because condition 3 is "we can
    // read an owner in there". So a caller who points `destDir` at a
    // mirror-shaped path used to manufacture a permanent exemption. It is claimed
    // instead - and `protect` keeps the claim from ever being used against the run
    // that made it.
    const root = mirrorRoot();
    try {
      const destDir = path.join(root, `vmr-msu-mirror-${mirrorSuffix()}`);
      expect(isMsuMirrorName(path.basename(destDir)), "the fixture must carry the mirror convention or it proves nothing").toBe(true);
      const staged = stageMsuFixtures({ tempRoot: root, destDir });
      expect(staged.dir).toBe(destDir);

      const claim = readMirrorOwner(destDir);
      expect(claim.ok, `a mirror-shaped destDir must be claimed: ${JSON.stringify(claim)}`).toBe(true);
      expect(claim.ok && claim.owner.pid).toBe(process.pid);

      // The positive control, and the point of claiming it: `protect` is honoured
      // FIRST, so this call cannot remove the directory it is protecting - and a
      // second, unprotected call proves the same directory is reapable once the
      // run that owns it is gone. Without the second call, "the claim exists"
      // would be a string in a file and nothing more.
      const during = reapMsuMirrors({ root, protect: [destDir] });
      expect(during.removed).toEqual([]);
      expect(during.retained.find((r) => r.path === destDir)?.reason).toMatch(/explicitly protected/);
      expect(existsSync(destDir)).toBe(true);

      expect(writeMirrorOwner(destDir, { pid: deadPid() }).claimed).toBe(true);
      const after = reapMsuMirrors({ root });
      expect(after.removed).toEqual([destDir]);
      expect(existsSync(destDir)).toBe(false);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  }, 30000);
});

/**
 * IS THE HOOK A HOOK?
 *
 * Everything above drives `teardownIsolatedRun` DIRECTLY, which proves the
 * function body and says nothing at all about whether anything calls it. The
 * existing check in agent-dist-guard.test.ts — `typeof mod.default ===
 * "function"`, and a named `teardown` export is absent — proves no more: a
 * default export that returns `undefined` satisfies it exactly as well as one
 * that returns a working teardown.
 *
 * That gap is not hypothetical HERE. This repo shipped a teardown wired as a
 * named `teardown` export, which Vitest 4 removed: it compiled, type-checked,
 * printed during setup, ran a full suite green, and never executed once. So this
 * block settles the question the only way that can be settled — by RUNNING
 * vitest 4.1.11 and observing that it invokes the function a globalSetup default
 * export returns.
 *
 * Two fixtures, and the second is the control that keeps the first honest:
 *
 *   - `returned`  — a globalSetup whose default export RETURNS a teardown. The
 *     marker file must exist. This is the shape the harness uses.
 *   - `named`     — a globalSetup that exports a function named `teardown` and
 *     returns nothing. The marker must NOT exist. Without this, the first fixture
 *     would pass just as happily if vitest called hooks by some other name, and
 *     the assertion would be measuring nothing.
 *
 * A real child vitest, real config, real exit code: not a re-implementation of
 * vitest's lifecycle and not a belief about it.
 */
describe("the teardown hook is one Vitest 4 ACTUALLY CALLS", () => {
  /** vitest's own entry point, resolved from this workspace. */
  function vitestEntry(): string {
    return path.join(path.dirname(createRequire(import.meta.url).resolve("vitest/package.json")), "vitest.mjs");
  }

  /**
   * The `node_modules` vitest itself lives in. The probe runs out of a temp
   * directory, where `vitest` and `vitest/config` resolve to nothing — the first
   * version of this test died on `ERR_MODULE_NOT_FOUND: Cannot find package
   * 'vitest'` raised by the child's own config, which is a resolution failure and
   * not an answer. A junction (a plain symlink off Windows, where one needs no
   * privilege) gives the probe the resolution scope it needs without copying
   * hundreds of megabytes and without the probe living inside this repository.
   */
  function repoNodeModules(): string {
    return path.dirname(path.dirname(createRequire(import.meta.url).resolve("vitest/package.json")));
  }

  /**
   * Run vitest 4 over ONE test file whose globalSetup is `setupSrc`, and report
   * whether the marker file it was told to write exists afterwards.
   */
  function runChildRun(root: string, setupSrc: string): { status: number | null; markerExists: boolean; stdout: string } {
    const marker = path.join(root, "teardown-ran.txt");
    const dir = path.join(root, "pkg");
    mkdirSync(dir, { recursive: true });
    symlinkSync(repoNodeModules(), path.join(root, "node_modules"), process.platform === "win32" ? "junction" : "dir");
    writeFileSync(
      path.join(dir, "package.json"),
      JSON.stringify({ name: "vmr-hook-probe", private: true, type: "module" }),
      "utf8",
    );
    writeFileSync(path.join(dir, "hook.test.ts"), `import { it, expect } from "vitest";\nit("ran", () => { expect(1).toBe(1); });\n`, "utf8");
    const config = path.join(root, "vitest.config.mts");
    writeFileSync(
      config,
      [
        'import { defineConfig } from "vitest/config";',
        "export default defineConfig({",
        "  test: {",
        "    root: " + JSON.stringify(dir) + ",",
        "    include: [\"**/*.test.ts\"],",
        "    globalSetup: " + JSON.stringify(setupSrc) + ",",
        "    reporters: [\"default\"],",
        "  },",
        "});",
        "",
      ].join("\n"),
      "utf8",
    );
    const child = spawnSync(process.execPath, [vitestEntry(), "run", "--config", config], {
      encoding: "utf8",
      cwd: root,
      timeout: 180_000,
      env: {
        ...process.env,
        // The child must not inherit the parent run's isolation: it is a
        // separate process with its own temp space, and a globalSetup that
        // provisions a database here would make a hook probe take minutes.
        VMR_TEST_DB: "test-hookprobe.db",
        DATABASE_URL: "file:./test-hookprobe.db",
        NO_COLOR: "1",
      },
    });
    // Unlink the junction before the caller removes the tree. A recursive remove
    // that walked it would take this repository's node_modules with it, and
    // "rm -rf followed the link" is not a risk worth carrying inside a test that
    // is itself about not deleting what it does not own.
    unlinkSync(path.join(root, "node_modules"));
    return { status: child.status, markerExists: existsSync(marker), stdout: `${child.stdout ?? ""}${child.stderr ?? ""}` };
  }

  /** A globalSetup module that returns a teardown which writes `marker`. */
  function writeReturnedSetup(root: string, marker: string): string {
    const file = path.join(root, "setup-returned.mjs");
    writeFileSync(
      file,
      [
        "import { writeFileSync } from 'node:fs';",
        `export default async function setup() {`,
        `  return () => writeFileSync(${JSON.stringify(marker)}, "the returned teardown ran\\n", "utf8");`,
        "}",
        "",
      ].join("\n"),
      "utf8",
    );
    return file;
  }

  /** The dead shape: a NAMED `teardown` export, and no return value. */
  function writeNamedOnlySetup(root: string, marker: string): string {
    const file = path.join(root, "setup-named-only.mjs");
    writeFileSync(
      file,
      [
        "import { writeFileSync } from 'node:fs';",
        "export default async function setup() {",
        "  return undefined;",
        "}",
        `export function teardown() { writeFileSync(${JSON.stringify(marker)}, "the named teardown ran\\n", "utf8"); }`,
        "",
      ].join("\n"),
      "utf8",
    );
    return file;
  }

  it("runs the teardown a globalSetup RETURNS, and ignores the named `teardown` export", () => {
    const root = mkdtempSync(path.join(tmpdir(), "vmr-hookprobe-"));
    const named = mkdtempSync(path.join(tmpdir(), "vmr-hookprobe-"));
    try {
      const returned = runChildRun(root, writeReturnedSetup(root, path.join(root, "teardown-ran.txt")));
      // The child must have run its one test AND exited clean, or "the marker
      // exists" is not evidence of a completed run.
      expect(returned.stdout, `the child vitest produced no usable output:\n${returned.stdout}`).toMatch(/1 passed/);
      expect(returned.status, `the child vitest must exit 0:\n${returned.stdout}`).toBe(0);
      expect(returned.markerExists, "vitest 4 must invoke the function a globalSetup default export RETURNS").toBe(true);

      // The control. If this marker also appeared, the assertion above would be
      // true for reasons that have nothing to do with the return value.
      const namedOnly = runChildRun(named, writeNamedOnlySetup(named, path.join(named, "teardown-ran.txt")));
      expect(namedOnly.stdout, `the control run produced no usable output:\n${namedOnly.stdout}`).toMatch(/1 passed/);
      expect(namedOnly.status, `the control run must exit 0:\n${namedOnly.stdout}`).toBe(0);
      expect(namedOnly.markerExists, "a NAMED teardown export is inert in vitest 4 - the shape this repo already shipped").toBe(false);
    } finally {
      rmSync(root, { recursive: true, force: true });
      rmSync(named, { recursive: true, force: true });
    }
  }, 120000);
});
