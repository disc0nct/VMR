/**
 * Reap the per-run MSU test mirrors the test harness creates, so a long-lived
 * machine (or a CI runner with a small ephemeral disk) cannot fill up with them.
 *
 * THE DEFECT, MEASURED. `stageMsuFixtures()` copies ~12.5 MB of hash-pinned MSU
 * bytes into a fresh `%TEMP%\vmr-msu-mirror-XXXXXX` directory for every run, and
 * two things leak it:
 *
 *   1. `provisioning.integration.test.ts` calls the provisioner FIVE times per
 *      run. Each call makes its own mirror, in a vitest WORKER, where
 *      global-setup-isolated-db.mjs's `process.on('exit')` cleanup does not
 *      apply. Five mirrors per run, unconditionally.
 *   2. A run that is killed (Ctrl-C, taskkill, an OOM kill) never reaches its
 *      exit handler at all.
 *
 * Neither is teardown's fault, and neither is fixable by more teardown. The
 * result on this box after one day of parallel lanes: **179 directories,
 * 1.57 GB**, and a full backend suite dying with **ENOSPC at 905 MB free**. The
 * campaign cleared it by hand, which is not a fix.
 *
 * WHY THE DECISION IS "THE OWNER MUST BE PROVABLY DEAD", NOT AN AGE.
 * Age-gating at six hours was measured on that same backlog and removed FOUR of
 * 179: 175 of them had been created in the last six hours by ordinary lane
 * runs. A fixed age is wrong in both directions here - too short and it deletes
 * a live run's fixtures, too long and it is the 2 GB ENOSPC. A long suite can
 * legitimately outlive any age you pick. So age is not in the decision at all.
 *
 * THE SAFETY PROPERTY THIS MODULE EXISTS TO HOLD. Deleting a live run's mirror
 * turns a passing suite red for no reason, and that failure is invisible: the
 * suite reports a missing `.msu` fixture, not "a reaper ate my directory". So a
 * removal requires PROOF, assembled from four independent conditions, every one
 * of which must hold:
 *
 *   1. The entry NAME matches this module's own mirror convention, anchored on
 *      both ends (`vmr-msu-mirror-` + mkdtemp's random suffix). Not a
 *      substring test, not a glob: an operator's unrelated temp directory that
 *      happens to share a prefix is never a candidate.
 *   2. The entry is a real DIRECTORY. `lstat`, never `stat`, so a symlink
 *      planted under an eligible name is reported and left alone rather than
 *      recursed into. `rmSync(recursive)` never follows links either.
 *   3. It carries an OWNER MARKER this module wrote, naming the pid that
 *      created it. A directory without a parseable, current-version marker is
 *      NOT OURS TO DELETE - it is retained and reported. This is the rule that
 *      makes the reaper safe against everything it does not understand,
 *      including the pre-marker backlog on an existing machine.
 *   4. That pid is PROVABLY GONE, i.e. the liveness probe answers `dead` and
 *      not `unknown`. `process.kill(pid, 0)` throws ESRCH only for a process
 *      that does not exist; EPERM (a process we may not signal, e.g. pid 4 on
 *      Windows) is NOT proof of death, so it is reported `unknown` and the
 *      mirror is retained. Every error that is not ESRCH fails closed.
 *
 * Note the direction of every remaining risk. A recycled pid makes an abandoned
 * mirror look alive, so it is retained - the reaper declines to clean, which is
 * the acceptable direction. Nothing in this module can turn "declined to clean"
 * into "deleted a live run's fixtures". A reaper that occasionally declines is
 * strictly better than one that occasionally breaks a sibling.
 *
 * WHAT IS DELIBERATELY NOT A REFUSAL. `prisma-engine-orphans.ts` refuses the
 * WHOLE sweep when it cannot prove safety, because there the temps might be the
 * only copies of anything in the tree. That reasoning does not transfer: a
 * mirror is a disposable copy of TRACKED fixtures that exist in the repository
 * at all times, so an unreadable marker on ONE directory is a fact about that
 * directory, not about the sweep. Retaining it individually is correct, and
 * refusing globally would let a single corrupt marker disable cleanup forever.
 * The only global refusal here is a temp root that cannot be read at all.
 *
 * NOTHING IS EVER SILENTLY SKIPPED. Every entry that was considered and not
 * removed appears in `retained` with a reason, and `describeMirrorReap()` says
 * so in one line. The invisibility class - a `catch {}` that ate a declined
 * removal - is what this repo keeps having to fix afterwards.
 */
import { lstatSync, readFileSync, readdirSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';

/**
 * The mirror directory convention, and the ONLY thing the reaper will ever
 * consider. `mkdtempSync` appends 6 random characters from [A-Za-z0-9]; the
 * pattern allows more so a future suffix length does not silently make real
 * garbage ineligible, and it is anchored on both ends so `vmr-msu-mirror-notes`
 * and `my-vmr-msu-mirror-abc123` are both ineligible.
 */
export const MIRROR_PREFIX = 'vmr-msu-mirror-';

/**
 * Escape the regex metacharacters, so a prefix is always matched LITERALLY.
 * `MIRROR_PREFIX` ends in `-`, which is not a metacharacter, but a prefix that
 * did contain one would otherwise silently match something else.
 */
function escapeRegExp(s) {
  return String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * The name pattern, DERIVED from the constant above rather than restated
 * beside it.
 *
 * A regex literal repeating the prefix is a SECOND ANSWER to "which names does
 * this reaper own", free to disagree with the producer. The audit that flagged
 * this claimed the disagreement was SILENT — "no test fails, because the tests
 * stage through the producer and reap through the consumer, so both sides move
 * together". That is wrong about this wiring, and the correction is measured
 * rather than asserted: `stageMsuFixtures` IMPORTS this constant, so the two
 * sides do not move together. Restoring the literal and changing
 * `MIRROR_PREFIX` to `vmr-msu-mirror2-` turns 8 of this file's 11 tests red,
 * with the mirror name in the message.
 *
 * The derivation is still the right shape, for what a loud failure does not
 * cover: the two answers become ONE value, so there is no second spelling left
 * to drift. Measured, same prefix change: with the literal here, 8 of 11 red;
 * with the pattern derived but three names still spelled out in the TEST file,
 * 4 of 11 red; with both derived — the shipped state, since the suite builds
 * its mirror names from `MIRROR_PREFIX` too — 0 of 11 red. The prefix becomes
 * one edit rather than a hunt, and the cost of the hunt grows with every place
 * that restates it.
 */
const MIRROR_NAME_RE = new RegExp(`^${escapeRegExp(MIRROR_PREFIX)}[A-Za-z0-9]{6,}$`);

/** Written into every mirror this repo creates, the instant it creates it. */
export const OWNER_FILE = '.vmr-mirror-owner.json';

/**
 * Marker schema version. A marker with any other version is retained, not
 * guessed at: a future format change must fail closed, because the whole safety
 * argument rests on "we can read the pid in there".
 */
export const OWNER_VERSION = 1;

/** True only for a directory name this module's own convention produces. */
export function isMsuMirrorName(name) {
  return MIRROR_NAME_RE.test(String(name));
}

/**
 * Canonical spelling of a path, for comparing two paths that may be the same
 * directory written two ways.
 *
 * THIS IS NOT COSMETIC, IT IS A SAFETY FIX, and it was found on this box rather
 * than reasoned about. `os.tmpdir()` here returns the 8.3 SHORT form —
 * `C:\Users\DISC0N~1\AppData\Local\Temp` — while `realpathSync.native()` on the
 * same directory returns `C:\Users\disc0nect\AppData\Local\Temp`. `path.resolve`
 * changes NEITHER: it normalises `.`/`..` and separators, not the short-name
 * expansion, so a `protect` list built from one spelling would silently not
 * match an entry found under the other.
 *
 * That matters because `protect` is the single check standing between this
 * module and the failure it exists to prevent: the teardown passes the run's own
 * live mirror in `protect`, and if the match misses, the reaper deletes the
 * fixtures the suite is still reading. A protection that fails silently is
 * worse than no protection, so the comparison is made spelling-insensitive:
 * resolve, expand to the real path when it exists (which is what collapses an
 * 8.3 short name, and equally an ALIAS — see the test that manufactures one),
 * and fold case only where the filesystem does.
 *
 * THE CASE FOLD IS CONDITIONAL AND THAT IS CORRECT, NOT A PLATFORM ACCIDENT.
 * NTFS and APFS are case-insensitive, so two spellings differing only in case
 * are one directory and must compare equal. On a case-sensitive filesystem
 * `/tmp/x` and `/tmp/X` are two directories, and folding them would let a
 * `protect` entry for one stand in for the other — the reaper would retain a
 * directory the caller did not name and delete one it did. So the fold is
 * claimed only where the property is true, and the test suite asserts the
 * behaviour the machine it runs on actually has, rather than skipping on the
 * platforms where the two are different.
 *
 * Falls back to the resolved path when `realpathSync` cannot answer, so a
 * protected path that does not exist yet still compares sanely instead of
 * throwing out of a cleanup.
 */
export function canonicalPath(p) {
  const abs = path.resolve(String(p));
  let real = abs;
  try {
    real = realpathSync.native(abs);
  } catch {
    /* not there (yet); the resolved spelling is the best answer available */
  }
  return process.platform === 'win32' ? real.toLowerCase() : real;
}

/**
 * Claim a freshly created mirror, BEFORE any bytes are copied into it.
 *
 * The ordering is load-bearing. If the process dies between `mkdtemp` and the
 * copy, an unmarked directory is left behind - and an unmarked directory is one
 * this reaper refuses to delete (condition 3), so the crash window would become
 * a permanent leak. Claiming first makes every directory this code creates
 * provably owned, even one that never finished being filled.
 *
 * Best-effort by design: a mirror whose claim cannot be written is still a
 * usable mirror, and failing the run over it would turn garbage into a red
 * gate. It is reported so the case is visible.
 *
 * @returns {{claimed: boolean, reason: string|null}}
 */
export function writeMirrorOwner(dir, { pid = process.pid, lane = null, createdAt = new Date().toISOString() } = {}) {
  const marker = { v: OWNER_VERSION, pid, createdAt, lane: lane ?? process.env.VMR_TEST_DB ?? null };
  try {
    writeFileSync(path.join(dir, OWNER_FILE), `${JSON.stringify(marker)}\n`, 'utf8');
    return { claimed: true, reason: null };
  } catch (e) {
    return { claimed: false, reason: `${dir}: could not write the owner marker (${e?.code || e?.message || e})` };
  }
}

/**
 * Read a mirror's owner marker.
 *
 * @returns {{ok: true, owner: {v: number, pid: number, createdAt: string, lane: string|null}}
 *          |{ok: false, reason: string}}
 */
export function readMirrorOwner(dir) {
  const file = path.join(dir, OWNER_FILE);
  let raw;
  try {
    raw = readFileSync(file, 'utf8');
  } catch (e) {
    if (e?.code === 'ENOENT') return { ok: false, reason: 'no owner marker - not provably one of ours' };
    return { ok: false, reason: `owner marker unreadable (${e?.code || e?.message || e})` };
  }
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    // A truncated marker means the writer died mid-write. Retain: "half a claim"
    // is not a claim, and this is the direction that fails safe.
    return { ok: false, reason: 'owner marker is not valid JSON - a half-written claim proves nothing' };
  }
  if (parsed?.v !== OWNER_VERSION) {
    return { ok: false, reason: `owner marker version ${JSON.stringify(parsed?.v)} is not ${OWNER_VERSION} - refusing to guess` };
  }
  if (!Number.isInteger(parsed?.pid) || parsed?.pid <= 0) {
    return { ok: false, reason: `owner marker has no usable pid (${JSON.stringify(parsed?.pid)})` };
  }
  return { ok: true, owner: { v: parsed.v, pid: parsed.pid, createdAt: String(parsed.createdAt ?? ''), lane: parsed.lane ?? null } };
}

/**
 * Is a pid alive, provably dead, or unknown?
 *
 * `process.kill(pid, 0)` is the only portable liveness probe available without
 * a dependency, and it is a real proof in one direction only:
 *
 *   - no throw          -> the process exists. ALIVE.
 *   - ESRCH             -> no such process. DEAD, and that is the ONLY answer
 *                          that authorises a delete.
 *   - anything else     -> UNKNOWN. EPERM on Windows is a process we may not
 *                          signal (pid 4 is the example); EINVAL is a bad
 *                          signal. Neither proves death, and treating either as
 *                          death would delete a mirror owned by a process we
 *                          simply cannot see.
 *
 * @returns {'alive'|'dead'|'unknown'}
 */
export function processState(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return 'unknown';
  try {
    process.kill(pid, 0);
    return 'alive';
  } catch (e) {
    if (e?.code === 'ESRCH') return 'dead';
    return 'unknown';
  }
}

/**
 * Bytes under `dir`, not following symlinks. Measured before a removal so a
 * dry run and a real run report the same number - a cleanup that cannot say how
 * much it recovered is a cleanup nobody trusts.
 */
export function directoryBytes(dir) {
  let bytes = 0;
  const walk = (d) => {
    let entries;
    try {
      entries = readdirSync(d, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      const full = path.join(d, entry.name);
      if (entry.isDirectory()) walk(full);
      else {
        try {
          const st = lstatSync(full);
          if (st.isFile()) bytes += st.size;
        } catch {
          /* raced away; it is not ours to account for */
        }
      }
    }
  };
  walk(dir);
  return bytes;
}

/**
 * @typedef {object} ReapOptions
 * @property {string} [root]            directory holding the mirrors (default os.tmpdir())
 * @property {string[]} [protect]       absolute paths that must never be removed
 * @property {boolean} [dryRun]         report what WOULD be removed, remove nothing
 * @property {(p: string) => void} [remove]  the removal step, injectable so the
 *   "a removal failed" PATH is provable on every platform (Windows never
 *   fails a delete for permission reasons the way a read-only directory does on
 *   Linux). A seam, not a mock of the behaviour under test: what needs proving
 *   is the module's RESPONSE to a failed removal - retained and reported, never
 *   thrown.
 * @property {(m: string) => void} [log]
 */

/**
 * @typedef {object} ReapResult
 * @property {string} root
 * @property {number} scanned           entries that matched the mirror name
 * @property {string[]} removed
 * @property {{path: string, reason: string}[]} retained  every candidate NOT removed
 * @property {number} bytesReclaimed    bytes actually deleted (0 on a dry run)
 * @property {number} bytesPending      bytes a real run would have reclaimed
 * @property {string|null} refused      non-null => nothing was removed anywhere
 */

/**
 * Remove every abandoned MSU test mirror under `root`.
 *
 * Safe to call when nothing is wrong: with no abandoned mirrors it removes
 * nothing, retains the live ones with a reason, and returns. Never throws - a
 * cleanup that can fail a run is how a green run starts hiding real failures.
 *
 * @param {ReapOptions} [options]
 * @returns {ReapResult}
 */
export function reapMsuMirrors({ root = os.tmpdir(), protect = [], dryRun = false, remove, log = () => {} } = {}) {
  /** @type {ReapResult} */
  const result = { root, scanned: 0, removed: [], retained: [], bytesReclaimed: 0, bytesPending: 0, refused: null };
  // canonicalPath, not path.resolve: see the note on it. A `protect` entry that
  // does not match is the reaper deleting a live run's fixtures.
  const keep = new Set(protect.map(canonicalPath));

  let entries;
  try {
    entries = readdirSync(root, { withFileTypes: true });
  } catch (e) {
    result.refused = `cannot read the mirror root ${root} (${e?.code || e?.message || e}); nothing was removed`;
    return result;
  }

  for (const entry of entries) {
    if (!isMsuMirrorName(entry.name)) continue;
    result.scanned += 1;
    const full = path.join(root, entry.name);

    // `lstat`, not `stat`: a symlink named like a mirror is reported, never
    // recursed into or unlinked through to its target.
    let st;
    try {
      st = lstatSync(full);
    } catch (e) {
      result.retained.push({ path: full, reason: `cannot stat (${e?.code || e?.message || e})` });
      continue;
    }
    if (!st.isDirectory()) {
      result.retained.push({ path: full, reason: `not a real directory (${st.isSymbolicLink() ? 'symlink' : 'file'}) - never followed` });
      continue;
    }
    if (keep.has(canonicalPath(full))) {
      result.retained.push({ path: full, reason: 'explicitly protected by the caller' });
      continue;
    }

    const claim = readMirrorOwner(full);
    if (!claim.ok) {
      result.retained.push({ path: full, reason: claim.reason });
      continue;
    }

    // The lane is in the marker so an operator reading the report can tell which
    // run left a mirror behind. It is recorded, never trusted: nothing in the
    // decision below reads it, because a lane name is a hint and a pid is a proof.
    const lane = claim.owner.lane ? ` [lane ${claim.owner.lane}]` : '';

    const state = processState(claim.owner.pid);
    if (state !== 'dead') {
      // 'alive' is the expected case: a concurrent lane is using it. 'unknown'
      // is the refusal case: we cannot prove the owner is gone.
      result.retained.push({
        path: full,
        reason: (state === 'alive'
          ? `in use - owner pid ${claim.owner.pid} is alive`
          : `cannot prove owner pid ${claim.owner.pid} is gone - retained`) + lane,
      });
      continue;
    }

    const bytes = directoryBytes(full);
    result.bytesPending += bytes;
    if (dryRun) {
      // Reported as a removal, because that is what a dry run is FOR. Silence
      // here is the bug the prisma sweep's dry run already shipped once.
      result.removed.push(full);
      continue;
    }
    try {
      (remove ?? ((p) => rmSync(p, { recursive: true, force: true })))(full);
      result.removed.push(full);
      result.bytesReclaimed += bytes;
    } catch {
      // Held by a live process, or a race. Retained and reported, never thrown.
      result.retained.push({ path: full, reason: 'removal failed - retained' });
    }
  }

  if (result.removed.length || result.retained.length) log(describeMirrorReap(result, dryRun));
  return result;
}

/** One line, fit to be logged. The verb follows what actually happened. */
export function describeMirrorReap(r, dryRun = false) {
  if (r.refused) return 'msu mirror reap REFUSED: ' + r.refused;
  const parts = [];
  if (r.removed.length) {
    parts.push((dryRun ? 'would remove ' : 'removed ') + r.removed.length + ' abandoned mirror(s), ' +
      (dryRun ? r.bytesPending : r.bytesReclaimed) + ' bytes');
  }
  if (r.retained.length) parts.push('retained ' + r.retained.length + ' (in use, or not provably ours)');
  if (!parts.length) return 'msu mirror reap: nothing to do (' + r.scanned + ' mirror(s) scanned)';
  return 'msu mirror reap: ' + parts.join('; ') + ' of ' + r.scanned + ' scanned';
}
