/**
 * P1 Task 13: the atomic-publication helpers for storeEvidence.
 *
 * Kept in their own file so the replacement of the body of `storeEvidence` is a
 * splice between two markers rather than a rewrite of a 130-line function, and
 * so the helper is importable by the suite on its own.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

/**
 * P1 Task 13: the staging directory's name prefix, and the marker the bundle
 * walk refuses to archive.
 *
 * THE DEFECT, MEASURED (2026-09-27, src/lib/measure-evidence.ts). `storeEvidence`
 * wrote pre.json, post.json and diff.json as three separate `writeFile` calls
 * into the LIVE `<root>/<device>/<finding>/` directory. The measured
 * consequence: a directory holding only pre.json was archived by
 * `getEvidenceBundle` as a complete member of that device's evidence -
 * `truncated: false`, no incompleteness marker - while `getEvidenceDiff` for the
 * SAME finding answered `null`, which the console reads identically to "this
 * device has produced no evidence". Two readers of one directory disagreed
 * about whether the record existed, and neither was wrong about what it saw.
 *
 * THE FIX. Build the whole record in a private staging directory, fsync every
 * file and the directory itself, then PUBLISH it with a single `rename`. A
 * rename within one filesystem is atomic, so a reader sees either the previous
 * record or the new one and never a partial one; a crash before the rename
 * leaves nothing but a `.staging-*` directory, which the bundle walk skips by
 * name and which the next attempt replaces.
 *
 * WHY NOT "WRITE TO TEMP THEN RENAME EACH FILE". Renaming three files is three
 * atomic operations, and the SET of three is not atomic: a crash between the
 * second and the third is exactly the half-written record measured above. The
 * unit of publication has to be the directory.
 */
export const EVIDENCE_STAGING_PREFIX = '.staging-';

/** True when a directory entry is a publication staging directory, not evidence. */
export function isEvidenceStagingName(name: string): boolean {
  return String(name || '').startsWith(EVIDENCE_STAGING_PREFIX);
}

/** fsync a file already written, so the bytes are really on the device. */
export async function fsyncFile(file: string): Promise<void> {
  const handle = await fs.promises.open(file, 'r+');
  try {
    await handle.sync();
  } finally {
    await handle.close();
  }
}

/**
 * Publish a staged evidence record by renaming its directory into place.
 *
 * `rename` over an EXISTING directory fails on both providers, so a
 * re-publication (the same device+finding stored again) moves the previous
 * record aside first. That leaves a window in which the finding directory does
 * not exist - and a reader that finds nothing there answers "no evidence", not
 * "half an evidence record". An incomplete record and an absent one are
 * different failures, and only the second is survivable.
 *
 * Returns 'atomic' on success. The alternative return value is NOT used by the
 * happy path; it exists so a caller can report honestly if it ever has to fall
 * back to a per-file copy, which this implementation does not.
 */
export async function publishStagedDirectory(staged: string, finalDir: string): Promise<'atomic' | 'in-place'> {
  // The staged path must BE a directory. `rename` is perfectly happy to move a
  // FILE to a new name, so without this check a staged path that is a file would
  // "publish" successfully and leave a record-shaped path with no record in it -
  // the same shape of lie this whole change exists to remove, one layer down.
  // (Found by evidence.test.ts's "a publication that cannot happen throws".)
  const stagedStat = await fs.promises.lstat(staged).catch(() => null);
  if (!stagedStat) throw new Error(`evidence publication: nothing staged at ${staged}`);
  if (!stagedStat.isDirectory()) throw new Error(`evidence publication: staged path is not a directory: ${staged}`);
  const parent = path.dirname(finalDir);
  await fs.promises.mkdir(parent, { recursive: true });
  // The parent directory entry must be durable before the rename, or a power
  // loss could leave the rename pointing at nothing.
  try {
    const dir = await fs.promises.open(parent, 'r+');
    try { await dir.sync(); } finally { await dir.close(); }
  } catch { /* a platform that refuses a directory fsync still gets the rename */ }
  if (!fs.existsSync(finalDir)) {
    await fs.promises.rename(staged, finalDir);
    return 'atomic';
  }
  const retired = path.join(parent, `${EVIDENCE_STAGING_PREFIX}retired-${path.basename(finalDir)}-${crypto.randomBytes(6).toString('hex')}`);
  await fs.promises.rename(finalDir, retired);
  try {
    await fs.promises.rename(staged, finalDir);
  } catch (err) {
    // Put the previous record back rather than leaving the finding with none.
    await fs.promises.rename(retired, finalDir).catch(() => {});
    throw err;
  }
  await fs.promises.rm(retired, { recursive: true, force: true }).catch(() => {});
  return 'atomic';
}
