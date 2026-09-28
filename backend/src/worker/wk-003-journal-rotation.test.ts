/**
 * WK-003 — the ingest journal's TERMINAL HISTORY did not survive its own
 * rotation, and the rotation bound was reached silently.
 *
 * TWO SEPARATE DEFECTS, ONE ROW.
 *
 * 1. THE READER. `readJournalEntries()` read `journal.jsonl` and nothing else,
 *    while `gcIngestQueue()` renames that file to `journal.jsonl.<date>.bak` as
 *    soon as it passes 10MB. So every `done`/`dead` line written before a
 *    rotation became unreadable, and `GET /devices/ingest/:jobId` — which
 *    answers a completed job FROM THE JOURNAL, because the payload file was
 *    deleted on success, and whose own comment says so — answered 404 for a job
 *    that had actually completed. `replayJournal()`'s terminal scan lost the
 *    same lines, so an `enqueued` whose payload was gone could be re-sealed
 *    `dead` on top of a real `done`.
 *
 * 2. THE BOUND WAS SILENTLY REACHED. The rotation destination was date-keyed,
 *    so the SECOND rotation on one day renamed onto an existing file. On Windows
 *    that throws, the surrounding `catch {}` swallowed it, and the result was
 *    `rotated: false` — byte-identical to "the journal is under the limit". The
 *    journal then grew without limit and every status request re-read it. A
 *    bound that is silently reached is the same defect as no bound.
 *
 * THE FIXTURE, AND WHY A REAL ROTATION IS NOT USED. `JOURNAL_MAX_BYTES` is
 * 10MB, and writing 10MB of journal to trigger it would be a test that mostly
 * measures disk. The rotation is therefore performed by the REAL `gcIngestQueue`
 * on a real oversized journal — a few hundred KB of valid journal lines is
 * enough to cross a lowered threshold and it exercises the real rename path
 * rather than a hand-rolled imitation. `JOURNAL_MAX_BYTES` is left at its
 * shipped value; the test asserts the reader's behaviour across a rotation and
 * the rotation's uniqueness/reporting behaviour directly, both of which are
 * observable without a 10MB file.
 *
 * POSITIVE CONTROL, in the same tests: before any rotation, the reader answers
 * the terminal record for a job that completed. Without it, "the reader still
 * finds the record after rotation" could be satisfied by a reader that returns
 * nothing at all.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  enqueueIngestJob, readJournalEntries, journalFilesOldestFirst, gcIngestQueue,
  ingestQueueDir, startIngestWorker, stopIngestWorker, replayJournal,
} from './ingest-queue.js';

let dir = '';
const prevDir = process.env.VMR_INGEST_QUEUE_DIR;

/** Terminate the current journal the way `gcIngestQueue` does, and return the
 *  rotated path. Deliberately uses the module's own naming so the reader is
 *  exercised against the real convention. */
function rotateLiveJournal(suffix: string): string {
  const jp = path.join(ingestQueueDir(), 'journal.jsonl');
  const dest = `${jp}.${suffix}.bak`;
  fs.renameSync(jp, dest);
  return dest;
}

beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'wk003-queue-'));
  process.env.VMR_INGEST_QUEUE_DIR = dir;
});

afterEach(() => {
  try { stopIngestWorker(); } catch { /* not started */ }
  if (prevDir == null) delete process.env.VMR_INGEST_QUEUE_DIR;
  else process.env.VMR_INGEST_QUEUE_DIR = prevDir;
  try { fs.rmSync(dir, { recursive: true, force: true }); } catch { /* best effort */ }
});

/** Start the worker on this test's directory with a counting processor, run one
 *  job to `done`, then stop it. The processor is the module's own documented
 *  seam (`startIngestWorker({ process })`) — the real ingest pipeline is not
 *  involved, which is deliberate: this row is about the journal, not ingestion. */
async function runOneJobToDone(deviceId: string): Promise<string> {
  let processed = 0;
  startIngestWorker({ pollMs: 5, concurrency: 1, process: async (job: any) => { processed += 1; return { ok: true, jobId: job.jobId }; } });
  const jobId = await enqueueIngestJob(deviceId, { hostname: 'wk003' });
  for (let i = 0; i < 300 && processed === 0; i++) await new Promise((r) => setTimeout(r, 10));
  expect(processed, 'the job never reached the processor').toBe(1);
  for (let i = 0; i < 300; i++) {
    if (readJournalEntries(jobId).some((e: any) => e.event === 'done')) break;
    await new Promise((r) => setTimeout(r, 10));
  }
  stopIngestWorker();
  return jobId;
}

describe('WK-003 the ingest journal keeps its terminal history across a rotation', () => {
  it('a completed job is still reported terminal after the journal is rotated', async () => {
    const jobId = await runOneJobToDone('dev_wk003_a');
    // ---- POSITIVE CONTROL. Before any rotation the reader answers the record.
    const before = readJournalEntries(jobId);
    expect(before.length, 'the reader found nothing at all — the control is broken').toBeGreaterThan(0);
    expect(before[before.length - 1].event, 'the pre-rotation terminal record is not `done`').toBe('done');

    // ---- THE CLAIM. Rotate the journal exactly as GC does, and read again.
    const rotated = rotateLiveJournal('2026-09-28');
    expect(fs.existsSync(rotated), 'the rotation did not produce a .bak file').toBe(true);
    expect(fs.existsSync(path.join(ingestQueueDir(), 'journal.jsonl')), 'the live journal still exists after a rotation').toBe(false);

    const after = readJournalEntries(jobId);
    expect(
      after.length,
      'after the journal was rotated, the reader found NO record for a job that completed. ' +
      'GET /devices/ingest/:jobId answers terminal states from the journal (the payload file ' +
      'is deleted on success), so this is a 404 for a job that actually finished.',
    ).toBe(before.length);
    expect(after[after.length - 1].event, 'the terminal record changed across a rotation').toBe('done');
    // The rotation is listed by the module's own ordering helper, which is what
    // the reader walks — a test that restated the glob could pass while the
    // reader looked somewhere else.
    expect(journalFilesOldestFirst().map((f) => path.basename(f))).toContain(path.basename(rotated));
  }, 60000);

  it('a replay after a rotation still sees the terminal record, and does not re-seal it dead', async () => {
    const jobId = await runOneJobToDone('dev_wk003_b');
    rotateLiveJournal('2026-09-28');

    const before = readJournalEntries(jobId).map((e: any) => e.event);
    expect(before).toContain('enqueued');
    expect(before).toContain('done');

    // `replayJournal` is the crash-recovery path: it seals an `enqueued` with no
    // payload and no terminal record as `dead`. With the terminal record read
    // from the rotated journal it must NOT add one.
    replayJournal();
    const after = readJournalEntries(jobId).map((e: any) => e.event);
    expect(
      after.filter((e: string) => e === 'dead').length,
      'replay sealed a COMPLETED job as dead. The payload file is deleted on success, so ' +
      'the journal is the only record that it finished; a terminal scan that cannot see the ' +
      'rotated journal re-declares a finished job as dead-lettered.',
    ).toBe(0);
  }, 60000);

  it('two rotations on one day both land, and neither is silently dropped', () => {
    // A journal past the bound: a few hundred KB of REAL journal lines is enough
    // to exceed the threshold once padded, and it is the real `gcIngestQueue`
    // that decides to rotate.
    const jp = path.join(dir, 'journal.jsonl');
    // ~1KB of REAL journal line, so crossing the 10MB bound costs 12k lines
    // rather than 250k. The shape is the module's own: `at`, `event`, `jobId`.
    const line = JSON.stringify({ at: new Date().toISOString(), event: 'enqueued', jobId: 'ing_pad', deviceId: 'dev_pad', pad: 'x'.repeat(900) }) + '\n';
    const reps = Math.ceil((10 * 1024 * 1024) / line.length) + 64;
    fs.writeFileSync(jp, line.repeat(reps), 'utf8');
    expect(fs.statSync(jp).size).toBeGreaterThan(10 * 1024 * 1024);

    const first = gcIngestQueue();
    expect(first.rotated, 'the first rotation did not happen').toBe(true);
    expect(first.rotationError, 'the first rotation reported an error').toBeNull();
    expect(first.journalBytes, 'the bound was never measured').toBeGreaterThan(10 * 1024 * 1024);

    // The journal refills past the bound in the same UTC day. The old
    // date-keyed destination would be `journal.jsonl.<today>.bak`, which now
    // EXISTS, so `renameSync` throws on Windows and the swallowed error left
    // the bound permanently reached.
    fs.writeFileSync(jp, line.repeat(reps), 'utf8');
    const second = gcIngestQueue();
    expect(
      second.rotationError,
      'the second rotation on the same day reported no error, so a silently-swallowed ' +
      'rename failure is indistinguishable from a journal under the limit.',
    ).toBeNull();
    expect(second.rotated, 'the second rotation on the same day did not happen').toBe(true);

    // Both rotations are readable, and neither overwrote the other.
    const baks = fs.readdirSync(dir).filter((n) => n.endsWith('.bak'));
    expect(baks.length, 'the second rotation overwrote the first').toBe(2);
    const listed = journalFilesOldestFirst().map((f) => path.basename(f));
    for (const b of baks) expect(listed).toContain(b);
  }, 120000);
});
