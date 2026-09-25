/**
 * Regression: an UNREADABLE ingest job record is not a terminal state.
 *
 * This bug masqueraded as a flaky test for the whole production-readiness
 * campaign. `waitForIngestJob` treated a null read as 'done', and readJobFile
 * returns null for three different situations: the record has not been written
 * yet, the poll landed on the tmp->rename boundary (routine on Windows), or the
 * file is corrupt. Any of those reported a still-pending job as finished.
 *
 * The visible symptom was "dead-letters a poison job after max attempts"
 * intermittently failing with `expected 'done' to be 'dead'` - which was
 * recorded as a product flake (WK-002) for the entire campaign when it is
 * entirely a test-helper defect. Five assertions in ingest-queue.test.ts depend
 * on this helper, so every one of them could silently pass or fail for the
 * wrong reason.
 */
import { describe, expect, it, afterEach } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { waitForIngestJob, ingestQueueDir } from "./ingest-queue.js";

const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vmr-ingest-wait-"));
const original = process.env.VMR_INGEST_QUEUE_DIR;
process.env.VMR_INGEST_QUEUE_DIR = dir;

afterEach(() => {
  try { fs.rmSync(dir, { recursive: true, force: true }); } catch {}
  if (original === undefined) delete process.env.VMR_INGEST_QUEUE_DIR;
  else process.env.VMR_INGEST_QUEUE_DIR = original;
});

describe("waitForIngestJob terminal-state semantics", () => {
  it("never reports a job whose record was never readable as done", async () => {
    // Nothing is ever written. The old helper returned 'done' on the first
    // poll; the correct behaviour is to keep polling and then fail loudly.
    await expect(
      waitForIngestJob("job-never-written", 300, 25),
    ).rejects.toThrow(/timed out/);
  });

  it("reports the observed status, not the readability of the file", async () => {
    // A readable record whose status is 'dead' must win over any later absence.
    const jobId = "job-dead-record";
    fs.mkdirSync(ingestQueueDir(), { recursive: true });
    fs.writeFileSync(
      path.join(ingestQueueDir(), `${jobId}.json`),
      JSON.stringify({ jobId, status: "dead", attempts: 3, nextRunAt: 0, updatedAt: new Date().toISOString() }),
    );
    await expect(waitForIngestJob(jobId, 2000, 25)).resolves.toBe("dead");
  });

  it("treats an observed-then-deleted record as done, because completion deletes it", async () => {
    // finalizeIngestJob unlinks the payload file on success, so the normal
    // happy path is: poll sees a live record, the file disappears, the waiter
    // must report 'done'. Collapsing "absent" into "never existed" broke three
    // real tests when this was first written; this locks the behaviour that the
    // distinction exists to preserve.
    const jobId = "job-completes-then-vanishes";
    fs.mkdirSync(ingestQueueDir(), { recursive: true });
    const p = path.join(ingestQueueDir(), `${jobId}.json`);
    fs.writeFileSync(
      p,
      JSON.stringify({ jobId, status: "running", attempts: 0, nextRunAt: 0, updatedAt: new Date().toISOString() }),
    );
    setTimeout(() => fs.rmSync(p, { force: true }), 60);
    await expect(waitForIngestJob(jobId, 2000, 20)).resolves.toBe("done");
  });

  it("does not invent a result from a corrupt record that was never valid", async () => {
    // A record that exists but does not parse is NOT a completed job. Reporting
    // 'done' here would turn a real ingest fault into a silent success.
    const jobId = "job-corrupt-record";
    fs.mkdirSync(ingestQueueDir(), { recursive: true });
    fs.writeFileSync(path.join(ingestQueueDir(), `${jobId}.json`), "{not json");
    await expect(waitForIngestJob(jobId, 300, 25)).rejects.toThrow(/timed out/);
  });
});
